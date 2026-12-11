package com.evpnc.consent.decision.session;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import com.evpnc.consent.decision.api.DecisionApiException;
import com.evpnc.consent.decision.audit.AsyncDecisionAuditSink;
import com.evpnc.consent.decision.cache.BoundedDecisionCache;
import com.evpnc.consent.decision.model.GrantProjection;
import com.evpnc.consent.decision.model.GrantStatus;
import com.evpnc.consent.decision.model.SafeguardProjection;
import com.evpnc.consent.decision.model.SafeguardStatus;
import com.evpnc.consent.decision.outbox.InMemoryOutboxRepository;
import com.evpnc.consent.decision.outbox.OutboxEvent;
import com.evpnc.consent.decision.outbox.OutboxRepository;
import com.evpnc.consent.decision.persistence.PostgresRedisConsentStore;
import com.evpnc.consent.decision.projection.ConsentReadModelStore;
import com.evpnc.consent.decision.service.ConsentDecisionService;
import java.time.Clock;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.List;
import java.util.Set;
import java.util.UUID;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.http.HttpStatus;
import tools.jackson.databind.ObjectMapper;

/**
 * Unit tests for {@link SessionCaptureService} verifying EV-J4-CAPTURE invariants:
 * single-invoice capture, partial capture hold release, declined capture pre-auth release,
 * provider timeout retry safety, duplicate CDR idempotency, and tenant isolation.
 */
class SessionCaptureServiceTest {

    private static final String TENANT = "tr-evpnc-emsp-01";
    private static final Instant NOW = Instant.parse("2026-12-11T09:00:00Z");

    private Clock clock;
    private PostgresRedisConsentStore consentStore;
    private InMemoryOutboxRepository outboxRepository;
    private AsyncDecisionAuditSink auditSink;
    private SessionCaptureService service;

    @BeforeEach
    void setUp() {
        clock = Clock.fixed(NOW, ZoneOffset.UTC);
        BoundedDecisionCache cache = new BoundedDecisionCache(200, clock);
        ConsentReadModelStore readModel = new ConsentReadModelStore(cache);
        consentStore = new PostgresRedisConsentStore(readModel, "", "", "", false, "");
        outboxRepository = new InMemoryOutboxRepository();
        auditSink = new AsyncDecisionAuditSink(
                100, outboxRepository, new ObjectMapper(), false, "ev.consent.decision-logged.v1", 0);
        ConsentDecisionService decisionService = new ConsentDecisionService(
                readModel, cache, auditSink, clock, 60, 900);
        service = new SessionCaptureService(
                consentStore, decisionService, outboxRepository, new ObjectMapper(), clock);
    }

    @AfterEach
    void tearDown() {
        auditSink.close();
    }

    private void seedActiveConsent(String driverRef, long spendCapMinor) {
        UUID safeguardId = UUID.randomUUID();
        consentStore.saveSafeguard(new SafeguardProjection(
                safeguardId, TENANT, 1L, "hubject", "DE",
                "KVKK_STANDARD_CONTRACT", SafeguardStatus.ACTIVE, "KVKK-SCC-2026-0049",
                NOW.minusSeconds(60), NOW.plusSeconds(3600), NOW));
        GrantProjection grant = new GrantProjection(
                UUID.randomUUID(), TENANT, 1L, driverRef, "hubject",
                Set.of("CHARGING_AUTHORISATION"), Set.of("EMAID_CONTRACT_REF"),
                GrantStatus.ACTIVE, safeguardId, NOW.minusSeconds(30), NOW.plusSeconds(3600), null, NOW);
        consentStore.saveGrant(new PostgresRedisConsentStore.GrantRecord(
                grant, "mnd-evj4", "TR*EMS*C0049*1", spendCapMinor, "signed-jws"));
    }

    @Test
    void happyCaptureBillsAndInvoicesExactlyOnceAndReleasesUnusedHoldDelta() {
        seedActiveConsent("drv-happy", 100_000L);

        SessionCaptureService.SettlementResult pre = service.preAuthorize(
                new SessionCaptureService.PreAuthCommand(
                        TENANT, "drv-happy", "hubject", "TR*EMS*C0049*1",
                        "CHARGING_AUTHORISATION", Set.of("EMAID_CONTRACT_REF"),
                        50_000L, "TRY", "idem-pre-1", "corr-1", "00-aa-bb-01"));
        assertThat(pre.idempotentReplay()).isFalse();
        assertThat(pre.record().state()).isEqualTo(SessionCaptureState.PRE_AUTHORIZED);
        assertThat(pre.record().invoiceCount()).isZero();
        assertThat(consentStore.currentSpentMinor(TENANT, "drv-happy")).isEqualTo(50_000L);

        // Idempotent pre-auth replay returns same session without re-debiting spend cap.
        SessionCaptureService.SettlementResult preReplay = service.preAuthorize(
                new SessionCaptureService.PreAuthCommand(
                        TENANT, "drv-happy", "hubject", "TR*EMS*C0049*1",
                        "CHARGING_AUTHORISATION", Set.of("EMAID_CONTRACT_REF"),
                        50_000L, "TRY", "idem-pre-1", "corr-1", null));
        assertThat(preReplay.idempotentReplay()).isTrue();
        assertThat(preReplay.record().sessionId()).isEqualTo(pre.record().sessionId());
        assertThat(consentStore.currentSpentMinor(TENANT, "drv-happy")).isEqualTo(50_000L);

        // Capture lower actual amount (39,000) -> releases 11,000 unused hold and invoices once.
        SessionCaptureService.SettlementResult cap = service.captureOrCompensate(
                new SessionCaptureService.CaptureCommand(
                        TENANT, pre.record().sessionId(), "CDR-001", 39_000L,
                        "CAPTURED", null, "idem-cap-1", "corr-cap-1", "00-aa-bb-01"));
        assertThat(cap.idempotentReplay()).isFalse();
        assertThat(cap.record().state()).isEqualTo(SessionCaptureState.CAPTURED);
        assertThat(cap.record().capturedAmountMinor()).isEqualTo(39_000L);
        assertThat(cap.record().releasedAmountMinor()).isEqualTo(11_000L);
        assertThat(cap.record().invoiceCount()).isEqualTo(1);
        assertThat(cap.record().invoiceRef()).startsWith("INV-");
        assertThat(consentStore.currentSpentMinor(TENANT, "drv-happy")).isEqualTo(39_000L);

        // Duplicate CDR and duplicate Idempotency-Key both return same record without double-billing.
        SessionCaptureService.SettlementResult dupCdr = service.captureOrCompensate(
                new SessionCaptureService.CaptureCommand(
                        TENANT, pre.record().sessionId(), "CDR-001", 39_000L,
                        "CAPTURED", null, "idem-cap-new", "corr-dup", null));
        assertThat(dupCdr.idempotentReplay()).isTrue();
        assertThat(dupCdr.record().invoiceRef()).isEqualTo(cap.record().invoiceRef());
        assertThat(dupCdr.record().invoiceCount()).isEqualTo(1);
        assertThat(consentStore.currentSpentMinor(TENANT, "drv-happy")).isEqualTo(39_000L);

        SessionCaptureService.SettlementResult dupIdem = service.captureOrCompensate(
                new SessionCaptureService.CaptureCommand(
                        TENANT, pre.record().sessionId(), "CDR-OTHER", 39_000L,
                        "CAPTURED", null, "idem-cap-1", "corr-dup2", null));
        assertThat(dupIdem.idempotentReplay()).isTrue();
        assertThat(dupIdem.record().invoiceRef()).isEqualTo(cap.record().invoiceRef());

        // Outbox holds exactly one SessionCaptured event for this session.
        List<OutboxEvent> events = outboxRepository.findEvents(
                TENANT, List.of(OutboxRepository.PRODUCER_DECISION),
                SessionCaptureService.TOPIC_SESSION_CAPTURE, List.of(), pre.record().sessionId(), null, 10);
        assertThat(events).hasSize(1);
        assertThat(events.getFirst().eventType()).isEqualTo(SessionCaptureService.EVENT_SESSION_CAPTURED);
    }

    @Test
    void declinedCaptureReleasesPreAuthAndIssuesZeroInvoices() {
        seedActiveConsent("drv-decline", 100_000L);

        SessionCaptureService.SettlementResult pre = service.preAuthorize(
                new SessionCaptureService.PreAuthCommand(
                        TENANT, "drv-decline", "hubject", null, null, null,
                        45_000L, "TRY", null, null, null));
        assertThat(consentStore.currentSpentMinor(TENANT, "drv-decline")).isEqualTo(45_000L);

        SessionCaptureService.SettlementResult declined = service.captureOrCompensate(
                new SessionCaptureService.CaptureCommand(
                        TENANT, pre.record().sessionId(), "CDR-DECLINE-1", 45_000L,
                        "DECLINED", "INSUFFICIENT_FUNDS", "idem-dec-1", "corr-dec", null));
        assertThat(declined.idempotentReplay()).isFalse();
        assertThat(declined.record().state()).isEqualTo(SessionCaptureState.RELEASED);
        assertThat(declined.record().capturedAmountMinor()).isZero();
        assertThat(declined.record().releasedAmountMinor()).isEqualTo(45_000L);
        assertThat(declined.record().invoiceCount()).isZero();
        assertThat(declined.record().invoiceRef()).isNull();
        assertThat(declined.record().declineReason()).isEqualTo("INSUFFICIENT_FUNDS");
        assertThat(consentStore.currentSpentMinor(TENANT, "drv-decline")).isZero();

        // Repeated release is idempotent and does not underflow or double-refund.
        SessionCaptureService.SettlementResult relAgain = service.releasePreAuth(
                new SessionCaptureService.ReleaseCommand(
                        TENANT, pre.record().sessionId(), "CDR-DECLINE-1", "retry", null, null));
        assertThat(relAgain.idempotentReplay()).isTrue();
        assertThat(consentStore.currentSpentMinor(TENANT, "drv-decline")).isZero();

        // Attempting to capture an already-released session with a new CDR fails with 409.
        assertThatThrownBy(() -> service.captureOrCompensate(
                new SessionCaptureService.CaptureCommand(
                        TENANT, pre.record().sessionId(), "CDR-NEW-AFTER-REL", 45_000L,
                        "CAPTURED", null, null, null, null)))
                .isInstanceOf(DecisionApiException.class)
                .extracting(ex -> ((DecisionApiException) ex).status())
                .isEqualTo(HttpStatus.CONFLICT);
    }

    @Test
    void providerTimeoutKeepsPreAuthIntactAndRetrySettlesOnceWithoutDoubleBilling() {
        seedActiveConsent("drv-timeout", 100_000L);

        SessionCaptureService.SettlementResult pre = service.preAuthorize(
                new SessionCaptureService.PreAuthCommand(
                        TENANT, "drv-timeout", "hubject", null, null, null,
                        30_000L, "TRY", "idem-to-pre", null, null));

        assertThatThrownBy(() -> service.captureOrCompensate(
                new SessionCaptureService.CaptureCommand(
                        TENANT, pre.record().sessionId(), "CDR-TO-1", 30_000L,
                        "TIMEOUT", null, "idem-to-cap", "corr-to", null)))
                .isInstanceOf(DecisionApiException.class)
                .satisfies(ex -> {
                    DecisionApiException apiEx = (DecisionApiException) ex;
                    assertThat(apiEx.status()).isEqualTo(HttpStatus.GATEWAY_TIMEOUT);
                    assertThat(apiEx.code()).isEqualTo("CAPTURE_PROVIDER_TIMEOUT");
                });

        // Session remains PRE_AUTHORIZED, spend cap unchanged, zero invoices.
        SessionCaptureRecord mid = service.findSession(TENANT, pre.record().sessionId()).orElseThrow();
        assertThat(mid.state()).isEqualTo(SessionCaptureState.PRE_AUTHORIZED);
        assertThat(mid.invoiceCount()).isZero();
        assertThat(consentStore.currentSpentMinor(TENANT, "drv-timeout")).isEqualTo(30_000L);

        // Retry with same CDR and Idempotency-Key settles exactly once.
        SessionCaptureService.SettlementResult settled = service.captureOrCompensate(
                new SessionCaptureService.CaptureCommand(
                        TENANT, pre.record().sessionId(), "CDR-TO-1", 0L,
                        "APPROVED", null, "idem-to-cap", "corr-to-retry", null));
        assertThat(settled.idempotentReplay()).isFalse();
        assertThat(settled.record().state()).isEqualTo(SessionCaptureState.CAPTURED);
        assertThat(settled.record().capturedAmountMinor()).isEqualTo(30_000L);
        assertThat(settled.record().invoiceCount()).isEqualTo(1);
        assertThat(consentStore.currentSpentMinor(TENANT, "drv-timeout")).isEqualTo(30_000L);
    }

    @Test
    void enforcesConsentDenialSpendCapConflictsAndTenantIsolation() {
        // Missing consent -> fail-closed DENIED, no spend-cap debit, cannot capture or release.
        SessionCaptureService.SettlementResult denied = service.preAuthorize(
                new SessionCaptureService.PreAuthCommand(
                        TENANT, "drv-noconsent", "hubject", null, null, null,
                        10_000L, "TRY", null, null, null));
        assertThat(denied.record().state()).isEqualTo(SessionCaptureState.DENIED);
        assertThat(denied.record().invoiceCount()).isZero();

        assertThatThrownBy(() -> service.captureOrCompensate(
                new SessionCaptureService.CaptureCommand(
                        TENANT, denied.record().sessionId(), "CDR-DENY", 10_000L,
                        "CAPTURED", null, null, null, null)))
                .isInstanceOf(DecisionApiException.class)
                .extracting(ex -> ((DecisionApiException) ex).code())
                .isEqualTo("SESSION_NOT_PRE_AUTHORIZED");

        assertThatThrownBy(() -> service.releasePreAuth(
                new SessionCaptureService.ReleaseCommand(
                        TENANT, denied.record().sessionId(), null, null, null, null)))
                .isInstanceOf(DecisionApiException.class)
                .extracting(ex -> ((DecisionApiException) ex).code())
                .isEqualTo("SESSION_NOT_PRE_AUTHORIZED");

        // Cap exceeded on pre-auth and on capture top-up.
        seedActiveConsent("drv-cap", 20_000L);
        SessionCaptureService.SettlementResult overCap = service.preAuthorize(
                new SessionCaptureService.PreAuthCommand(
                        TENANT, "drv-cap", "hubject", null, null, null,
                        25_000L, "TRY", "idem-over", null, null));
        assertThat(overCap.record().state()).isEqualTo(SessionCaptureState.CAP_EXCEEDED);

        // Idempotency-Key conflict with different amount.
        assertThatThrownBy(() -> service.preAuthorize(
                new SessionCaptureService.PreAuthCommand(
                        TENANT, "drv-cap", "hubject", null, null, null,
                        15_000L, "TRY", "idem-over", null, null)))
                .isInstanceOf(DecisionApiException.class)
                .extracting(ex -> ((DecisionApiException) ex).code())
                .isEqualTo("IDEMPOTENCY_KEY_CONFLICT");

        // Valid pre-auth then capture exceeding remaining spend cap -> 409 SPEND_CAP_EXCEEDED.
        SessionCaptureService.SettlementResult okPre = service.preAuthorize(
                new SessionCaptureService.PreAuthCommand(
                        TENANT, "drv-cap", "hubject", null, null, null,
                        15_000L, "TRY", null, null, null));
        assertThatThrownBy(() -> service.captureOrCompensate(
                new SessionCaptureService.CaptureCommand(
                        TENANT, okPre.record().sessionId(), "CDR-TOPUP-FAIL", 25_000L,
                        "CAPTURED", null, null, null, null)))
                .isInstanceOf(DecisionApiException.class)
                .extracting(ex -> ((DecisionApiException) ex).code())
                .isEqualTo("SPEND_CAP_EXCEEDED");

        // Valid top-up within cap (15,000 -> 18,000) succeeds.
        SessionCaptureService.SettlementResult topUp = service.captureOrCompensate(
                new SessionCaptureService.CaptureCommand(
                        TENANT, okPre.record().sessionId(), "CDR-TOPUP-OK", 18_000L,
                        "CAPTURED", null, null, null, null));
        assertThat(topUp.record().capturedAmountMinor()).isEqualTo(18_000L);
        assertThat(consentStore.currentSpentMinor(TENANT, "drv-cap")).isEqualTo(18_000L);

        // Release on already-captured session -> 409 SESSION_ALREADY_CAPTURED.
        assertThatThrownBy(() -> service.releasePreAuth(
                new SessionCaptureService.ReleaseCommand(
                        TENANT, okPre.record().sessionId(), null, "late", null, null)))
                .isInstanceOf(DecisionApiException.class)
                .extracting(ex -> ((DecisionApiException) ex).code())
                .isEqualTo("SESSION_ALREADY_CAPTURED");

        // Capture with a different CDR on already-captured session -> 409 SESSION_ALREADY_CAPTURED.
        assertThatThrownBy(() -> service.captureOrCompensate(
                new SessionCaptureService.CaptureCommand(
                        TENANT, okPre.record().sessionId(), "CDR-DIFFERENT", 18_000L,
                        "CAPTURED", null, null, null, null)))
                .isInstanceOf(DecisionApiException.class)
                .extracting(ex -> ((DecisionApiException) ex).code())
                .isEqualTo("SESSION_ALREADY_CAPTURED");

        // Cross-tenant access -> 403 TENANT_MISMATCH.
        assertThatThrownBy(() -> service.findSession("other-tenant", okPre.record().sessionId()))
                .isInstanceOf(DecisionApiException.class)
                .extracting(ex -> ((DecisionApiException) ex).status())
                .isEqualTo(HttpStatus.FORBIDDEN);

        // Explicit release on a fresh pre-auth releases spend cap cleanly.
        seedActiveConsent("drv-exp-rel", 50_000L);
        SessionCaptureService.SettlementResult expPre = service.preAuthorize(
                new SessionCaptureService.PreAuthCommand(
                        TENANT, "drv-exp-rel", "hubject", null, null, null,
                        12_000L, "TRY", null, null, null));
        SessionCaptureService.SettlementResult released = service.releasePreAuth(
                new SessionCaptureService.ReleaseCommand(
                        TENANT, expPre.record().sessionId(), "CDR-EXP-REL", "CANCELLED", "corr-r", null));
        assertThat(released.record().state()).isEqualTo(SessionCaptureState.RELEASED);
        assertThat(consentStore.currentSpentMinor(TENANT, "drv-exp-rel")).isZero();

        // Validation guards.
        assertThatThrownBy(() -> service.preAuthorize(new SessionCaptureService.PreAuthCommand(
                " ", "drv", "hubject", null, null, null, 100L, "TRY", null, null, null)))
                .isInstanceOf(DecisionApiException.class);
        assertThatThrownBy(() -> service.preAuthorize(new SessionCaptureService.PreAuthCommand(
                TENANT, " ", "hubject", null, null, null, 100L, "TRY", null, null, null)))
                .isInstanceOf(DecisionApiException.class);
        assertThatThrownBy(() -> service.preAuthorize(new SessionCaptureService.PreAuthCommand(
                TENANT, "drv", "hubject", null, null, null, 0L, "TRY", null, null, null)))
                .isInstanceOf(DecisionApiException.class);
        assertThatThrownBy(() -> service.captureOrCompensate(new SessionCaptureService.CaptureCommand(
                TENANT, UUID.randomUUID(), " ", 100L, "CAPTURED", null, null, null, null)))
                .isInstanceOf(DecisionApiException.class);
        assertThatThrownBy(() -> service.captureOrCompensate(new SessionCaptureService.CaptureCommand(
                TENANT, UUID.randomUUID(), "CDR-NEG", -5L, "CAPTURED", null, null, null, null)))
                .isInstanceOf(DecisionApiException.class);
        assertThatThrownBy(() -> service.captureOrCompensate(new SessionCaptureService.CaptureCommand(
                TENANT, UUID.randomUUID(), "CDR-404", 100L, "CAPTURED", null, null, null, null)))
                .isInstanceOf(DecisionApiException.class)
                .extracting(ex -> ((DecisionApiException) ex).status())
                .isEqualTo(HttpStatus.NOT_FOUND);
        assertThat(service.findSession(TENANT, UUID.randomUUID())).isEmpty();

        service.clearLocal();
        assertThat(service.findSession(TENANT, expPre.record().sessionId())).isEmpty();
    }
}
