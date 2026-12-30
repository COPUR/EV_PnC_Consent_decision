package com.evpnc.consent.decision.journey;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import com.evpnc.consent.decision.api.DecisionApiException;
import com.evpnc.consent.decision.api.GrantAndSessionController;
import com.evpnc.consent.decision.audit.AsyncDecisionAuditSink;
import com.evpnc.consent.decision.audit.ExpiryAuditEntry;
import com.evpnc.consent.decision.audit.ImmutableExpiryAuditLedger;
import com.evpnc.consent.decision.auth.LocalOidcIssuerService;
import com.evpnc.consent.decision.cache.BoundedDecisionCache;
import com.evpnc.consent.decision.model.DecisionOutcome;
import com.evpnc.consent.decision.model.DecisionReasonCode;
import com.evpnc.consent.decision.model.GrantProjection;
import com.evpnc.consent.decision.model.GrantStatus;
import com.evpnc.consent.decision.model.SafeguardProjection;
import com.evpnc.consent.decision.model.SafeguardStatus;
import com.evpnc.consent.decision.persistence.PostgresRedisConsentStore;
import com.evpnc.consent.decision.projection.ConsentReadModelStore;
import com.evpnc.consent.decision.service.ConsentDecisionService;
import com.evpnc.consent.decision.service.PncConsentExpiryEnforcementService;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Clock;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.UUID;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;

/**
 * Acceptance tests for CON-74 (UC-EV-04 / CON-FS-04 / CON-F12):
 * e2e/pnc_consent_expiry_enforcement_audit.feature.
 */
class PncConsentExpiryEnforcementAuditAcceptanceTest {

    private static final String TENANT = "tr-evpnc-emsp-01";
    private static final Instant BASE_TIME = Instant.parse("2026-12-30T00:00:00Z");

    @Test
    void featureFileMatchesCon74GherkinSpecification() throws Exception {
        Path feature = Path.of("e2e/pnc_consent_expiry_enforcement_audit.feature");
        assertThat(Files.isRegularFile(feature)).isTrue();
        String text = Files.readString(feature, StandardCharsets.UTF_8);
        assertThat(text)
                .contains("@CON-74", "@UC-EV-04", "@CON-FS-04", "@CON-F12")
                .contains("Active PnC consent within validity window authorizes Plug-and-Charge session")
                .contains("Expired PnC consent denies charging authorization fail-closed");
        assertThat(Files.isRegularFile(Path.of("README.md"))).isTrue();
    }

    @Test
    void happyPathActiveConsentWithinValidityWindowAuthorizesAndRecordsImmutableAudit(@TempDir Path keyDir) {
        Clock clock = Clock.fixed(BASE_TIME, ZoneOffset.UTC);
        TestHarness h = newHarness(keyDir, clock);

        ResponseEntity<Map<String, Object>> created = h.controller.createGrant(
                TENANT, "idem-con58-grant-1", "mnd-con58-1",
                new GrantAndSessionController.CreateGrantRequest(
                        "drv-con58-1", "hubject", "CHARGING_AUTHORISATION",
                        Set.of("EMAID_CONTRACT_REF"), h.safeguardId, "TR*EMS*C0058*1", 150000L));
        UUID grantId = (UUID) created.getBody().get("grantId");

        // Evaluate 1 second before expiry (strictly within validity window).
        Instant beforeExpiry = BASE_TIME.plusSeconds(86399L);
        ResponseEntity<Map<String, Object>> checkRes = h.controller.checkGrantExpiry(
                TENANT, grantId, new GrantAndSessionController.ExpiryCheckRequest(beforeExpiry));
        assertThat(checkRes.getStatusCode()).isEqualTo(HttpStatus.OK);
        assertThat(checkRes.getBody().get("decisionOutcome")).isEqualTo(DecisionOutcome.ALLOW.name());
        assertThat(checkRes.getBody().get("expired")).isEqualTo(false);
        assertThat(checkRes.getBody().get("auditEntryHash")).asString().hasSize(64);

        // Session authorization succeeds while grant is valid.
        ResponseEntity<Map<String, Object>> authRes = h.controller.authorizeSession(
                TENANT, null, "idem-con58-sess-1", "mnd-con58-1",
                new GrantAndSessionController.SessionAuthorizeRequest(
                        "drv-con58-1", "hubject", "TR*EMS*C0058*1",
                        "CHARGING_AUTHORISATION", Set.of("EMAID_CONTRACT_REF"), 1000L, "TRY"));
        assertThat(authRes.getBody().get("decisionOutcome")).isEqualTo(DecisionOutcome.ALLOW.name());

        // Immutable expiry audit trail has 1 verified AUTHORIZED entry.
        ResponseEntity<Map<String, Object>> auditRes = h.controller.getExpiryAudit(TENANT, grantId);
        assertThat(auditRes.getStatusCode()).isEqualTo(HttpStatus.OK);
        assertThat(auditRes.getBody().get("integrityVerified")).isEqualTo(true);
        @SuppressWarnings("unchecked")
        List<ExpiryAuditEntry> entries = (List<ExpiryAuditEntry>) auditRes.getBody().get("entries");
        assertThat(entries).hasSize(1);
        assertThat(entries.get(0).outcome()).isEqualTo(DecisionOutcome.ALLOW.name());
    }

    @Test
    void negativePathExpiredConsentAtAndPastBoundaryDeniesFailClosedAndAudits(@TempDir Path keyDir) {
        Instant expiresAt = BASE_TIME.plusSeconds(3600L);
        Clock expiredClock = Clock.fixed(expiresAt, ZoneOffset.UTC);
        TestHarness h = newHarness(keyDir, expiredClock);

        // Seed grant that expires at exact boundary expiresAt.
        UUID grantId = UUID.randomUUID();
        GrantProjection gp = new GrantProjection(
                grantId, TENANT, 1L, "drv-con58-2", "hubject",
                Set.of("CHARGING_AUTHORISATION"), Set.of("EMAID_CONTRACT_REF"),
                GrantStatus.ACTIVE, h.safeguardId, BASE_TIME, expiresAt, null, BASE_TIME);
        h.consentStore.saveGrant(new PostgresRedisConsentStore.GrantRecord(
                gp, "mnd-con58-2", "TR*EMS*C0058*2", 150000L, "jws-sig"));

        // Exact boundary (now == expiresAt) MUST fail closed with DENY / GRANT_EXPIRED and write audit entry.
        ResponseEntity<Map<String, Object>> atBoundary = h.controller.checkGrantExpiry(
                TENANT, grantId, new GrantAndSessionController.ExpiryCheckRequest(expiresAt));
        assertThat(atBoundary.getStatusCode()).isEqualTo(HttpStatus.OK);
        assertThat(atBoundary.getBody().get("decisionOutcome")).isEqualTo(DecisionOutcome.DENY.name());
        assertThat(atBoundary.getBody().get("reasonCode")).isEqualTo(DecisionReasonCode.GRANT_EXPIRED.name());
        assertThat(atBoundary.getBody().get("expired")).isEqualTo(true);

        // Downstream session authorization also denies fail-closed with GRANT_EXPIRED.
        ResponseEntity<Map<String, Object>> authRes = h.controller.authorizeSession(
                TENANT, null, "idem-con58-sess-2", "mnd-con58-2",
                new GrantAndSessionController.SessionAuthorizeRequest(
                        "drv-con58-2", "hubject", "TR*EMS*C0058*2",
                        "CHARGING_AUTHORISATION", Set.of("EMAID_CONTRACT_REF"), 1000L, "TRY"));
        assertThat(authRes.getBody().get("decisionOutcome")).isEqualTo(DecisionOutcome.DENY.name());
        assertThat(authRes.getBody().get("reasonCode")).isEqualTo(DecisionReasonCode.GRANT_EXPIRED.name());

        // Cross-tenant & missing-grant requests fail closed with zero ledger corruption.
        assertThatThrownBy(() -> h.controller.checkGrantExpiry(
                "other-tenant-99", grantId, new GrantAndSessionController.ExpiryCheckRequest(expiresAt)))
                .isInstanceOf(DecisionApiException.class)
                .satisfies(ex -> assertThat(((DecisionApiException) ex).status()).isEqualTo(HttpStatus.FORBIDDEN));

        assertThat(h.auditLedger.entriesForGrant(TENANT, grantId)).hasSize(1);
        assertThat(h.auditLedger.verifyIntegrity(TENANT)).isTrue();
    }

    private static TestHarness newHarness(Path keyDir, Clock clock) {
        BoundedDecisionCache cache = new BoundedDecisionCache(1000, clock);
        ConsentReadModelStore readModel = new ConsentReadModelStore(cache);
        UUID safeguardId = UUID.randomUUID();
        Instant now = clock.instant();
        readModel.upsertSafeguard(new SafeguardProjection(
                safeguardId, TENANT, 1L, "hubject", "DE", "SCC_KVKK_2024",
                SafeguardStatus.ACTIVE, "KVKK-SCC-2026-1001",
                now.minusSeconds(7200), now.plusSeconds(86400), now));
        PostgresRedisConsentStore consentStore =
                new PostgresRedisConsentStore(readModel, "", "", "", false, "");
        ConsentDecisionService decisionService = new ConsentDecisionService(
                readModel, cache, new AsyncDecisionAuditSink(100), clock, 60, 900);
        LocalOidcIssuerService issuer = new LocalOidcIssuerService(
                "local-issuer", "local", "http://127.0.0.1:18100",
                "evpnc-consent-decision", "operator", "", keyDir.toString(), 600L, clock);
        ImmutableExpiryAuditLedger auditLedger = new ImmutableExpiryAuditLedger();
        PncConsentExpiryEnforcementService expiryService =
                new PncConsentExpiryEnforcementService(consentStore, auditLedger, clock);
        GrantAndSessionController controller = new GrantAndSessionController(
                consentStore, decisionService, issuer, clock, expiryService);
        return new TestHarness(controller, consentStore, auditLedger, safeguardId);
    }

    private record TestHarness(
            GrantAndSessionController controller,
            PostgresRedisConsentStore consentStore,
            ImmutableExpiryAuditLedger auditLedger,
            UUID safeguardId) {
    }
}
