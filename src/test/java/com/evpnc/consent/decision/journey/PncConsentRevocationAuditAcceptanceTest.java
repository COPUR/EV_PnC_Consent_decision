package com.evpnc.consent.decision.journey;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import com.evpnc.consent.decision.api.DecisionApiException;
import com.evpnc.consent.decision.api.GrantAndSessionController;
import com.evpnc.consent.decision.audit.AsyncDecisionAuditSink;
import com.evpnc.consent.decision.audit.ImmutableRevocationAuditLedger;
import com.evpnc.consent.decision.audit.RevocationAuditEntry;
import com.evpnc.consent.decision.auth.LocalOidcIssuerService;
import com.evpnc.consent.decision.cache.BoundedDecisionCache;
import com.evpnc.consent.decision.model.DecisionOutcome;
import com.evpnc.consent.decision.model.DecisionReasonCode;
import com.evpnc.consent.decision.model.SafeguardProjection;
import com.evpnc.consent.decision.model.SafeguardStatus;
import com.evpnc.consent.decision.persistence.PostgresRedisConsentStore;
import com.evpnc.consent.decision.projection.ConsentReadModelStore;
import com.evpnc.consent.decision.service.ConsentDecisionService;
import com.evpnc.consent.decision.service.PncConsentRevocationService;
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
 * Acceptance tests for CON-57 (UC-EV-04 / CON-FS-04 / CON-F12):
 * e2e/pnc_consent_revocation_audit.feature.
 */
class PncConsentRevocationAuditAcceptanceTest {

    private static final String TENANT = "tr-evpnc-emsp-01";
    private static final Clock FIXED_CLOCK =
            Clock.fixed(Instant.parse("2026-12-29T18:00:00Z"), ZoneOffset.UTC);

    @Test
    void featureFileMatchesCon57GherkinSpecification() throws Exception {
        Path feature = Path.of("e2e/pnc_consent_revocation_audit.feature");
        assertThat(Files.isRegularFile(feature)).isTrue();
        String text = Files.readString(feature, StandardCharsets.UTF_8);
        assertThat(text)
                .contains("@CON-57", "@UC-EV-04", "@CON-FS-04", "@CON-F12")
                .contains("Driver revokes active PnC consent and downstream charging authorization stops immediately")
                .contains("Revocation request for an already revoked consent returns idempotent rejection");
        assertThat(Files.isRegularFile(Path.of("README.md"))).isTrue();
    }

    @Test
    void happyPathDriverRevokesActivePncConsentAndChargingStopsWithImmutableAudit(@TempDir Path keyDir) {
        TestHarness h = newHarness(keyDir);

        ResponseEntity<Map<String, Object>> created = h.controller.createGrant(
                TENANT, "idem-grant-1", "mnd-con57-1",
                new GrantAndSessionController.CreateGrantRequest(
                        "drv-con57-1", "hubject", "CHARGING_AUTHORISATION",
                        Set.of("EMAID_CONTRACT_REF"), h.safeguardId, "TR*EMS*C0057*1", 150000L));
        UUID grantId = (UUID) created.getBody().get("grantId");

        // Before revocation, charging session authorization is ALLOWED.
        ResponseEntity<Map<String, Object>> beforeRevoke = h.controller.authorizeSession(
                TENANT, null, "idem-sess-1", "mnd-con57-1",
                new GrantAndSessionController.SessionAuthorizeRequest(
                        "drv-con57-1", "hubject", "TR*EMS*C0057*1",
                        "CHARGING_AUTHORISATION", Set.of("EMAID_CONTRACT_REF"), 1000L, "TRY"));
        assertThat(beforeRevoke.getBody().get("decisionOutcome")).isEqualTo(DecisionOutcome.ALLOW.name());

        // Driver revokes active PnC consent.
        ResponseEntity<Map<String, Object>> revoked = h.controller.revokeGrant(
                TENANT, "idem-revoke-1", grantId,
                new GrantAndSessionController.RevokeGrantRequest("DRIVER_WITHDREW_CONSENT"));
        assertThat(revoked.getStatusCode()).isEqualTo(HttpStatus.OK);
        assertThat(revoked.getBody().get("status")).isEqualTo("REVOKED");
        assertThat(revoked.getBody().get("auditEntryHash")).asString().hasSize(64);

        // Downstream charging authorization stops immediately (DENY / GRANT_REVOKED).
        ResponseEntity<Map<String, Object>> afterRevoke = h.controller.authorizeSession(
                TENANT, null, "idem-sess-2", "mnd-con57-1",
                new GrantAndSessionController.SessionAuthorizeRequest(
                        "drv-con57-1", "hubject", "TR*EMS*C0057*1",
                        "CHARGING_AUTHORISATION", Set.of("EMAID_CONTRACT_REF"), 1000L, "TRY"));
        assertThat(afterRevoke.getBody().get("decisionOutcome")).isEqualTo(DecisionOutcome.DENY.name());
        assertThat(afterRevoke.getBody().get("reasonCode")).isEqualTo(DecisionReasonCode.GRANT_REVOKED.name());

        // Immutable audit trail has exactly 1 verified entry.
        ResponseEntity<Map<String, Object>> auditRes = h.controller.getRevocationAudit(TENANT, grantId);
        assertThat(auditRes.getStatusCode()).isEqualTo(HttpStatus.OK);
        assertThat(auditRes.getBody().get("integrityVerified")).isEqualTo(true);
        @SuppressWarnings("unchecked")
        List<RevocationAuditEntry> entries = (List<RevocationAuditEntry>) auditRes.getBody().get("entries");
        assertThat(entries).hasSize(1);
        assertThat(entries.get(0).grantId()).isEqualTo(grantId);
        assertThat(entries.get(0).previousHash()).isEqualTo(ImmutableRevocationAuditLedger.GENESIS_HASH);
    }

    @Test
    void negativePathAlreadyRevokedAndMalformedRequestsFailClosedWithoutAuditCorruption(@TempDir Path keyDir) {
        TestHarness h = newHarness(keyDir);

        ResponseEntity<Map<String, Object>> created = h.controller.createGrant(
                TENANT, "idem-grant-2", "mnd-con57-2",
                new GrantAndSessionController.CreateGrantRequest(
                        "drv-con57-2", "hubject", "CHARGING_AUTHORISATION",
                        Set.of("EMAID_CONTRACT_REF"), null, "TR*EMS*C0057*2", 150000L));
        UUID grantId = (UUID) created.getBody().get("grantId");

        // First revocation succeeds.
        ResponseEntity<Map<String, Object>> first = h.controller.revokeGrant(
                TENANT, "idem-revoke-2", grantId,
                new GrantAndSessionController.RevokeGrantRequest("DRIVER_REQUEST"));
        String originalHash = (String) first.getBody().get("auditEntryHash");

        // Same Idempotency-Key replays idempotently without duplicating audit entry.
        ResponseEntity<Map<String, Object>> replay = h.controller.revokeGrant(
                TENANT, "idem-revoke-2", grantId,
                new GrantAndSessionController.RevokeGrantRequest("DRIVER_REQUEST"));
        assertThat(replay.getBody().get("auditEntryHash")).isEqualTo(originalHash);
        assertThat(h.auditLedger.entriesForGrant(TENANT, grantId)).hasSize(1);

        // New revocation request for already-revoked grant fails closed with 409 CONFLICT and zero ledger corruption.
        assertThatThrownBy(() -> h.controller.revokeGrant(
                TENANT, "idem-revoke-duplicate", grantId,
                new GrantAndSessionController.RevokeGrantRequest("SECOND_ATTEMPT")))
                .isInstanceOf(DecisionApiException.class)
                .satisfies(ex -> {
                    DecisionApiException apiEx = (DecisionApiException) ex;
                    assertThat(apiEx.status()).isEqualTo(HttpStatus.CONFLICT);
                    assertThat(apiEx.code()).isEqualTo("GRANT_ALREADY_REVOKED");
                });
        assertThat(h.auditLedger.entriesForGrant(TENANT, grantId)).hasSize(1);
        assertThat(h.auditLedger.verifyIntegrity(TENANT)).isTrue();

        // Cross-tenant revocation attempt fails closed with 403 FORBIDDEN.
        assertThatThrownBy(() -> h.controller.revokeGrant(
                "other-tenant-99", "idem-cross-tenant", grantId,
                new GrantAndSessionController.RevokeGrantRequest("ATTACK")))
                .isInstanceOf(DecisionApiException.class)
                .satisfies(ex -> assertThat(((DecisionApiException) ex).status()).isEqualTo(HttpStatus.FORBIDDEN));
        assertThat(h.auditLedger.entriesForGrant(TENANT, grantId)).hasSize(1);
    }

    private static TestHarness newHarness(Path keyDir) {
        BoundedDecisionCache cache = new BoundedDecisionCache(1000, FIXED_CLOCK);
        ConsentReadModelStore readModel = new ConsentReadModelStore(cache);
        UUID safeguardId = UUID.randomUUID();
        Instant now = FIXED_CLOCK.instant();
        readModel.upsertSafeguard(new SafeguardProjection(
                safeguardId, TENANT, 1L, "hubject", "DE", "SCC_KVKK_2024",
                SafeguardStatus.ACTIVE, "KVKK-SCC-2026-1001",
                now.minusSeconds(60), now.plusSeconds(86400), now));
        PostgresRedisConsentStore consentStore =
                new PostgresRedisConsentStore(readModel, "", "", "", false, "");
        ConsentDecisionService decisionService = new ConsentDecisionService(
                readModel, cache, new AsyncDecisionAuditSink(100), FIXED_CLOCK, 60, 900);
        LocalOidcIssuerService issuer = new LocalOidcIssuerService(
                "local-issuer", "local", "http://127.0.0.1:18100",
                "evpnc-consent-decision", "operator", "", keyDir.toString(), 600L, FIXED_CLOCK);
        ImmutableRevocationAuditLedger auditLedger = new ImmutableRevocationAuditLedger();
        PncConsentRevocationService revocationService =
                new PncConsentRevocationService(consentStore, auditLedger, FIXED_CLOCK);
        GrantAndSessionController controller = new GrantAndSessionController(
                consentStore, decisionService, issuer, FIXED_CLOCK, revocationService);
        return new TestHarness(controller, auditLedger, safeguardId);
    }

    private record TestHarness(
            GrantAndSessionController controller,
            ImmutableRevocationAuditLedger auditLedger,
            UUID safeguardId) {
    }
}
