package com.evpnc.consent.decision.service;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import com.evpnc.consent.decision.api.DecisionApiException;
import com.evpnc.consent.decision.audit.ExpiryAuditEntry;
import com.evpnc.consent.decision.audit.ImmutableExpiryAuditLedger;
import com.evpnc.consent.decision.cache.BoundedDecisionCache;
import com.evpnc.consent.decision.model.DecisionOutcome;
import com.evpnc.consent.decision.model.DecisionReasonCode;
import com.evpnc.consent.decision.model.GrantProjection;
import com.evpnc.consent.decision.model.GrantStatus;
import com.evpnc.consent.decision.persistence.PostgresRedisConsentStore;
import com.evpnc.consent.decision.projection.ConsentReadModelStore;
import java.time.Clock;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.Set;
import java.util.UUID;
import org.junit.jupiter.api.Test;
import org.springframework.http.HttpStatus;

class PncConsentExpiryEnforcementServiceTest {

    private static final Instant NOW = Instant.parse("2026-12-30T01:00:00Z");
    private static final Clock CLOCK = Clock.fixed(NOW, ZoneOffset.UTC);

    @Test
    void auditLedgerMaintainsHashChainPerTenant() {
        ImmutableExpiryAuditLedger ledger = new ImmutableExpiryAuditLedger();
        UUID g1 = UUID.randomUUID();
        UUID g2 = UUID.randomUUID();

        ExpiryAuditEntry e1 = ledger.append(
                "tenant-a", g1, "drv-1", DecisionOutcome.ALLOW.name(),
                DecisionReasonCode.GRANT_AND_SAFEGUARD_VALID.name(), NOW, NOW.plusSeconds(60));
        ExpiryAuditEntry e2 = ledger.append(
                "tenant-a", g2, "drv-2", DecisionOutcome.DENY.name(),
                DecisionReasonCode.GRANT_EXPIRED.name(), NOW.plusSeconds(60), NOW.plusSeconds(60));

        assertThat(e1.sequence()).isEqualTo(1L);
        assertThat(e1.previousHash()).isEqualTo(ImmutableExpiryAuditLedger.GENESIS_HASH);
        assertThat(e2.sequence()).isEqualTo(2L);
        assertThat(e2.previousHash()).isEqualTo(e1.entryHash());
        assertThat(ledger.verifyIntegrity("tenant-a")).isTrue();
        assertThat(ledger.verifyIntegrity("unknown-tenant")).isTrue();
        assertThat(ledger.entriesForTenant("tenant-a")).hasSize(2);
    }

    @Test
    void serviceValidatesInputsAndHandlesRevokedAndExplicitlyExpiredGrants() {
        BoundedDecisionCache cache = new BoundedDecisionCache(100, CLOCK);
        ConsentReadModelStore readModel = new ConsentReadModelStore(cache);
        PostgresRedisConsentStore store =
                new PostgresRedisConsentStore(readModel, "", "", "", false, "");
        ImmutableExpiryAuditLedger ledger = new ImmutableExpiryAuditLedger();
        PncConsentExpiryEnforcementService service =
                new PncConsentExpiryEnforcementService(store, ledger, CLOCK);

        assertThatThrownBy(() -> service.evaluateExpiry(
                new PncConsentExpiryEnforcementService.ExpiryCheckCommand("", UUID.randomUUID(), NOW)))
                .isInstanceOf(DecisionApiException.class)
                .satisfies(ex -> assertThat(((DecisionApiException) ex).status()).isEqualTo(HttpStatus.BAD_REQUEST));

        assertThatThrownBy(() -> service.evaluateExpiry(
                new PncConsentExpiryEnforcementService.ExpiryCheckCommand("tenant-a", null, NOW)))
                .isInstanceOf(DecisionApiException.class)
                .satisfies(ex -> assertThat(((DecisionApiException) ex).status()).isEqualTo(HttpStatus.BAD_REQUEST));

        assertThatThrownBy(() -> service.evaluateExpiry(
                new PncConsentExpiryEnforcementService.ExpiryCheckCommand("tenant-a", UUID.randomUUID(), NOW)))
                .isInstanceOf(DecisionApiException.class)
                .satisfies(ex -> assertThat(((DecisionApiException) ex).status()).isEqualTo(HttpStatus.NOT_FOUND));

        // Explicitly REVOKED grant denies fail-closed with GRANT_REVOKED.
        UUID revokedGrantId = UUID.randomUUID();
        GrantProjection revoked = new GrantProjection(
                revokedGrantId, "tenant-a", 2L, "drv-1", "hubject",
                Set.of("CHARGING_AUTHORISATION"), Set.of("EMAID_CONTRACT_REF"),
                GrantStatus.REVOKED, null, NOW.minusSeconds(600), NOW.plusSeconds(600), NOW.minusSeconds(10), NOW);
        store.saveGrant(new PostgresRedisConsentStore.GrantRecord(
                revoked, "mnd-rev", "TR*EMS*1", 10000L, "jws"));

        PncConsentExpiryEnforcementService.ExpiryEvaluationResult revRes = service.evaluateExpiry(
                new PncConsentExpiryEnforcementService.ExpiryCheckCommand("tenant-a", revokedGrantId, null));
        assertThat(revRes.outcome()).isEqualTo(DecisionOutcome.DENY);
        assertThat(revRes.reasonCode()).isEqualTo(DecisionReasonCode.GRANT_REVOKED);
        assertThat(revRes.expired()).isFalse();

        // Grant with status EXPIRED denies fail-closed with GRANT_EXPIRED even if expiresAt is null.
        UUID expiredStatusId = UUID.randomUUID();
        GrantProjection expiredStatus = new GrantProjection(
                expiredStatusId, "tenant-a", 2L, "drv-2", "hubject",
                Set.of("CHARGING_AUTHORISATION"), Set.of("EMAID_CONTRACT_REF"),
                GrantStatus.EXPIRED, null, NOW.minusSeconds(600), null, null, NOW);
        store.saveGrant(new PostgresRedisConsentStore.GrantRecord(
                expiredStatus, "mnd-exp", "TR*EMS*2", 10000L, "jws"));

        PncConsentExpiryEnforcementService.ExpiryEvaluationResult expRes = service.evaluateExpiry(
                new PncConsentExpiryEnforcementService.ExpiryCheckCommand("tenant-a", expiredStatusId, NOW));
        assertThat(expRes.outcome()).isEqualTo(DecisionOutcome.DENY);
        assertThat(expRes.reasonCode()).isEqualTo(DecisionReasonCode.GRANT_EXPIRED);
        assertThat(expRes.expired()).isTrue();

        assertThat(service.getAuditTrail("tenant-a", revokedGrantId)).hasSize(1);
        assertThat(service.getAuditTrail("tenant-a", expiredStatusId)).hasSize(1);
        assertThat(service.verifyLedgerIntegrity("tenant-a")).isTrue();
    }
}
