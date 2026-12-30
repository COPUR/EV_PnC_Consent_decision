package com.evpnc.consent.decision.service;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import com.evpnc.consent.decision.api.DecisionApiException;
import com.evpnc.consent.decision.audit.ImmutableRevocationAuditLedger;
import com.evpnc.consent.decision.audit.RevocationAuditEntry;
import com.evpnc.consent.decision.cache.BoundedDecisionCache;
import com.evpnc.consent.decision.model.GrantProjection;
import com.evpnc.consent.decision.model.GrantStatus;
import com.evpnc.consent.decision.persistence.PostgresRedisConsentStore;
import com.evpnc.consent.decision.projection.ConsentReadModelStore;
import java.time.Clock;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.List;
import java.util.Set;
import java.util.UUID;
import org.junit.jupiter.api.Test;
import org.springframework.http.HttpStatus;

class PncConsentRevocationServiceTest {

    private static final Clock CLOCK =
            Clock.fixed(Instant.parse("2026-12-29T18:30:00Z"), ZoneOffset.UTC);

    @Test
    void auditLedgerMaintainsCryptographicHashChainPerTenant() {
        ImmutableRevocationAuditLedger ledger = new ImmutableRevocationAuditLedger();
        UUID g1 = UUID.randomUUID();
        UUID g2 = UUID.randomUUID();

        RevocationAuditEntry e1 = ledger.append(
                "tenant-a", g1, "drv-1", "DRIVER_REVOKED", "key-1", CLOCK.instant());
        RevocationAuditEntry e2 = ledger.append(
                "tenant-a", g2, "drv-2", "COMPLIANCE_STOP", "key-2", CLOCK.instant().plusSeconds(5));

        assertThat(e1.sequence()).isEqualTo(1L);
        assertThat(e1.previousHash()).isEqualTo(ImmutableRevocationAuditLedger.GENESIS_HASH);
        assertThat(e2.sequence()).isEqualTo(2L);
        assertThat(e2.previousHash()).isEqualTo(e1.entryHash());
        assertThat(ledger.verifyIntegrity("tenant-a")).isTrue();
        assertThat(ledger.verifyIntegrity("empty-tenant")).isTrue();
        assertThat(ledger.entriesForTenant("tenant-a")).hasSize(2);
    }

    @Test
    void serviceValidatesInputsAndRejectsMissingGrantOrMalformedReason() {
        BoundedDecisionCache cache = new BoundedDecisionCache(100, CLOCK);
        ConsentReadModelStore readModel = new ConsentReadModelStore(cache);
        PostgresRedisConsentStore store =
                new PostgresRedisConsentStore(readModel, "", "", "", false, "");
        ImmutableRevocationAuditLedger ledger = new ImmutableRevocationAuditLedger();
        PncConsentRevocationService service = new PncConsentRevocationService(store, ledger, CLOCK);

        assertThatThrownBy(() -> service.revoke(
                new PncConsentRevocationService.RevokeCommand("", UUID.randomUUID(), "REASON", "k1")))
                .isInstanceOf(DecisionApiException.class)
                .satisfies(ex -> assertThat(((DecisionApiException) ex).status()).isEqualTo(HttpStatus.BAD_REQUEST));

        assertThatThrownBy(() -> service.revoke(
                new PncConsentRevocationService.RevokeCommand("tenant-a", null, "REASON", "k1")))
                .isInstanceOf(DecisionApiException.class)
                .satisfies(ex -> assertThat(((DecisionApiException) ex).status()).isEqualTo(HttpStatus.BAD_REQUEST));

        assertThatThrownBy(() -> service.revoke(
                new PncConsentRevocationService.RevokeCommand("tenant-a", UUID.randomUUID(), "   ", "k1")))
                .isInstanceOf(DecisionApiException.class)
                .satisfies(ex -> assertThat(((DecisionApiException) ex).status()).isEqualTo(HttpStatus.BAD_REQUEST));

        assertThatThrownBy(() -> service.revoke(
                new PncConsentRevocationService.RevokeCommand("tenant-a", UUID.randomUUID(), "DRIVER_REQ", "k1")))
                .isInstanceOf(DecisionApiException.class)
                .satisfies(ex -> assertThat(((DecisionApiException) ex).status()).isEqualTo(HttpStatus.NOT_FOUND));

        // Seed an active grant and verify idempotency key mismatch rejects with 409.
        UUID grantId = UUID.randomUUID();
        Instant now = CLOCK.instant();
        GrantProjection gp = new GrantProjection(
                grantId, "tenant-a", 1L, "drv-1", "hubject",
                Set.of("CHARGING_AUTHORISATION"), Set.of("EMAID_CONTRACT_REF"),
                GrantStatus.ACTIVE, null, now, now.plusSeconds(3600), null, now);
        store.saveGrant(new PostgresRedisConsentStore.GrantRecord(gp, "mnd-1", "TR*EMS*1", 10000L, "jws"));

        PncConsentRevocationService.RevocationResult first = service.revoke(
                new PncConsentRevocationService.RevokeCommand("tenant-a", grantId, "DRIVER_REQ", "same-key"));
        assertThat(first.status()).isEqualTo(GrantStatus.REVOKED);
        assertThat(first.idempotentReplay()).isFalse();

        // Same key with DIFFERENT reason -> conflict, zero ledger corruption.
        assertThatThrownBy(() -> service.revoke(
                new PncConsentRevocationService.RevokeCommand("tenant-a", grantId, "DIFFERENT_REASON", "same-key")))
                .isInstanceOf(DecisionApiException.class)
                .satisfies(ex -> assertThat(((DecisionApiException) ex).status()).isEqualTo(HttpStatus.CONFLICT));

        List<RevocationAuditEntry> trail = service.getAuditTrail("tenant-a", grantId);
        assertThat(trail).hasSize(1);
        assertThat(service.verifyLedgerIntegrity("tenant-a")).isTrue();
    }
}
