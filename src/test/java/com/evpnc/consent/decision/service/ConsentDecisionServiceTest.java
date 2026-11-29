package com.evpnc.consent.decision.service;

import static org.assertj.core.api.Assertions.assertThat;

import com.evpnc.consent.decision.audit.AsyncDecisionAuditSink;
import com.evpnc.consent.decision.cache.BoundedDecisionCache;
import com.evpnc.consent.decision.model.DecisionLoggedEvent;
import com.evpnc.consent.decision.model.DecisionOutcome;
import com.evpnc.consent.decision.model.DecisionReasonCode;
import com.evpnc.consent.decision.model.DecisionResponse;
import com.evpnc.consent.decision.model.GrantProjection;
import com.evpnc.consent.decision.model.GrantStatus;
import com.evpnc.consent.decision.model.SafeguardProjection;
import com.evpnc.consent.decision.model.SafeguardStatus;
import com.evpnc.consent.decision.projection.ConsentReadModelStore;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.Set;
import java.util.UUID;
import java.util.concurrent.atomic.AtomicReference;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

class ConsentDecisionServiceTest {

    private static final String TENANT = "tr-evpnc-emsp-01";
    private static final String DRIVER = "drv_alpha_001";
    private static final String HUB = "hubject";
    private static final String PURPOSE = "ROAMING_TOKEN_SYNC";

    private MutableClock clock;
    private BoundedDecisionCache cache;
    private ConsentReadModelStore store;
    private AsyncDecisionAuditSink auditSink;
    private ConsentDecisionService service;

    @BeforeEach
    void setUp() {
        clock = new MutableClock(Instant.parse("2026-11-30T10:00:00Z"));
        cache = new BoundedDecisionCache(2, clock);
        store = new ConsentReadModelStore(cache);
        auditSink = new AsyncDecisionAuditSink(100);
        service = new ConsentDecisionService(store, cache, auditSink, clock, 60, 900);
    }

    @AfterEach
    void tearDown() {
        auditSink.close();
    }

    @Test
    void failClosedDenyWhenNoGrantExists() {
        DecisionResponse response = evaluate(Set.of("TOKEN_UID"));
        assertThat(response.outcome()).isEqualTo(DecisionOutcome.DENY);
        assertThat(response.failClosed()).isTrue();
        assertThat(response.ttlSeconds()).isZero();
        assertThat(response.reasonCode()).isEqualTo(DecisionReasonCode.NO_ACTIVE_GRANT);
        assertThat(cache.size()).isZero();
    }

    @Test
    void allowWhenGrantAndSafeguardValidThenImmediatelyInvalidateOnRevocation() throws Exception {
        UUID safeguardId = UUID.randomUUID();
        UUID grantId = UUID.randomUUID();
        store.upsertSafeguard(activeSafeguard(safeguardId, 1, clock.instant().plusSeconds(3600)));
        store.upsertGrant(activeGrant(grantId, 1, safeguardId, Set.of("TOKEN_UID", "EMAID_CONTRACT_REF"),
                clock.instant().plusSeconds(3600)));

        DecisionResponse first = evaluate(Set.of("TOKEN_UID"));
        assertThat(first.outcome()).isEqualTo(DecisionOutcome.ALLOW);
        assertThat(first.failClosed()).isFalse();
        assertThat(first.cacheHit()).isFalse();
        assertThat(first.ttlSeconds()).isEqualTo(60);

        DecisionResponse second = evaluate(Set.of("TOKEN_UID"));
        assertThat(second.outcome()).isEqualTo(DecisionOutcome.ALLOW);
        assertThat(second.cacheHit()).isTrue();

        // Revoke grant -> cache must be immediately invalidated and subsequent evaluation must DENY.
        store.upsertGrant(new GrantProjection(
                grantId, TENANT, 2, DRIVER, HUB,
                Set.of(PURPOSE), Set.of("TOKEN_UID", "EMAID_CONTRACT_REF"),
                GrantStatus.REVOKED, safeguardId,
                clock.instant().minusSeconds(60), clock.instant().plusSeconds(3600),
                clock.instant(), clock.instant()));

        DecisionResponse afterRevoke = evaluate(Set.of("TOKEN_UID"));
        assertThat(afterRevoke.outcome()).isEqualTo(DecisionOutcome.DENY);
        assertThat(afterRevoke.failClosed()).isTrue();
        assertThat(afterRevoke.reasonCode()).isEqualTo(DecisionReasonCode.GRANT_REVOKED);

        // Stale older version ACTIVE event must NOT resurrect the revoked grant.
        store.upsertGrant(activeGrant(grantId, 1, safeguardId, Set.of("TOKEN_UID"),
                clock.instant().plusSeconds(3600)));
        DecisionResponse afterStale = evaluate(Set.of("TOKEN_UID"));
        assertThat(afterStale.outcome()).isEqualTo(DecisionOutcome.DENY);
        assertThat(afterStale.reasonCode()).isEqualTo(DecisionReasonCode.GRANT_REVOKED);

        // Wait briefly for virtual-thread async audit sink to flush.
        awaitAuditCount(4);
        DecisionLoggedEvent logged = auditSink.recentEvents().getFirst();
        assertThat(logged.headers()).containsKeys(
                "ce_id", "ce_specversion", "ce_type", "ce_source", "ce_time",
                "ce_subject", "traceparent", "correlationid", "dataclass", "tenant_id");
        assertThat(logged.headers().get("ce_type")).isEqualTo(DecisionLoggedEvent.TOPIC);
        assertThat(logged.headers().get("ce_source")).isEqualTo(DecisionLoggedEvent.CE_SOURCE);
    }

    @Test
    void enforcesCategorySubsetRcGate003AndSafeguardRcSfg001() {
        UUID safeguardId = UUID.randomUUID();
        UUID grantId = UUID.randomUUID();
        store.upsertSafeguard(activeSafeguard(safeguardId, 1, clock.instant().plusSeconds(3600)));
        store.upsertGrant(activeGrant(grantId, 1, safeguardId, Set.of("TOKEN_UID"),
                clock.instant().plusSeconds(3600)));

        // Category subset violation (RC-GATE-003)
        DecisionResponse extraCat = evaluate(Set.of("TOKEN_UID", "CDR_SETTLEMENT_DATA"));
        assertThat(extraCat.outcome()).isEqualTo(DecisionOutcome.DENY);
        assertThat(extraCat.reasonCode()).isEqualTo(DecisionReasonCode.DATA_CATEGORY_NOT_CONSENTED);

        // Allowed subset populates cache
        assertThat(evaluate(Set.of("TOKEN_UID")).outcome()).isEqualTo(DecisionOutcome.ALLOW);

        // Suspending safeguard invalidates cache immediately (RC-SFG-001)
        store.upsertSafeguard(new SafeguardProjection(
                safeguardId, TENANT, 2, HUB, "DE", "KVKK_STANDARD_CONTRACT",
                SafeguardStatus.SUSPENDED, "KVKK-SCC-2026-001",
                clock.instant().minusSeconds(60), clock.instant().plusSeconds(3600), clock.instant()));

        DecisionResponse suspended = evaluate(Set.of("TOKEN_UID"));
        assertThat(suspended.outcome()).isEqualTo(DecisionOutcome.DENY);
        assertThat(suspended.reasonCode()).isEqualTo(DecisionReasonCode.SAFEGUARD_SUSPENDED);
    }

    @Test
    void boundedLruEvictionAndTtlExpiryWorkCorrectly() {
        UUID safeguardId = UUID.randomUUID();
        store.upsertSafeguard(activeSafeguard(safeguardId, 1, clock.instant().plusSeconds(3600)));
        store.upsertGrant(activeGrant(UUID.randomUUID(), 1, safeguardId, Set.of("TOKEN_UID"),
                clock.instant().plusSeconds(3600)));
        store.upsertGrant(new GrantProjection(
                UUID.randomUUID(), TENANT, 1, "drv_beta_002", HUB,
                Set.of(PURPOSE), Set.of("TOKEN_UID"), GrantStatus.ACTIVE, safeguardId,
                clock.instant(), clock.instant().plusSeconds(3600), null, clock.instant()));
        store.upsertGrant(new GrantProjection(
                UUID.randomUUID(), TENANT, 1, "drv_gamma_003", HUB,
                Set.of(PURPOSE), Set.of("TOKEN_UID"), GrantStatus.ACTIVE, safeguardId,
                clock.instant(), clock.instant().plusSeconds(3600), null, clock.instant()));

        // Cache maxEntries = 2 -> adding 3rd driver evicts oldest entry.
        evaluateForDriver(DRIVER, Set.of("TOKEN_UID"));
        evaluateForDriver("drv_beta_002", Set.of("TOKEN_UID"));
        evaluateForDriver("drv_gamma_003", Set.of("TOKEN_UID"));
        assertThat(cache.size()).isEqualTo(2);

        // Advancing clock past TTL expires cached entry.
        clock.advance(Duration.ofSeconds(65));
        DecisionResponse afterExpiry = evaluateForDriver("drv_gamma_003", Set.of("TOKEN_UID"));
        assertThat(afterExpiry.outcome()).isEqualTo(DecisionOutcome.ALLOW);
        assertThat(afterExpiry.cacheHit()).isFalse();
    }

    private DecisionResponse evaluate(Set<String> categories) {
        return evaluateForDriver(DRIVER, categories);
    }

    private DecisionResponse evaluateForDriver(String driverRef, Set<String> categories) {
        return service.evaluate(new ConsentDecisionService.EvaluateCommand(
                TENANT, driverRef, HUB, PURPOSE, categories, "corr-test-0001", null));
    }

    private GrantProjection activeGrant(UUID grantId, long version, UUID safeguardId,
            Set<String> categories, Instant expiresAt) {
        return new GrantProjection(
                grantId, TENANT, version, DRIVER, HUB,
                Set.of(PURPOSE), categories, GrantStatus.ACTIVE, safeguardId,
                clock.instant().minusSeconds(10), expiresAt, null, clock.instant());
    }

    private SafeguardProjection activeSafeguard(UUID safeguardId, long version, Instant expiresAt) {
        return new SafeguardProjection(
                safeguardId, TENANT, version, HUB, "DE", "KVKK_STANDARD_CONTRACT",
                SafeguardStatus.ACTIVE, "KVKK-SCC-2026-001",
                clock.instant().minusSeconds(60), expiresAt, clock.instant());
    }

    private void awaitAuditCount(long expected) throws InterruptedException {
        long deadline = System.currentTimeMillis() + 2000;
        while (auditSink.totalPublishedCount() < expected && System.currentTimeMillis() < deadline) {
            Thread.sleep(10);
        }
        assertThat(auditSink.totalPublishedCount()).isGreaterThanOrEqualTo(expected);
    }

    private static final class MutableClock extends Clock {
        private final AtomicReference<Instant> current;

        private MutableClock(Instant initial) {
            this.current = new AtomicReference<>(initial);
        }

        void advance(Duration delta) {
            current.updateAndGet(now -> now.plus(delta));
        }

        @Override
        public java.time.ZoneId getZone() {
            return ZoneOffset.UTC;
        }

        @Override
        public Clock withZone(java.time.ZoneId zone) {
            return this;
        }

        @Override
        public Instant instant() {
            return current.get();
        }
    }
}
