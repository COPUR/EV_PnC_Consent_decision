package com.evpnc.consent.decision.service;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import com.evpnc.consent.decision.audit.AsyncDecisionAuditSink;
import com.evpnc.consent.decision.cache.BoundedDecisionCache;
import com.evpnc.consent.decision.config.DecisionSloConfig;
import com.evpnc.consent.decision.model.DecisionLoggedEvent;
import com.evpnc.consent.decision.model.DecisionOutcome;
import com.evpnc.consent.decision.model.DecisionReasonCode;
import com.evpnc.consent.decision.model.DecisionResponse;
import com.evpnc.consent.decision.model.GrantProjection;
import com.evpnc.consent.decision.model.GrantStatus;
import com.evpnc.consent.decision.model.SafeguardProjection;
import com.evpnc.consent.decision.model.SafeguardStatus;
import com.evpnc.consent.decision.projection.ConsentReadModelStore;
import io.micrometer.core.instrument.simple.SimpleMeterRegistry;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.Optional;
import java.util.Set;
import java.util.UUID;
import java.util.concurrent.atomic.AtomicBoolean;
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

    @Test
    void crossPartnerRevocationImmediatelyDeniesSiblingHubWhileAllowingReConsentAndOtherPurposes() {
        UUID sgHubject = UUID.randomUUID();
        UUID sgGireve = UUID.randomUUID();
        UUID gHubject = UUID.randomUUID();
        UUID gGireve = UUID.randomUUID();
        UUID gGireveOtherPurpose = UUID.randomUUID();

        store.upsertSafeguard(activeSafeguard(sgHubject, 1, clock.instant().plusSeconds(3600)));
        store.upsertSafeguard(new SafeguardProjection(
                sgGireve, TENANT, 1, "gireve", "FR", "KVKK_STANDARD_CONTRACT",
                SafeguardStatus.ACTIVE, "KVKK-SCC-2026-GIREVE",
                clock.instant().minusSeconds(60), clock.instant().plusSeconds(3600), clock.instant()));

        store.upsertGrant(activeGrant(gHubject, 1, sgHubject, Set.of("TOKEN_UID"),
                clock.instant().plusSeconds(3600)));
        store.upsertGrant(new GrantProjection(
                gGireve, TENANT, 1, DRIVER, "gireve",
                Set.of(PURPOSE), Set.of("TOKEN_UID"), GrantStatus.ACTIVE, sgGireve,
                clock.instant().minusSeconds(10), clock.instant().plusSeconds(3600), null, clock.instant()));
        store.upsertGrant(new GrantProjection(
                gGireveOtherPurpose, TENANT, 1, DRIVER, "gireve",
                Set.of("ROAMING_SESSION_AUTH"), Set.of("TOKEN_UID"), GrantStatus.ACTIVE, sgGireve,
                clock.instant().minusSeconds(10), clock.instant().plusSeconds(3600), null, clock.instant()));

        // Pre-warm cache with ALLOW on both hubject and gireve.
        assertThat(service.evaluate(new ConsentDecisionService.EvaluateCommand(
                TENANT, DRIVER, "hubject", PURPOSE, Set.of("TOKEN_UID"), "c1", null)).outcome())
                .isEqualTo(DecisionOutcome.ALLOW);
        assertThat(service.evaluate(new ConsentDecisionService.EvaluateCommand(
                TENANT, DRIVER, "gireve", PURPOSE, Set.of("TOKEN_UID"), "c2", null)).outcome())
                .isEqualTo(DecisionOutcome.ALLOW);
        assertThat(cache.size()).isEqualTo(2);

        // Revoke hubject grant only -> both hubject and gireve must immediately DENY / GRANT_REVOKED.
        clock.advance(Duration.ofSeconds(5));
        Instant revokeAt = clock.instant();
        store.upsertGrant(new GrantProjection(
                gHubject, TENANT, 2, DRIVER, "hubject",
                Set.of(PURPOSE), Set.of("TOKEN_UID"), GrantStatus.REVOKED, sgHubject,
                revokeAt.minusSeconds(15), revokeAt.plusSeconds(3600), revokeAt, revokeAt));

        DecisionResponse hubjectPost = service.evaluate(new ConsentDecisionService.EvaluateCommand(
                TENANT, DRIVER, "hubject", PURPOSE, Set.of("TOKEN_UID"), "c3", null));
        assertThat(hubjectPost.outcome()).isEqualTo(DecisionOutcome.DENY);
        assertThat(hubjectPost.reasonCode()).isEqualTo(DecisionReasonCode.GRANT_REVOKED);
        assertThat(hubjectPost.failClosed()).isTrue();
        assertThat(hubjectPost.ttlSeconds()).isZero();

        DecisionResponse girevePost = service.evaluate(new ConsentDecisionService.EvaluateCommand(
                TENANT, DRIVER, "gireve", PURPOSE, Set.of("TOKEN_UID"), "c4", null));
        assertThat(girevePost.outcome()).isEqualTo(DecisionOutcome.DENY);
        assertThat(girevePost.reasonCode()).isEqualTo(DecisionReasonCode.GRANT_REVOKED);
        assertThat(girevePost.failClosed()).isTrue();
        assertThat(girevePost.ttlSeconds()).isZero();

        // Unrelated purpose on gireve remains ALLOW.
        DecisionResponse otherPurposeResp = service.evaluate(new ConsentDecisionService.EvaluateCommand(
                TENANT, DRIVER, "gireve", "ROAMING_SESSION_AUTH", Set.of("TOKEN_UID"), "c5", null));
        assertThat(otherPurposeResp.outcome()).isEqualTo(DecisionOutcome.ALLOW);

        // Re-consenting strictly after revokeAt (grantedAt > revokedAt) restores ALLOW on same hub & sibling hub.
        clock.advance(Duration.ofSeconds(10));
        Instant reConsentAt = clock.instant();
        store.upsertGrant(new GrantProjection(
                UUID.randomUUID(), TENANT, 1, DRIVER, "hubject",
                Set.of(PURPOSE), Set.of("TOKEN_UID"), GrantStatus.ACTIVE, sgHubject,
                reConsentAt, reConsentAt.plusSeconds(3600), null, reConsentAt));
        DecisionResponse reConsentedSameHub = service.evaluate(new ConsentDecisionService.EvaluateCommand(
                TENANT, DRIVER, "hubject", PURPOSE, Set.of("TOKEN_UID"), "c6-same", null));
        assertThat(reConsentedSameHub.outcome()).isEqualTo(DecisionOutcome.ALLOW);

        store.upsertGrant(new GrantProjection(
                UUID.randomUUID(), TENANT, 1, DRIVER, "gireve",
                Set.of(PURPOSE), Set.of("TOKEN_UID"), GrantStatus.ACTIVE, sgGireve,
                reConsentAt, reConsentAt.plusSeconds(3600), null, reConsentAt));
        DecisionResponse reConsented = service.evaluate(new ConsentDecisionService.EvaluateCommand(
                TENANT, DRIVER, "gireve", PURPOSE, Set.of("TOKEN_UID"), "c6", null));
        assertThat(reConsented.outcome()).isEqualTo(DecisionOutcome.ALLOW);

        // Cross-tenant grantId overwrite is rejected fail-closed.
        assertThatThrownBy(() -> store.upsertGrant(new GrantProjection(
                gHubject, "tr-other-tenant", 3, DRIVER, "hubject",
                Set.of(PURPOSE), Set.of("TOKEN_UID"), GrantStatus.ACTIVE, sgHubject,
                reConsentAt, reConsentAt.plusSeconds(3600), null, reConsentAt)))
                .isInstanceOf(IllegalArgumentException.class)
                .hasMessageContaining("another tenant");
    }

    @Test
    void enforcesRedisRevocationMarkerAndFailsClosedOnLookupError() {
        UUID sgGireve = UUID.randomUUID();
        store.upsertSafeguard(new SafeguardProjection(
                sgGireve, TENANT, 1, "gireve", "FR", "KVKK_STANDARD_CONTRACT",
                SafeguardStatus.ACTIVE, "KVKK-SCC-2026-GIREVE",
                clock.instant().minusSeconds(60), clock.instant().plusSeconds(3600), clock.instant()));
        UUID gGireve = UUID.randomUUID();
        store.upsertGrant(new GrantProjection(
                gGireve, TENANT, 1, DRIVER, "gireve",
                Set.of(PURPOSE), Set.of("TOKEN_UID"), GrantStatus.ACTIVE, sgGireve,
                clock.instant().minusSeconds(30), clock.instant().plusSeconds(3600), null, clock.instant()));

        AtomicBoolean failRedis = new AtomicBoolean(false);
        UUID remoteRevokedId = UUID.randomUUID();
        ConsentDecisionService redisBacked = new ConsentDecisionService(
                store,
                cache,
                auditSink,
                clock,
                60,
                900,
                (t, d, p) -> {
                    if (failRedis.get()) {
                        throw new IllegalStateException("redis timeout");
                    }
                    return Optional.of(new ConsentDecisionService.RevocationMarker(
                            remoteRevokedId, 2L, clock.instant()));
                });

        DecisionResponse deniedByMarker = redisBacked.evaluate(new ConsentDecisionService.EvaluateCommand(
                TENANT, DRIVER, "gireve", PURPOSE, Set.of("TOKEN_UID"), "c-redis-1", null));
        assertThat(deniedByMarker.outcome()).isEqualTo(DecisionOutcome.DENY);
        assertThat(deniedByMarker.reasonCode()).isEqualTo(DecisionReasonCode.GRANT_REVOKED);

        failRedis.set(true);
        DecisionResponse failedClosed = redisBacked.evaluate(new ConsentDecisionService.EvaluateCommand(
                TENANT, DRIVER, "gireve", PURPOSE, Set.of("TOKEN_UID"), "c-redis-2", null));
        assertThat(failedClosed.outcome()).isEqualTo(DecisionOutcome.DENY);
        assertThat(failedClosed.reasonCode()).isEqualTo(DecisionReasonCode.PDP_UNAVAILABLE_FAIL_CLOSED);
        assertThat(failedClosed.failClosed()).isTrue();
    }

    @Test
    void cacheKillSwitchBypassesCacheAndRecordsBypassAndFailClosedMetrics() {
        UUID safeguardId = UUID.randomUUID();
        UUID grantId = UUID.randomUUID();
        store.upsertSafeguard(activeSafeguard(safeguardId, 1, clock.instant().plusSeconds(3600)));
        store.upsertGrant(activeGrant(grantId, 1, safeguardId, Set.of("TOKEN_UID"),
                clock.instant().plusSeconds(3600)));

        SimpleMeterRegistry registry = new SimpleMeterRegistry();
        AtomicBoolean failLookup = new AtomicBoolean(false);
        ConsentDecisionService bypassService = new ConsentDecisionService(
                store,
                cache,
                auditSink,
                clock,
                60,
                900,
                (t, d, p) -> {
                    if (failLookup.get()) {
                        throw new IllegalStateException("downstream timeout");
                    }
                    return Optional.empty();
                },
                false,
                registry);

        assertThat(bypassService.isCacheEnabled()).isFalse();

        DecisionResponse first = bypassService.evaluate(new ConsentDecisionService.EvaluateCommand(
                TENANT, DRIVER, HUB, PURPOSE, Set.of("TOKEN_UID"), "corr-bypass-1", null));
        DecisionResponse second = bypassService.evaluate(new ConsentDecisionService.EvaluateCommand(
                TENANT, DRIVER, HUB, PURPOSE, Set.of("TOKEN_UID"), "corr-bypass-2", null));

        assertThat(first.outcome()).isEqualTo(DecisionOutcome.ALLOW);
        assertThat(first.cacheHit()).isFalse();
        assertThat(second.outcome()).isEqualTo(DecisionOutcome.ALLOW);
        assertThat(second.cacheHit()).isFalse();
        assertThat(cache.size()).isZero();

        failLookup.set(true);
        DecisionResponse failed = bypassService.evaluate(new ConsentDecisionService.EvaluateCommand(
                TENANT, DRIVER, HUB, PURPOSE, Set.of("TOKEN_UID"), "corr-bypass-3", null));
        assertThat(failed.outcome()).isEqualTo(DecisionOutcome.DENY);
        assertThat(failed.failClosed()).isTrue();
        assertThat(failed.reasonCode()).isEqualTo(DecisionReasonCode.PDP_UNAVAILABLE_FAIL_CLOSED);

        assertThat(registry.get(ConsentDecisionService.METRIC_CACHE_BYPASS).counter().count())
                .isEqualTo(3.0d);
        assertThat(registry.get(ConsentDecisionService.METRIC_CACHE_HIT).counter().count())
                .isZero();
        assertThat(registry.get(ConsentDecisionService.METRIC_READ_MODEL_LOOKUPS).counter().count())
                .isEqualTo(3.0d);
        assertThat(registry.get(ConsentDecisionService.METRIC_FAIL_CLOSED)
                .tag("reason", DecisionReasonCode.PDP_UNAVAILABLE_FAIL_CLOSED.name())
                .counter()
                .count()).isEqualTo(1.0d);
        assertThat(registry.get(ConsentDecisionService.METRIC_EVALUATE_LATENCY)
                .tag("outcome", "ALLOW")
                .tag("cache", "bypass")
                .timer()
                .count()).isEqualTo(2L);
        assertThat(registry.get(ConsentDecisionService.METRIC_EVALUATE_LATENCY)
                .tag("outcome", "DENY")
                .tag("cache", "bypass")
                .timer()
                .count()).isEqualTo(1L);
    }

    @Test
    void decisionSloConfigValidatesPositiveBudgets() {
        DecisionSloConfig valid = new DecisionSloConfig(true, 50.0d, 1000);
        assertThat(valid.cacheEnabled()).isTrue();
        assertThat(valid.p95BudgetMs()).isEqualTo(50.0d);
        assertThat(valid.minThroughputRps()).isEqualTo(1000);

        assertThatThrownBy(() -> new DecisionSloConfig(true, 0.0d, 1000))
                .isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> new DecisionSloConfig(true, Double.NaN, 1000))
                .isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> new DecisionSloConfig(true, Double.POSITIVE_INFINITY, 1000))
                .isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> new DecisionSloConfig(true, 50.0d, 0))
                .isInstanceOf(IllegalArgumentException.class);
    }

    @Test
    void coversRevocationPrecedenceExpirySafeguardFailuresAndValidationBranches() {
        UUID sgId = UUID.randomUUID();
        UUID grantId = UUID.randomUUID();
        Instant now = clock.instant();

        // No grant, but another active purpose exists -> PURPOSE_NOT_CONSENTED.
        store.upsertSafeguard(activeSafeguard(sgId, 1, now.plusSeconds(3600)));
        store.upsertGrant(new GrantProjection(
                UUID.randomUUID(), TENANT, 1, DRIVER, HUB,
                Set.of("OTHER_PURPOSE"), Set.of("TOKEN_UID"), GrantStatus.ACTIVE, sgId,
                now.minusSeconds(10), now.plusSeconds(3600), null, now));
        DecisionResponse purposeDenied = evaluate(Set.of("TOKEN_UID"));
        assertThat(purposeDenied.reasonCode()).isEqualTo(DecisionReasonCode.PURPOSE_NOT_CONSENTED);

        // No grant for purpose, but Redis revocation marker exists -> GRANT_REVOKED.
        UUID remoteRevId = UUID.randomUUID();
        ConsentDecisionService withRedisMarker = new ConsentDecisionService(
                store, cache, auditSink, clock, 60, 900,
                (t, d, p) -> Optional.of(new ConsentDecisionService.RevocationMarker(remoteRevId, 2L, now)));
        DecisionResponse markerNoGrant = withRedisMarker.evaluate(new ConsentDecisionService.EvaluateCommand(
                TENANT, "drv-marker-only", HUB, PURPOSE, Set.of("TOKEN_UID"), null, null));
        assertThat(markerNoGrant.reasonCode()).isEqualTo(DecisionReasonCode.GRANT_REVOKED);
        assertThat(markerNoGrant.grantId()).isEqualTo(remoteRevId);

        // Both local revocation and newer Redis revocation marker -> picks newer marker timestamp.
        UUID localRevId = UUID.randomUUID();
        store.upsertGrant(new GrantProjection(
                localRevId, TENANT, 2, "drv-both-rev", HUB,
                Set.of(PURPOSE), Set.of("TOKEN_UID"), GrantStatus.REVOKED, sgId,
                now.minusSeconds(100), now.plusSeconds(3600), now.minusSeconds(20), now.minusSeconds(20)));
        ConsentDecisionService withNewerRedis = new ConsentDecisionService(
                store, cache, auditSink, clock, 60, 900,
                (t, d, p) -> Optional.of(new ConsentDecisionService.RevocationMarker(
                        remoteRevId, 3L, now.plusSeconds(5))));
        DecisionResponse newerRev = withNewerRedis.evaluate(new ConsentDecisionService.EvaluateCommand(
                TENANT, "drv-both-rev", "other-hub", PURPOSE, Set.of("TOKEN_UID"), "c-both-1", null));
        assertThat(newerRev.reasonCode()).isEqualTo(DecisionReasonCode.GRANT_REVOKED);
        assertThat(newerRev.grantId()).isEqualTo(remoteRevId);

        // Local revocation newer than Redis marker -> keeps local revocation grantId.
        ConsentDecisionService withOlderRedis = new ConsentDecisionService(
                store, cache, auditSink, clock, 60, 900,
                (t, d, p) -> Optional.of(new ConsentDecisionService.RevocationMarker(
                        remoteRevId, 1L, now.minusSeconds(50))));
        DecisionResponse localNewer = withOlderRedis.evaluate(new ConsentDecisionService.EvaluateCommand(
                TENANT, "drv-both-rev", "other-hub", PURPOSE, Set.of("TOKEN_UID"), "c-both-2", null));
        assertThat(localNewer.reasonCode()).isEqualTo(DecisionReasonCode.GRANT_REVOKED);
        assertThat(localNewer.grantId()).isEqualTo(localRevId);

        // Expired grant fails closed with GRANT_EXPIRED.
        store.upsertGrant(activeGrant(grantId, 1, sgId, Set.of("TOKEN_UID"), now.minusSeconds(1)));
        assertThat(evaluate(Set.of("TOKEN_UID")).reasonCode()).isEqualTo(DecisionReasonCode.GRANT_EXPIRED);

        // Missing safeguard -> NO_VALID_SAFEGUARD.
        UUID noSgGrant = UUID.randomUUID();
        store.upsertGrant(new GrantProjection(
                noSgGrant, TENANT, 1, "drv-nosg", "unknown-hub",
                Set.of(PURPOSE), Set.of("TOKEN_UID"), GrantStatus.ACTIVE, null,
                now.minusSeconds(10), now.plusSeconds(3600), null, now));
        DecisionResponse missingSg = service.evaluate(new ConsentDecisionService.EvaluateCommand(
                TENANT, "drv-nosg", "unknown-hub", PURPOSE, Set.of("TOKEN_UID"), "c-nosg", null));
        assertThat(missingSg.reasonCode()).isEqualTo(DecisionReasonCode.NO_VALID_SAFEGUARD);

        // Revoked, expired, and future-effective safeguards map to exact fail-closed reason codes.
        UUID revSgId = UUID.randomUUID();
        store.upsertSafeguard(new SafeguardProjection(
                revSgId, TENANT, 1, "hub-rev", "DE", "SCC", SafeguardStatus.REVOKED, "R1",
                now.minusSeconds(60), now.plusSeconds(3600), now));
        store.upsertGrant(new GrantProjection(
                UUID.randomUUID(), TENANT, 1, "drv-sgs", "hub-rev",
                Set.of(PURPOSE), Set.of("TOKEN_UID"), GrantStatus.ACTIVE, revSgId,
                now.minusSeconds(10), now.plusSeconds(3600), null, now));
        assertThat(service.evaluate(new ConsentDecisionService.EvaluateCommand(
                TENANT, "drv-sgs", "hub-rev", PURPOSE, Set.of("TOKEN_UID"), "c-sg1", null)).reasonCode())
                .isEqualTo(DecisionReasonCode.SAFEGUARD_REVOKED);

        UUID expSgId = UUID.randomUUID();
        store.upsertSafeguard(new SafeguardProjection(
                expSgId, TENANT, 1, "hub-exp", "DE", "SCC", SafeguardStatus.ACTIVE, "R2",
                now.minusSeconds(60), now.minusSeconds(5), now));
        store.upsertGrant(new GrantProjection(
                UUID.randomUUID(), TENANT, 1, "drv-sgs", "hub-exp",
                Set.of(PURPOSE), Set.of("TOKEN_UID"), GrantStatus.ACTIVE, expSgId,
                now.minusSeconds(10), now.plusSeconds(3600), null, now));
        assertThat(service.evaluate(new ConsentDecisionService.EvaluateCommand(
                TENANT, "drv-sgs", "hub-exp", PURPOSE, Set.of("TOKEN_UID"), "c-sg2", null)).reasonCode())
                .isEqualTo(DecisionReasonCode.SAFEGUARD_EXPIRED);

        UUID futureSgId = UUID.randomUUID();
        store.upsertSafeguard(new SafeguardProjection(
                futureSgId, TENANT, 1, "hub-fut", "DE", "SCC", SafeguardStatus.ACTIVE, "R3",
                now.plusSeconds(600), now.plusSeconds(3600), now));
        store.upsertGrant(new GrantProjection(
                UUID.randomUUID(), TENANT, 1, "drv-sgs", "hub-fut",
                Set.of(PURPOSE), Set.of("TOKEN_UID"), GrantStatus.ACTIVE, futureSgId,
                now.minusSeconds(10), now.plusSeconds(3600), null, now));
        assertThat(service.evaluate(new ConsentDecisionService.EvaluateCommand(
                TENANT, "drv-sgs", "hub-fut", PURPOSE, Set.of("TOKEN_UID"), "c-sg3", null)).reasonCode())
                .isEqualTo(DecisionReasonCode.NO_VALID_SAFEGUARD);

        // Input validation & model guards.
        assertThatThrownBy(() -> service.evaluate(new ConsentDecisionService.EvaluateCommand(
                " ", DRIVER, HUB, PURPOSE, Set.of("TOKEN_UID"), "c", null)))
                .isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> service.evaluate(new ConsentDecisionService.EvaluateCommand(
                TENANT, DRIVER, HUB, PURPOSE, Set.of(" "), "c", null)))
                .isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> service.evaluate(new ConsentDecisionService.EvaluateCommand(
                TENANT, DRIVER, HUB, PURPOSE, Set.of(), "c", null)))
                .isInstanceOf(IllegalArgumentException.class);

        DecisionResponse nullCats = new DecisionResponse(
                UUID.randomUUID(), TENANT, DRIVER, HUB, PURPOSE, null,
                DecisionOutcome.DENY, DecisionReasonCode.NO_ACTIVE_GRANT, "none", 0, true, false,
                now, now, null, null, "v1", "c");
        assertThat(nullCats.requestedDataCategories()).isEmpty();
        assertThatThrownBy(() -> new SafeguardProjection(
                UUID.randomUUID(), TENANT, 0L, HUB, "DE", "SCC", SafeguardStatus.ACTIVE, "R", now, now, now))
                .isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> new SafeguardProjection(
                UUID.randomUUID(), " ", 1L, HUB, "DE", "SCC", SafeguardStatus.ACTIVE, "R", now, now, now))
                .isInstanceOf(IllegalArgumentException.class);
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
