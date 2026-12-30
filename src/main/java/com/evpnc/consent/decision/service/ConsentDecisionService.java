package com.evpnc.consent.decision.service;

import com.evpnc.consent.decision.audit.DecisionAuditSink;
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
import io.micrometer.core.instrument.Counter;
import io.micrometer.core.instrument.MeterRegistry;
import io.micrometer.core.instrument.Timer;
import io.micrometer.core.instrument.simple.SimpleMeterRegistry;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.Locale;
import java.util.Objects;
import java.util.Optional;
import java.util.Set;
import java.util.UUID;
import java.util.concurrent.TimeUnit;
import java.util.stream.Collectors;

/**
 * Fail-closed Roaming PDP service enforcing active grant, category subset ({@code RC-GATE-003}),
 * and KVKK cross-border transfer safeguard ({@code RC-SFG-001}) invariants.
 */
public class ConsentDecisionService {

    public static final String POLICY_VERSION = "v1.0.0";
    public static final String METRIC_EVALUATE_LATENCY = "evpnc.decision.evaluate.latency";
    public static final String METRIC_CACHE_HIT = "evpnc.decision.cache.hit";
    public static final String METRIC_CACHE_MISS = "evpnc.decision.cache.miss";
    public static final String METRIC_CACHE_BYPASS = "evpnc.decision.cache.bypass";
    public static final String METRIC_FAIL_CLOSED = "evpnc.decision.fail_closed";
    public static final String METRIC_READ_MODEL_LOOKUPS = "evpnc.decision.read_model.lookups";

    private static final String CACHE_HIT = "hit";
    private static final String CACHE_MISS = "miss";
    private static final String CACHE_BYPASS = "bypass";

    private final ConsentReadModelStore readModelStore;
    private final BoundedDecisionCache cache;
    private final DecisionAuditSink auditSink;
    private final Clock clock;
    private final int defaultTtlSeconds;
    private final int maxTtlSeconds;
    private final RevocationMarkerLookup revocationMarkerLookup;
    private final boolean cacheEnabled;
    private final MeterRegistry meterRegistry;
    private final Counter cacheHitCounter;
    private final Counter cacheMissCounter;
    private final Counter cacheBypassCounter;
    private final Counter readModelLookupsCounter;
    private final Timer allowHitTimer;
    private final Timer allowMissTimer;
    private final Timer allowBypassTimer;
    private final Timer denyMissTimer;
    private final Timer denyBypassTimer;

    public ConsentDecisionService(
            ConsentReadModelStore readModelStore,
            BoundedDecisionCache cache,
            DecisionAuditSink auditSink,
            Clock clock,
            int defaultTtlSeconds,
            int maxTtlSeconds) {
        this(readModelStore, cache, auditSink, clock, defaultTtlSeconds, maxTtlSeconds,
                (t, d, p) -> Optional.empty(), true, new SimpleMeterRegistry());
    }

    public ConsentDecisionService(
            ConsentReadModelStore readModelStore,
            BoundedDecisionCache cache,
            DecisionAuditSink auditSink,
            Clock clock,
            int defaultTtlSeconds,
            int maxTtlSeconds,
            RevocationMarkerLookup revocationMarkerLookup) {
        this(readModelStore, cache, auditSink, clock, defaultTtlSeconds, maxTtlSeconds,
                revocationMarkerLookup, true, new SimpleMeterRegistry());
    }

    public ConsentDecisionService(
            ConsentReadModelStore readModelStore,
            BoundedDecisionCache cache,
            DecisionAuditSink auditSink,
            Clock clock,
            int defaultTtlSeconds,
            int maxTtlSeconds,
            RevocationMarkerLookup revocationMarkerLookup,
            boolean cacheEnabled,
            MeterRegistry meterRegistry) {
        this.readModelStore = Objects.requireNonNull(readModelStore, "readModelStore must not be null");
        this.cache = Objects.requireNonNull(cache, "cache must not be null");
        this.auditSink = Objects.requireNonNull(auditSink, "auditSink must not be null");
        this.clock = Objects.requireNonNull(clock, "clock must not be null");
        this.defaultTtlSeconds = Math.max(1, defaultTtlSeconds);
        this.maxTtlSeconds = Math.max(1, Math.min(900, maxTtlSeconds));
        this.revocationMarkerLookup = revocationMarkerLookup != null
                ? revocationMarkerLookup
                : (t, d, p) -> Optional.empty();
        this.cacheEnabled = cacheEnabled;
        this.meterRegistry = meterRegistry != null ? meterRegistry : new SimpleMeterRegistry();
        this.cacheHitCounter = Counter.builder(METRIC_CACHE_HIT)
                .description("Number of PDP evaluations satisfied from decision cache")
                .register(this.meterRegistry);
        this.cacheMissCounter = Counter.builder(METRIC_CACHE_MISS)
                .description("Number of PDP evaluations missing decision cache")
                .register(this.meterRegistry);
        this.cacheBypassCounter = Counter.builder(METRIC_CACHE_BYPASS)
                .description("Number of PDP evaluations bypassing cache via kill-switch")
                .register(this.meterRegistry);
        this.readModelLookupsCounter = Counter.builder(METRIC_READ_MODEL_LOOKUPS)
                .description("Number of PDP evaluations querying the consent read-model store")
                .register(this.meterRegistry);
        this.allowHitTimer = registerLatencyTimer(DecisionOutcome.ALLOW, CACHE_HIT);
        this.allowMissTimer = registerLatencyTimer(DecisionOutcome.ALLOW, CACHE_MISS);
        this.allowBypassTimer = registerLatencyTimer(DecisionOutcome.ALLOW, CACHE_BYPASS);
        this.denyMissTimer = registerLatencyTimer(DecisionOutcome.DENY, CACHE_MISS);
        this.denyBypassTimer = registerLatencyTimer(DecisionOutcome.DENY, CACHE_BYPASS);
    }

    public boolean isCacheEnabled() {
        return cacheEnabled;
    }

    private Timer registerLatencyTimer(DecisionOutcome outcome, String cacheMode) {
        return Timer.builder(METRIC_EVALUATE_LATENCY)
                .description("Roaming PDP decision evaluation latency")
                .tag("outcome", outcome.name())
                .tag("cache", cacheMode)
                .register(this.meterRegistry);
    }

    public DecisionResponse evaluate(EvaluateCommand command) {
        Objects.requireNonNull(command, "command must not be null");
        String tenantId = normalizeRequired(command.tenantId(), "tenantId").toLowerCase(Locale.ROOT);
        String driverRef = normalizeRequired(command.driverRef(), "driverRef");
        String hubId = normalizeRequired(command.hubId(), "hubId").toLowerCase(Locale.ROOT);
        String purposeCode = normalizeRequired(command.purposeCode(), "purposeCode").toUpperCase(Locale.ROOT);
        Set<String> requestedCategories = normalizeCategories(command.requestedDataCategories());
        String correlationId = (command.correlationId() == null || command.correlationId().isBlank())
                ? UUID.randomUUID().toString()
                : command.correlationId().trim();

        long startNanos = System.nanoTime();
        Instant now = clock.instant();
        DecisionResponse response;
        String cacheMode = cacheEnabled ? CACHE_MISS : CACHE_BYPASS;
        try {
            EvaluationOutcome evaluated = evaluateInternal(
                    tenantId,
                    driverRef,
                    hubId,
                    purposeCode,
                    requestedCategories,
                    correlationId,
                    now);
            response = evaluated.response();
            cacheMode = evaluated.cacheMode();
        } catch (RuntimeException ex) {
            response = deny(
                    tenantId,
                    driverRef,
                    hubId,
                    purposeCode,
                    requestedCategories,
                    DecisionReasonCode.PDP_UNAVAILABLE_FAIL_CLOSED,
                    "Fail-closed denial triggered by PDP evaluation error",
                    null,
                    null,
                    correlationId,
                    now);
        }

        recordMetrics(response, cacheMode, System.nanoTime() - startNanos);
        auditSink.publishAsync(DecisionLoggedEvent.fromDecision(
                response, command.traceparent(), command.mandateId()));
        return response;
    }

    private void recordMetrics(DecisionResponse response, String cacheMode, long elapsedNanos) {
        if (response.failClosed()) {
            meterRegistry.counter(METRIC_FAIL_CLOSED, "reason", response.reasonCode().name()).increment();
        }
        Timer timer;
        if (response.outcome() == DecisionOutcome.ALLOW) {
            if (CACHE_HIT.equals(cacheMode)) {
                timer = allowHitTimer;
            } else if (CACHE_BYPASS.equals(cacheMode)) {
                timer = allowBypassTimer;
            } else {
                timer = allowMissTimer;
            }
        } else {
            timer = CACHE_BYPASS.equals(cacheMode) ? denyBypassTimer : denyMissTimer;
        }
        timer.record(elapsedNanos, TimeUnit.NANOSECONDS);
    }

    private EvaluationOutcome evaluateInternal(
            String tenantId,
            String driverRef,
            String hubId,
            String purposeCode,
            Set<String> requestedCategories,
            String correlationId,
            Instant now) {
        if (cacheEnabled) {
            Optional<BoundedDecisionCache.CachedDecision> cached = cache.get(
                    tenantId,
                    driverRef,
                    hubId,
                    purposeCode,
                    requestedCategories);
            if (cached.isPresent()) {
                cacheHitCounter.increment();
                DecisionResponse hit = cached.get().response();
                int remaining = (int) Math.max(1L, Duration.between(now, cached.get().expiresAt()).toSeconds());
                return new EvaluationOutcome(new DecisionResponse(
                        UUID.randomUUID(),
                        hit.tenantId(),
                        hit.driverRef(),
                        hit.hubId(),
                        hit.purposeCode(),
                        hit.requestedDataCategories(),
                        DecisionOutcome.ALLOW,
                        DecisionReasonCode.GRANT_AND_SAFEGUARD_VALID,
                        hit.reasonDetail(),
                        Math.min(hit.ttlSeconds(), remaining),
                        false,
                        true,
                        now,
                        cached.get().expiresAt(),
                        hit.grantId(),
                        hit.safeguardId(),
                        POLICY_VERSION,
                        correlationId), CACHE_HIT);
            }
            cacheMissCounter.increment();
        } else {
            cacheBypassCounter.increment();
        }

        String missMode = cacheEnabled ? CACHE_MISS : CACHE_BYPASS;
        readModelLookupsCounter.increment();
        long startEpoch = cacheEnabled ? cache.currentEpoch() : 0L;
        Optional<GrantProjection> maybeGrant = readModelStore.findLatestGrant(
                tenantId,
                driverRef,
                hubId,
                purposeCode);
        RevocationContext revCtx = resolveRevocation(tenantId, driverRef, purposeCode);
        if (maybeGrant.isEmpty()) {
            if (revCtx != null) {
                return new EvaluationOutcome(deny(
                        tenantId,
                        driverRef,
                        hubId,
                        purposeCode,
                        requestedCategories,
                        DecisionReasonCode.GRANT_REVOKED,
                        "Consent grant was revoked",
                        revCtx.grantId(),
                        revCtx.safeguardId(),
                        correlationId,
                        now), missMode);
            }
            boolean otherPurpose = readModelStore.hasOtherActivePurposeGrant(
                    tenantId,
                    driverRef,
                    hubId,
                    purposeCode,
                    now);
            DecisionReasonCode reason = otherPurpose
                    ? DecisionReasonCode.PURPOSE_NOT_CONSENTED
                    : DecisionReasonCode.NO_ACTIVE_GRANT;
            String detail = otherPurpose
                    ? "Driver has no consent grant for purpose: " + purposeCode
                    : "No active consent grant found for driver, hub, and purpose";
            return new EvaluationOutcome(deny(
                    tenantId,
                    driverRef,
                    hubId,
                    purposeCode,
                    requestedCategories,
                    reason,
                    detail,
                    null,
                    null,
                    correlationId,
                    now), missMode);
        }

        GrantProjection grant = maybeGrant.get();
        if (grant.status() == GrantStatus.REVOKED) {
            return new EvaluationOutcome(deny(
                    tenantId,
                    driverRef,
                    hubId,
                    purposeCode,
                    requestedCategories,
                    DecisionReasonCode.GRANT_REVOKED,
                    "Consent grant was revoked",
                    grant.grantId(),
                    grant.safeguardId(),
                    correlationId,
                    now), missMode);
        }
        if (revCtx != null && ConsentReadModelStore.isGrantSuperseded(grant, revCtx.grantId(), revCtx.revokedAt())) {
            return new EvaluationOutcome(deny(
                    tenantId,
                    driverRef,
                    hubId,
                    purposeCode,
                    requestedCategories,
                    DecisionReasonCode.GRANT_REVOKED,
                    "Consent grant was revoked",
                    revCtx.grantId() != null ? revCtx.grantId() : grant.grantId(),
                    grant.safeguardId(),
                    correlationId,
                    now), missMode);
        }
        if (grant.status() == GrantStatus.EXPIRED || grant.isExpiredAt(now)) {
            return new EvaluationOutcome(deny(
                    tenantId,
                    driverRef,
                    hubId,
                    purposeCode,
                    requestedCategories,
                    DecisionReasonCode.GRANT_EXPIRED,
                    "Consent grant has expired",
                    grant.grantId(),
                    grant.safeguardId(),
                    correlationId,
                    now), missMode);
        }

        // RC-GATE-003: every requested category must be covered by the active grant.
        for (String category : requestedCategories) {
            if (!grant.dataCategories().contains(category)) {
                return new EvaluationOutcome(deny(
                        tenantId,
                        driverRef,
                        hubId,
                        purposeCode,
                        requestedCategories,
                        DecisionReasonCode.DATA_CATEGORY_NOT_CONSENTED,
                        "Requested data category is not covered by active consent grant: " + category,
                        grant.grantId(),
                        grant.safeguardId(),
                        correlationId,
                        now), missMode);
            }
        }

        // RC-SFG-001: active, non-expired KVKK cross-border safeguard is mandatory.
        Optional<SafeguardProjection> maybeSafeguard = readModelStore.findSafeguard(
                tenantId,
                hubId,
                grant.safeguardId());
        if (maybeSafeguard.isEmpty()) {
            return new EvaluationOutcome(deny(
                    tenantId,
                    driverRef,
                    hubId,
                    purposeCode,
                    requestedCategories,
                    DecisionReasonCode.NO_VALID_SAFEGUARD,
                    "No valid KVKK cross-border transfer safeguard found for hub: " + hubId,
                    grant.grantId(),
                    null,
                    correlationId,
                    now), missMode);
        }
        SafeguardProjection safeguard = maybeSafeguard.get();
        if (!safeguard.isValidAt(now)) {
            DecisionReasonCode reason = mapSafeguardFailureReason(safeguard, now);
            return new EvaluationOutcome(deny(
                    tenantId,
                    driverRef,
                    hubId,
                    purposeCode,
                    requestedCategories,
                    reason,
                    "KVKK cross-border transfer safeguard is not valid: " + safeguard.status(),
                    grant.grantId(),
                    safeguard.safeguardId(),
                    correlationId,
                    now), missMode);
        }

        int ttlSeconds = computeBoundedTtl(now, grant, safeguard);
        DecisionResponse allowed = new DecisionResponse(
                UUID.randomUUID(),
                tenantId,
                driverRef,
                hubId,
                purposeCode,
                requestedCategories,
                DecisionOutcome.ALLOW,
                DecisionReasonCode.GRANT_AND_SAFEGUARD_VALID,
                "Active roaming consent grant and KVKK cross-border safeguard verified",
                ttlSeconds,
                false,
                false,
                now,
                now.plusSeconds(ttlSeconds),
                grant.grantId(),
                safeguard.safeguardId(),
                POLICY_VERSION,
                correlationId);
        if (cacheEnabled) {
            boolean cachedOk = cache.put(allowed, startEpoch);
            if (!cachedOk) {
                Optional<GrantProjection> latestAfter = readModelStore.findLatestGrant(
                        tenantId, driverRef, hubId, purposeCode);
                RevocationContext revAfter = resolveRevocation(tenantId, driverRef, purposeCode);
                if ((latestAfter.isPresent() && latestAfter.get().status() == GrantStatus.REVOKED)
                        || (revAfter != null && ConsentReadModelStore.isGrantSuperseded(
                                grant, revAfter.grantId(), revAfter.revokedAt()))) {
                    UUID revGrantId = revAfter != null ? revAfter.grantId() : grant.grantId();
                    return new EvaluationOutcome(deny(
                            tenantId,
                            driverRef,
                            hubId,
                            purposeCode,
                            requestedCategories,
                            DecisionReasonCode.GRANT_REVOKED,
                            "Consent grant was revoked",
                            revGrantId,
                            grant.safeguardId(),
                            correlationId,
                            now), missMode);
                }
            }
        }
        return new EvaluationOutcome(allowed, missMode);
    }

    private RevocationContext resolveRevocation(String tenantId, String driverRef, String purposeCode) {
        Optional<GrantProjection> localRev = readModelStore.findLatestRevocationForDriverPurpose(
                tenantId, driverRef, purposeCode);
        Optional<RevocationMarker> redisRev = revocationMarkerLookup.find(tenantId, driverRef, purposeCode);
        if (localRev.isEmpty() && redisRev.isEmpty()) {
            return null;
        }
        if (localRev.isPresent() && redisRev.isEmpty()) {
            GrantProjection g = localRev.get();
            return new RevocationContext(
                    g.grantId(), ConsentReadModelStore.effectiveRevokedAt(g), g.safeguardId());
        }
        if (localRev.isEmpty()) {
            RevocationMarker m = redisRev.get();
            return new RevocationContext(m.grantId(), m.revokedAt(), null);
        }
        GrantProjection g = localRev.get();
        Instant localAt = ConsentReadModelStore.effectiveRevokedAt(g);
        RevocationMarker m = redisRev.get();
        if (m.revokedAt() != null && m.revokedAt().isAfter(localAt)) {
            return new RevocationContext(m.grantId(), m.revokedAt(), g.safeguardId());
        }
        return new RevocationContext(g.grantId(), localAt, g.safeguardId());
    }

    private int computeBoundedTtl(Instant now, GrantProjection grant, SafeguardProjection safeguard) {
        long ttl = Math.min(defaultTtlSeconds, maxTtlSeconds);
        if (grant.expiresAt() != null) {
            long grantRemaining = Math.max(1L, Duration.between(now, grant.expiresAt()).toSeconds());
            ttl = Math.min(ttl, grantRemaining);
        }
        if (safeguard.expiresAt() != null) {
            long safeguardRemaining = Math.max(1L, Duration.between(now, safeguard.expiresAt()).toSeconds());
            ttl = Math.min(ttl, safeguardRemaining);
        }
        return (int) Math.max(1L, Math.min(maxTtlSeconds, ttl));
    }

    private static DecisionReasonCode mapSafeguardFailureReason(SafeguardProjection safeguard, Instant now) {
        if (safeguard.status() == SafeguardStatus.SUSPENDED) {
            return DecisionReasonCode.SAFEGUARD_SUSPENDED;
        }
        if (safeguard.status() == SafeguardStatus.REVOKED) {
            return DecisionReasonCode.SAFEGUARD_REVOKED;
        }
        if (safeguard.status() == SafeguardStatus.EXPIRED
                || (safeguard.expiresAt() != null && !safeguard.expiresAt().isAfter(now))) {
            return DecisionReasonCode.SAFEGUARD_EXPIRED;
        }
        return DecisionReasonCode.NO_VALID_SAFEGUARD;
    }

    private static DecisionResponse deny(
            String tenantId,
            String driverRef,
            String hubId,
            String purposeCode,
            Set<String> requestedCategories,
            DecisionReasonCode reasonCode,
            String detail,
            UUID grantId,
            UUID safeguardId,
            String correlationId,
            Instant now) {
        return new DecisionResponse(
                UUID.randomUUID(),
                tenantId,
                driverRef,
                hubId,
                purposeCode,
                requestedCategories,
                DecisionOutcome.DENY,
                reasonCode,
                detail,
                0,
                true,
                false,
                now,
                now,
                grantId,
                safeguardId,
                POLICY_VERSION,
                correlationId);
    }

    private static String normalizeRequired(String value, String field) {
        if (value == null || value.isBlank()) {
            throw new IllegalArgumentException(field + " must not be blank");
        }
        return value.trim();
    }

    private static Set<String> normalizeCategories(Set<String> raw) {
        if (raw == null || raw.isEmpty()) {
            throw new IllegalArgumentException("requestedDataCategories must not be empty");
        }
        Set<String> normalized = raw.stream()
                .filter(Objects::nonNull)
                .map(String::trim)
                .filter(s -> !s.isEmpty())
                .map(s -> s.toUpperCase(Locale.ROOT))
                .collect(Collectors.toUnmodifiableSet());
        if (normalized.isEmpty()) {
            throw new IllegalArgumentException("requestedDataCategories must not be empty");
        }
        return normalized;
    }

    /**
     * Looks up durable cross-hub revocation markers (e.g., from Redis).
     */
    @FunctionalInterface
    public interface RevocationMarkerLookup {
        Optional<RevocationMarker> find(String tenantId, String driverRef, String purposeCode);
    }

    /**
     * Durable revocation marker returned by an external backing store.
     */
    public record RevocationMarker(UUID grantId, long version, Instant revokedAt) {
    }

    private record RevocationContext(UUID grantId, Instant revokedAt, UUID safeguardId) {
    }

    private record EvaluationOutcome(DecisionResponse response, String cacheMode) {
    }

    /**
     * Command object for PDP authorization evaluation.
     */
    public record EvaluateCommand(
            String tenantId,
            String driverRef,
            String hubId,
            String purposeCode,
            Set<String> requestedDataCategories,
            String correlationId,
            String traceparent,
            String mandateId) {

        public EvaluateCommand(
                String tenantId,
                String driverRef,
                String hubId,
                String purposeCode,
                Set<String> requestedDataCategories,
                String correlationId,
                String traceparent) {
            this(tenantId, driverRef, hubId, purposeCode, requestedDataCategories,
                    correlationId, traceparent, null);
        }
    }
}
