package com.evpnc.consent.decision.shared;

import com.evpnc.consent.decision.api.DecisionApiException;
import com.evpnc.consent.decision.persistence.PostgresRedisConsentStore;
import io.micrometer.core.instrument.Counter;
import io.micrometer.core.instrument.MeterRegistry;
import io.micrometer.core.instrument.simple.SimpleMeterRegistry;
import java.time.Clock;
import java.time.Instant;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.concurrent.ConcurrentHashMap;
import java.util.function.Supplier;
import org.springframework.http.HttpStatus;
import tools.jackson.databind.ObjectMapper;

/**
 * Bounded, env-configured, per-key lock-striped idempotency cache for EV-J1..J4 mutating commands
 * ({@code POST /v1/grants}, {@code POST /v1/sessions/authorize}), delegating durable replay state
 * to {@link PostgresRedisConsentStore} when PostgreSQL or Redis is configured.
 */
public class CommandIdempotencyCache {

    public static final String METRIC_REPLAY = "evpnc.decision.idempotency.replay";
    private static final long DISTRIBUTED_LOCK_TTL_MS = 5000L;

    private final boolean enabled;
    private final int maxEntries;
    private final long ttlSeconds;
    private final Clock clock;
    private final Counter replayCounter;
    private final PostgresRedisConsentStore consentStore;
    private final ObjectMapper objectMapper;
    private final Map<String, CachedEntry> entries;
    private final ConcurrentHashMap<String, Object> keyLocks = new ConcurrentHashMap<>();

    public CommandIdempotencyCache(
            boolean enabled,
            int maxEntries,
            long ttlSeconds,
            Clock clock,
            MeterRegistry meterRegistry) {
        this(enabled, maxEntries, ttlSeconds, clock, meterRegistry, null, new ObjectMapper());
    }

    public CommandIdempotencyCache(
            boolean enabled,
            int maxEntries,
            long ttlSeconds,
            Clock clock,
            MeterRegistry meterRegistry,
            PostgresRedisConsentStore consentStore,
            ObjectMapper objectMapper) {
        this.enabled = enabled;
        this.maxEntries = Math.max(1, maxEntries);
        this.ttlSeconds = Math.max(1L, ttlSeconds);
        this.clock = Objects.requireNonNull(clock, "clock must not be null");
        MeterRegistry registry = meterRegistry != null ? meterRegistry : new SimpleMeterRegistry();
        this.replayCounter = Counter.builder(METRIC_REPLAY)
                .description("Number of idempotent command replays served from cache")
                .register(registry);
        this.consentStore = consentStore;
        this.objectMapper = objectMapper != null ? objectMapper : new ObjectMapper();
        this.entries = new LinkedHashMap<>(Math.min(256, this.maxEntries), 0.75f, true) {
            @Override
            protected boolean removeEldestEntry(Map.Entry<String, CachedEntry> eldest) {
                return size() > CommandIdempotencyCache.this.maxEntries;
            }
        };
    }

    public boolean isEnabled() {
        return enabled;
    }

    @SuppressWarnings("unchecked")
    public Map<String, Object> execute(
            String operation,
            String tenantId,
            String idempotencyKey,
            String payloadFingerprint,
            Supplier<Map<String, Object>> action) {
        Objects.requireNonNull(operation, "operation must not be null");
        Objects.requireNonNull(tenantId, "tenantId must not be null");
        Objects.requireNonNull(action, "action must not be null");
        if (!enabled || idempotencyKey == null || idempotencyKey.isBlank()) {
            return action.get();
        }
        String cacheKey = operation + "|" + tenantId + "|" + idempotencyKey.trim();
        Object keyLock = keyLocks.computeIfAbsent(cacheKey, ignored -> new Object());
        try {
            synchronized (keyLock) {
                Instant now = clock.instant();
                Optional<Map<String, Object>> cached = lookup(cacheKey, payloadFingerprint, now);
                if (cached.isPresent()) {
                    replayCounter.increment();
                    return cached.get();
                }
                boolean distributed = consentStore != null && consentStore.hasDistributedIdempotencyBacking();
                if (distributed && !consentStore.tryAcquireIdempotencyLock(cacheKey, DISTRIBUTED_LOCK_TTL_MS)) {
                    Optional<Map<String, Object>> retried = lookup(cacheKey, payloadFingerprint, clock.instant());
                    if (retried.isPresent()) {
                        replayCounter.increment();
                        return retried.get();
                    }
                    throw new DecisionApiException(
                            HttpStatus.CONFLICT,
                            "IDEMPOTENCY_IN_FLIGHT",
                            "Idempotent command currently in flight");
                }
                try {
                    Optional<Map<String, Object>> afterLock = lookup(cacheKey, payloadFingerprint, clock.instant());
                    if (afterLock.isPresent()) {
                        replayCounter.increment();
                        return afterLock.get();
                    }
                    Map<String, Object> computed = Collections.unmodifiableMap(new LinkedHashMap<>(action.get()));
                    Instant executedAt = clock.instant();
                    Instant expiresAt = executedAt.plusSeconds(ttlSeconds);
                    store(cacheKey, tenantId, payloadFingerprint, computed, expiresAt, executedAt);
                    return computed;
                } finally {
                    if (distributed) {
                        consentStore.releaseIdempotencyLock(cacheKey);
                    }
                }
            }
        } finally {
            keyLocks.remove(cacheKey, keyLock);
        }
    }

    @SuppressWarnings("unchecked")
    private Optional<Map<String, Object>> lookup(String cacheKey, String expectedFingerprint, Instant now) {
        CachedEntry local;
        synchronized (entries) {
            local = entries.get(cacheKey);
            if (local != null && !local.expiresAt().isAfter(now)) {
                entries.remove(cacheKey);
                local = null;
            }
        }
        if (local != null) {
            assertSamePayload(local.fingerprint(), expectedFingerprint);
            return Optional.of(local.responseBody());
        }
        if (consentStore != null && consentStore.hasDistributedIdempotencyBacking()) {
            Optional<PostgresRedisConsentStore.StoredIdempotencyRecord> durable =
                    consentStore.findCommandIdempotency(cacheKey, now);
            if (durable.isPresent()) {
                PostgresRedisConsentStore.StoredIdempotencyRecord rec = durable.get();
                assertSamePayload(rec.fingerprint(), expectedFingerprint);
                Map<String, Object> body = Collections.unmodifiableMap(
                        objectMapper.readValue(rec.responseJson(), LinkedHashMap.class));
                synchronized (entries) {
                    entries.put(cacheKey, new CachedEntry(rec.fingerprint(), body, rec.expiresAt()));
                }
                return Optional.of(body);
            }
        }
        return Optional.empty();
    }

    private void store(
            String cacheKey,
            String tenantId,
            String fingerprint,
            Map<String, Object> body,
            Instant expiresAt,
            Instant now) {
        synchronized (entries) {
            entries.put(cacheKey, new CachedEntry(fingerprint, body, expiresAt));
        }
        if (consentStore != null && consentStore.hasDistributedIdempotencyBacking()) {
            String json = objectMapper.writeValueAsString(body);
            consentStore.saveCommandIdempotency(cacheKey, tenantId, fingerprint, json, expiresAt, now);
        }
    }

    private static void assertSamePayload(String storedFingerprint, String incomingFingerprint) {
        if (!Objects.equals(storedFingerprint, incomingFingerprint)) {
            throw new DecisionApiException(
                    HttpStatus.CONFLICT,
                    "IDEMPOTENCY_KEY_CONFLICT",
                    "Idempotency-Key reused with different request payload");
        }
    }

    private record CachedEntry(String fingerprint, Map<String, Object> responseBody, Instant expiresAt) {
    }
}
