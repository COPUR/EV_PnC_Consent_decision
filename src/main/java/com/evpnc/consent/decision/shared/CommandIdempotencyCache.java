package com.evpnc.consent.decision.shared;

import com.evpnc.consent.decision.api.DecisionApiException;
import com.evpnc.consent.decision.persistence.PostgresRedisConsentStore;
import io.micrometer.core.instrument.Counter;
import io.micrometer.core.instrument.MeterRegistry;
import io.micrometer.core.instrument.simple.SimpleMeterRegistry;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.time.Clock;
import java.time.Instant;
import java.util.Collections;
import java.util.HexFormat;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.UUID;
import java.util.function.Supplier;
import org.springframework.http.HttpStatus;
import tools.jackson.databind.ObjectMapper;

/**
 * Bounded, env-configured, fixed-stripe lock-safe idempotency cache for EV-J1..J4 mutating commands
 * ({@code POST /v1/grants}, {@code POST /v1/sessions/authorize}), hashing payload fingerprints to
 * SHA-256 hex digests and delegating durable replay state and fenced locks to
 * {@link PostgresRedisConsentStore} when PostgreSQL or Redis is configured.
 */
public class CommandIdempotencyCache {

    public static final String METRIC_REPLAY = "evpnc.decision.idempotency.replay";
    private static final long DISTRIBUTED_LOCK_TTL_MS = 5000L;
    private static final int LOCK_STRIPE_COUNT = 64;

    private final boolean enabled;
    private final int maxEntries;
    private final long ttlSeconds;
    private final Clock clock;
    private final Counter replayCounter;
    private final PostgresRedisConsentStore consentStore;
    private final ObjectMapper objectMapper;
    private final Map<String, CachedEntry> entries;
    private final Object[] lockStripes = new Object[LOCK_STRIPE_COUNT];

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
        for (int i = 0; i < LOCK_STRIPE_COUNT; i++) {
            this.lockStripes[i] = new Object();
        }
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
        String fingerprintDigest = sha256Hex(payloadFingerprint == null ? "" : payloadFingerprint);
        Object stripeLock = lockStripes[(cacheKey.hashCode() & Integer.MAX_VALUE) % LOCK_STRIPE_COUNT];
        synchronized (stripeLock) {
            Instant now = clock.instant();
            Optional<Map<String, Object>> cached = lookup(cacheKey, fingerprintDigest, now);
            if (cached.isPresent()) {
                replayCounter.increment();
                return cached.get();
            }
            boolean distributed = consentStore != null && consentStore.hasDistributedIdempotencyBacking();
            String lockToken = distributed ? UUID.randomUUID().toString() : null;
            if (distributed && !consentStore.tryAcquireIdempotencyLock(
                    cacheKey, lockToken, DISTRIBUTED_LOCK_TTL_MS)) {
                Optional<Map<String, Object>> retried = lookup(cacheKey, fingerprintDigest, clock.instant());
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
                Optional<Map<String, Object>> afterLock = lookup(cacheKey, fingerprintDigest, clock.instant());
                if (afterLock.isPresent()) {
                    replayCounter.increment();
                    return afterLock.get();
                }
                Map<String, Object> computed = Collections.unmodifiableMap(new LinkedHashMap<>(action.get()));
                Instant executedAt = clock.instant();
                Instant expiresAt = executedAt.plusSeconds(ttlSeconds);
                store(cacheKey, tenantId, fingerprintDigest, computed, expiresAt, executedAt);
                return computed;
            } finally {
                if (distributed) {
                    consentStore.releaseIdempotencyLock(cacheKey, lockToken);
                }
            }
        }
    }

    @SuppressWarnings("unchecked")
    private Optional<Map<String, Object>> lookup(String cacheKey, String expectedDigest, Instant now) {
        CachedEntry local;
        synchronized (entries) {
            local = entries.get(cacheKey);
            if (local != null && !local.expiresAt().isAfter(now)) {
                entries.remove(cacheKey);
                local = null;
            }
        }
        if (local != null) {
            assertSamePayload(local.fingerprintDigest(), expectedDigest);
            return Optional.of(local.responseBody());
        }
        if (consentStore != null && consentStore.hasDistributedIdempotencyBacking()) {
            Optional<PostgresRedisConsentStore.StoredIdempotencyRecord> durable =
                    consentStore.findCommandIdempotency(cacheKey, now);
            if (durable.isPresent()) {
                PostgresRedisConsentStore.StoredIdempotencyRecord rec = durable.get();
                assertSamePayload(rec.fingerprint(), expectedDigest);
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
            String fingerprintDigest,
            Map<String, Object> body,
            Instant expiresAt,
            Instant now) {
        synchronized (entries) {
            entries.put(cacheKey, new CachedEntry(fingerprintDigest, body, expiresAt));
        }
        if (consentStore != null && consentStore.hasDistributedIdempotencyBacking()) {
            String json = objectMapper.writeValueAsString(body);
            consentStore.saveCommandIdempotency(cacheKey, tenantId, fingerprintDigest, json, expiresAt, now);
        }
    }

    private static void assertSamePayload(String storedDigest, String incomingDigest) {
        if (!Objects.equals(storedDigest, incomingDigest)) {
            throw new DecisionApiException(
                    HttpStatus.CONFLICT,
                    "IDEMPOTENCY_KEY_CONFLICT",
                    "Idempotency-Key reused with different request payload");
        }
    }

    private static String sha256Hex(String input) {
        try {
            byte[] hash = MessageDigest.getInstance("SHA-256").digest(input.getBytes(StandardCharsets.UTF_8));
            return HexFormat.of().formatHex(hash);
        } catch (NoSuchAlgorithmException ex) {
            throw new IllegalStateException("SHA-256 unavailable", ex);
        }
    }

    private record CachedEntry(String fingerprintDigest, Map<String, Object> responseBody, Instant expiresAt) {
    }
}
