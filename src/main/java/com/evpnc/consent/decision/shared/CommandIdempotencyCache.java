package com.evpnc.consent.decision.shared;

import com.evpnc.consent.decision.api.DecisionApiException;
import io.micrometer.core.instrument.Counter;
import io.micrometer.core.instrument.MeterRegistry;
import io.micrometer.core.instrument.simple.SimpleMeterRegistry;
import java.time.Clock;
import java.time.Instant;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Objects;
import java.util.function.Supplier;
import org.springframework.http.HttpStatus;

/**
 * Bounded, env-configured, fail-safe idempotency cache for EV-J1..J4 mutating commands
 * ({@code POST /v1/grants}, {@code POST /v1/sessions/authorize}).
 */
public class CommandIdempotencyCache {

    public static final String METRIC_REPLAY = "evpnc.decision.idempotency.replay";

    private final boolean enabled;
    private final int maxEntries;
    private final long ttlSeconds;
    private final Clock clock;
    private final Counter replayCounter;
    private final Map<String, CachedEntry> entries;

    public CommandIdempotencyCache(
            boolean enabled,
            int maxEntries,
            long ttlSeconds,
            Clock clock,
            MeterRegistry meterRegistry) {
        this.enabled = enabled;
        this.maxEntries = Math.max(1, maxEntries);
        this.ttlSeconds = Math.max(1L, ttlSeconds);
        this.clock = Objects.requireNonNull(clock, "clock must not be null");
        MeterRegistry registry = meterRegistry != null ? meterRegistry : new SimpleMeterRegistry();
        this.replayCounter = Counter.builder(METRIC_REPLAY)
                .description("Number of idempotent command replays served from cache")
                .register(registry);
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
        Instant now = clock.instant();
        synchronized (entries) {
            CachedEntry existing = entries.get(cacheKey);
            if (existing != null) {
                if (!existing.expiresAt().isAfter(now)) {
                    entries.remove(cacheKey);
                } else if (!Objects.equals(existing.fingerprint(), payloadFingerprint)) {
                    throw new DecisionApiException(
                            HttpStatus.CONFLICT,
                            "IDEMPOTENCY_KEY_CONFLICT",
                            "Idempotency-Key reused with different request payload");
                } else {
                    replayCounter.increment();
                    return existing.responseBody();
                }
            }
            Map<String, Object> computed = Collections.unmodifiableMap(new LinkedHashMap<>(action.get()));
            entries.put(cacheKey, new CachedEntry(payloadFingerprint, computed, now.plusSeconds(ttlSeconds)));
            return computed;
        }
    }

    private record CachedEntry(String fingerprint, Map<String, Object> responseBody, Instant expiresAt) {
    }
}
