package com.evpnc.consent.decision.cache;

import com.evpnc.consent.decision.model.DecisionOutcome;
import com.evpnc.consent.decision.model.DecisionResponse;
import java.time.Clock;
import java.time.Instant;
import java.util.Iterator;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.Set;
import java.util.UUID;

/**
 * Thread-safe bounded LRU + TTL cache for ALLOW decisions with immediate revocation invalidation.
 */
public class BoundedDecisionCache {

    private final int maxEntries;
    private final Clock clock;
    private final Map<CacheKey, CacheEntry> lruMap;

    public BoundedDecisionCache(int maxEntries, Clock clock) {
        if (maxEntries < 1) {
            throw new IllegalArgumentException("maxEntries must be >= 1");
        }
        this.maxEntries = maxEntries;
        this.clock = Objects.requireNonNull(clock, "clock must not be null");
        this.lruMap = new LinkedHashMap<>(16, 0.75f, true) {
            @Override
            protected boolean removeEldestEntry(Map.Entry<CacheKey, CacheEntry> eldest) {
                return size() > BoundedDecisionCache.this.maxEntries;
            }
        };
    }

    public synchronized Optional<CachedDecision> get(
            String tenantId,
            String driverRef,
            String hubId,
            String purposeCode,
            Set<String> requestedCategories) {
        CacheKey key = new CacheKey(tenantId, driverRef, hubId, purposeCode, Set.copyOf(requestedCategories));
        CacheEntry entry = lruMap.get(key);
        if (entry == null) {
            return Optional.empty();
        }
        Instant now = clock.instant();
        if (!entry.expiresAt().isAfter(now)) {
            lruMap.remove(key);
            return Optional.empty();
        }
        return Optional.of(new CachedDecision(entry.response(), entry.expiresAt()));
    }

    public synchronized void put(DecisionResponse response) {
        if (response.outcome() != DecisionOutcome.ALLOW || response.ttlSeconds() <= 0) {
            return;
        }
        CacheKey key = new CacheKey(
                response.tenantId(),
                response.driverRef(),
                response.hubId(),
                response.purposeCode(),
                Set.copyOf(response.requestedDataCategories()));
        lruMap.put(key, new CacheEntry(response, response.expiresAt()));
    }

    public synchronized void invalidateDriverHub(String tenantId, String driverRef, String hubId) {
        Iterator<Map.Entry<CacheKey, CacheEntry>> it = lruMap.entrySet().iterator();
        while (it.hasNext()) {
            CacheKey key = it.next().getKey();
            if (key.tenantId().equals(tenantId)
                    && key.driverRef().equals(driverRef)
                    && key.hubId().equals(hubId)) {
                it.remove();
            }
        }
    }

    public synchronized void invalidateGrantId(UUID grantId) {
        if (grantId == null) {
            return;
        }
        Iterator<Map.Entry<CacheKey, CacheEntry>> it = lruMap.entrySet().iterator();
        while (it.hasNext()) {
            CacheEntry entry = it.next().getValue();
            if (grantId.equals(entry.response().grantId())) {
                it.remove();
            }
        }
    }

    public synchronized void invalidateHub(String tenantId, String hubId) {
        Iterator<Map.Entry<CacheKey, CacheEntry>> it = lruMap.entrySet().iterator();
        while (it.hasNext()) {
            CacheKey key = it.next().getKey();
            if (key.tenantId().equals(tenantId) && key.hubId().equals(hubId)) {
                it.remove();
            }
        }
    }

    public synchronized int size() {
        return lruMap.size();
    }

    public synchronized void clear() {
        lruMap.clear();
    }

    private record CacheKey(
            String tenantId,
            String driverRef,
            String hubId,
            String purposeCode,
            Set<String> requestedCategories) {
    }

    private record CacheEntry(DecisionResponse response, Instant expiresAt) {
    }

    /**
     * Snapshot returned on a valid, unexpired cache hit.
     */
    public record CachedDecision(DecisionResponse response, Instant expiresAt) {
    }
}
