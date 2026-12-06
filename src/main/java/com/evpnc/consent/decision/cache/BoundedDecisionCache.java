package com.evpnc.consent.decision.cache;

import com.evpnc.consent.decision.model.DecisionOutcome;
import com.evpnc.consent.decision.model.DecisionResponse;
import java.time.Clock;
import java.time.Instant;
import java.util.Collection;
import java.util.Iterator;
import java.util.LinkedHashMap;
import java.util.Locale;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.Set;
import java.util.UUID;
import java.util.stream.Collectors;

/**
 * Thread-safe bounded LRU + TTL cache for ALLOW decisions with immediate revocation invalidation.
 */
public class BoundedDecisionCache {

    private final int maxEntries;
    private final Clock clock;
    private final Map<CacheKey, CacheEntry> lruMap;
    private long mutationEpoch;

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

    public synchronized long currentEpoch() {
        return mutationEpoch;
    }

    public synchronized Optional<CachedDecision> get(
            String tenantId,
            String driverRef,
            String hubId,
            String purposeCode,
            Set<String> requestedCategories) {
        CacheKey key = CacheKey.normalized(tenantId, driverRef, hubId, purposeCode, requestedCategories);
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
        putInternal(response);
    }

    public synchronized boolean put(DecisionResponse response, long expectedEpoch) {
        if (expectedEpoch != mutationEpoch) {
            return false;
        }
        return putInternal(response);
    }

    private boolean putInternal(DecisionResponse response) {
        if (response == null || response.outcome() != DecisionOutcome.ALLOW || response.ttlSeconds() <= 0) {
            return false;
        }
        CacheKey key = CacheKey.normalized(
                response.tenantId(),
                response.driverRef(),
                response.hubId(),
                response.purposeCode(),
                response.requestedDataCategories());
        lruMap.put(key, new CacheEntry(response, response.expiresAt()));
        return true;
    }

    public synchronized void invalidateDriverHub(String tenantId, String driverRef, String hubId) {
        mutationEpoch++;
        String normTenant = normalizeLower(tenantId);
        String normDriver = normalizeTrim(driverRef);
        String normHub = normalizeLower(hubId);
        Iterator<Map.Entry<CacheKey, CacheEntry>> it = lruMap.entrySet().iterator();
        while (it.hasNext()) {
            CacheKey key = it.next().getKey();
            if (key.tenantId().equals(normTenant)
                    && key.driverRef().equals(normDriver)
                    && key.hubId().equals(normHub)) {
                it.remove();
            }
        }
    }

    public synchronized void invalidateDriverPurposes(
            String tenantId,
            String driverRef,
            Collection<String> purposes) {
        mutationEpoch++;
        if (purposes == null || purposes.isEmpty()) {
            return;
        }
        String normTenant = normalizeLower(tenantId);
        String normDriver = normalizeTrim(driverRef);
        Set<String> normPurposes = normalizeUpperSet(purposes);
        if (normPurposes.isEmpty()) {
            return;
        }
        Iterator<Map.Entry<CacheKey, CacheEntry>> it = lruMap.entrySet().iterator();
        while (it.hasNext()) {
            CacheKey key = it.next().getKey();
            if (key.tenantId().equals(normTenant)
                    && key.driverRef().equals(normDriver)
                    && normPurposes.contains(key.purposeCode())) {
                it.remove();
            }
        }
    }

    public synchronized void invalidateDriver(String tenantId, String driverRef) {
        mutationEpoch++;
        String normTenant = normalizeLower(tenantId);
        String normDriver = normalizeTrim(driverRef);
        Iterator<Map.Entry<CacheKey, CacheEntry>> it = lruMap.entrySet().iterator();
        while (it.hasNext()) {
            CacheKey key = it.next().getKey();
            if (key.tenantId().equals(normTenant) && key.driverRef().equals(normDriver)) {
                it.remove();
            }
        }
    }

    public synchronized void invalidateGrant(UUID grantId) {
        mutationEpoch++;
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

    public synchronized void invalidateGrantId(UUID grantId) {
        invalidateGrant(grantId);
    }

    public synchronized void invalidateHub(String tenantId, String hubId) {
        mutationEpoch++;
        String normTenant = normalizeLower(tenantId);
        String normHub = normalizeLower(hubId);
        Iterator<Map.Entry<CacheKey, CacheEntry>> it = lruMap.entrySet().iterator();
        while (it.hasNext()) {
            CacheKey key = it.next().getKey();
            if (key.tenantId().equals(normTenant) && key.hubId().equals(normHub)) {
                it.remove();
            }
        }
    }

    public synchronized int size() {
        return lruMap.size();
    }

    public synchronized void clear() {
        mutationEpoch++;
        lruMap.clear();
    }

    private static String normalizeLower(String value) {
        return value == null ? "" : value.trim().toLowerCase(Locale.ROOT);
    }

    private static String normalizeTrim(String value) {
        return value == null ? "" : value.trim();
    }

    private static String normalizeUpper(String value) {
        return value == null ? "" : value.trim().toUpperCase(Locale.ROOT);
    }

    private static Set<String> normalizeUpperSet(Collection<String> raw) {
        if (raw == null || raw.isEmpty()) {
            return Set.of();
        }
        return raw.stream()
                .filter(Objects::nonNull)
                .map(String::trim)
                .filter(s -> !s.isEmpty())
                .map(s -> s.toUpperCase(Locale.ROOT))
                .collect(Collectors.toUnmodifiableSet());
    }

    private record CacheKey(
            String tenantId,
            String driverRef,
            String hubId,
            String purposeCode,
            Set<String> requestedCategories) {

        static CacheKey normalized(
                String tenantId,
                String driverRef,
                String hubId,
                String purposeCode,
                Set<String> requestedCategories) {
            return new CacheKey(
                    normalizeLower(tenantId),
                    normalizeTrim(driverRef),
                    normalizeLower(hubId),
                    normalizeUpper(purposeCode),
                    normalizeUpperSet(requestedCategories));
        }
    }

    private record CacheEntry(DecisionResponse response, Instant expiresAt) {
    }

    /**
     * Snapshot returned on a valid, unexpired cache hit.
     */
    public record CachedDecision(DecisionResponse response, Instant expiresAt) {
    }
}
