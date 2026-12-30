package com.evpnc.consent.decision.cache;

import com.evpnc.consent.decision.model.DecisionOutcome;
import com.evpnc.consent.decision.model.DecisionResponse;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.time.Clock;
import java.time.Instant;
import java.util.Collection;
import java.util.HexFormat;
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
 * Thread-safe bounded LRU + TTL cache for ALLOW decisions with immediate revocation invalidation
 * and optional L2 Redis backing outside synchronized blocks.
 */
public class BoundedDecisionCache {

    private static final HexFormat HEX = HexFormat.of();

    private final int maxEntries;
    private final Clock clock;
    private final Map<CacheKey, CacheEntry> lruMap;
    private long mutationEpoch;
    private volatile DecisionCacheL2 l2Cache = DecisionCacheL2.NO_OP;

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

    public void attachL2(DecisionCacheL2 l2Cache) {
        this.l2Cache = Objects.requireNonNull(l2Cache, "l2Cache must not be null");
    }

    public synchronized long currentEpoch() {
        return mutationEpoch;
    }

    public Optional<CachedDecision> get(
            String tenantId,
            String driverRef,
            String hubId,
            String purposeCode,
            Set<String> requestedCategories) {
        long preEpoch;
        Optional<CachedDecision> localHit;
        synchronized (this) {
            preEpoch = mutationEpoch;
            localHit = getLocal(tenantId, driverRef, hubId, purposeCode, requestedCategories);
        }
        if (localHit.isPresent()) {
            return localHit;
        }
        Optional<CachedDecision> l2Hit = l2Cache.get(
                tenantId, driverRef, hubId, purposeCode, requestedCategories);
        if (l2Hit.isPresent() && putLocalIfEpoch(l2Hit.get().response(), preEpoch)) {
            return l2Hit;
        }
        return Optional.empty();
    }

    private synchronized Optional<CachedDecision> getLocal(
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

    public void put(DecisionResponse response) {
        long writeEpoch = putLocalAndGetEpoch(response);
        if (writeEpoch >= 0L) {
            l2Cache.put(response, () -> currentEpoch() == writeEpoch);
        }
    }

    public boolean put(DecisionResponse response, long expectedEpoch) {
        if (putLocalIfEpoch(response, expectedEpoch)) {
            l2Cache.put(response, () -> currentEpoch() == expectedEpoch);
            return true;
        }
        return false;
    }

    private synchronized long putLocalAndGetEpoch(DecisionResponse response) {
        return putInternal(response) ? mutationEpoch : -1L;
    }

    private synchronized boolean putLocalIfEpoch(DecisionResponse response, long expectedEpoch) {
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

    public void invalidateDriverHub(String tenantId, String driverRef, String hubId) {
        invalidateLocalDriverHub(tenantId, driverRef, hubId);
        l2Cache.invalidateDriverHub(tenantId, driverRef, hubId);
    }

    synchronized void invalidateLocalDriverHub(String tenantId, String driverRef, String hubId) {
        invalidateLocalDriverHubByHash(tenantId, sha256Hex(normalizeTrim(driverRef)), hubId);
    }

    synchronized void invalidateLocalDriverHubByHash(String tenantId, String driverHash, String hubId) {
        mutationEpoch++;
        if (driverHash == null || driverHash.isBlank()) {
            return;
        }
        String normTenant = normalizeLower(tenantId);
        String normHash = normalizeTrim(driverHash);
        String normHub = normalizeLower(hubId);
        Iterator<Map.Entry<CacheKey, CacheEntry>> it = lruMap.entrySet().iterator();
        while (it.hasNext()) {
            CacheKey key = it.next().getKey();
            if (key.tenantId().equals(normTenant)
                    && key.driverHash().equals(normHash)
                    && key.hubId().equals(normHub)) {
                it.remove();
            }
        }
    }

    public void invalidateDriverPurposes(
            String tenantId,
            String driverRef,
            Collection<String> purposes) {
        invalidateLocalDriverPurposes(tenantId, driverRef, purposes);
        l2Cache.invalidateDriverPurposes(tenantId, driverRef, purposes);
    }

    synchronized void invalidateLocalDriverPurposes(
            String tenantId,
            String driverRef,
            Collection<String> purposes) {
        invalidateLocalDriverPurposesByHash(tenantId, sha256Hex(normalizeTrim(driverRef)), purposes);
    }

    synchronized void invalidateLocalDriverPurposesByHash(
            String tenantId,
            String driverHash,
            Collection<String> purposes) {
        mutationEpoch++;
        if (driverHash == null || driverHash.isBlank() || purposes == null || purposes.isEmpty()) {
            return;
        }
        String normTenant = normalizeLower(tenantId);
        String normHash = normalizeTrim(driverHash);
        Set<String> normPurposes = normalizeUpperSet(purposes);
        if (normPurposes.isEmpty()) {
            return;
        }
        Iterator<Map.Entry<CacheKey, CacheEntry>> it = lruMap.entrySet().iterator();
        while (it.hasNext()) {
            CacheKey key = it.next().getKey();
            if (key.tenantId().equals(normTenant)
                    && key.driverHash().equals(normHash)
                    && normPurposes.contains(key.purposeCode())) {
                it.remove();
            }
        }
    }

    public void invalidateDriver(String tenantId, String driverRef) {
        invalidateLocalDriver(tenantId, driverRef);
        l2Cache.invalidateDriver(tenantId, driverRef);
    }

    synchronized void invalidateLocalDriver(String tenantId, String driverRef) {
        invalidateLocalDriverByHash(tenantId, sha256Hex(normalizeTrim(driverRef)));
    }

    synchronized void invalidateLocalDriverByHash(String tenantId, String driverHash) {
        mutationEpoch++;
        if (driverHash == null || driverHash.isBlank()) {
            return;
        }
        String normTenant = normalizeLower(tenantId);
        String normHash = normalizeTrim(driverHash);
        Iterator<Map.Entry<CacheKey, CacheEntry>> it = lruMap.entrySet().iterator();
        while (it.hasNext()) {
            CacheKey key = it.next().getKey();
            if (key.tenantId().equals(normTenant) && key.driverHash().equals(normHash)) {
                it.remove();
            }
        }
    }

    public void invalidateGrant(UUID grantId) {
        invalidateLocalGrant(grantId);
        l2Cache.invalidateGrant(grantId);
    }

    synchronized void invalidateLocalGrant(UUID grantId) {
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

    public void invalidateGrantId(UUID grantId) {
        invalidateGrant(grantId);
    }

    public void invalidateHub(String tenantId, String hubId) {
        invalidateLocalHub(tenantId, hubId);
        l2Cache.invalidateHub(tenantId, hubId);
    }

    synchronized void invalidateLocalHub(String tenantId, String hubId) {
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

    public void clear() {
        clearLocal();
        l2Cache.clear();
    }

    synchronized void clearLocal() {
        mutationEpoch++;
        lruMap.clear();
    }

    static String sha256Hex(String input) {
        try {
            byte[] digest = MessageDigest.getInstance("SHA-256")
                    .digest((input == null ? "" : input).getBytes(StandardCharsets.UTF_8));
            return HEX.formatHex(digest);
        } catch (NoSuchAlgorithmException ex) {
            throw new IllegalStateException("SHA-256 unavailable", ex);
        }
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
            String driverHash,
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
                    sha256Hex(normalizeTrim(driverRef)),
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
