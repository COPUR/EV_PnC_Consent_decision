package com.evpnc.consent.decision.projection;

import com.evpnc.consent.decision.cache.BoundedDecisionCache;
import com.evpnc.consent.decision.model.GrantProjection;
import com.evpnc.consent.decision.model.GrantStatus;
import com.evpnc.consent.decision.model.SafeguardProjection;
import com.evpnc.consent.decision.model.SafeguardStatus;
import java.time.Instant;
import java.util.Comparator;
import java.util.List;
import java.util.Locale;
import java.util.Objects;
import java.util.Optional;
import java.util.UUID;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.CopyOnWriteArrayList;

/**
 * In-memory CQRS read model storing projected grants and KVKK safeguards with immediate cache invalidation.
 */
public class ConsentReadModelStore {

    private final BoundedDecisionCache cache;
    private final ConcurrentHashMap<UUID, GrantProjection> grantsById = new ConcurrentHashMap<>();
    private final ConcurrentHashMap<DriverHubKey, CopyOnWriteArrayList<UUID>> grantIdsByDriverHub =
            new ConcurrentHashMap<>();
    private final ConcurrentHashMap<DriverPurposeKey, CopyOnWriteArrayList<UUID>> grantIdsByDriverPurpose =
            new ConcurrentHashMap<>();
    private final ConcurrentHashMap<UUID, SafeguardProjection> safeguardsById = new ConcurrentHashMap<>();
    private final ConcurrentHashMap<TenantHubKey, UUID> latestSafeguardByHub = new ConcurrentHashMap<>();

    public ConsentReadModelStore(BoundedDecisionCache cache) {
        this.cache = Objects.requireNonNull(cache, "cache must not be null");
    }

    public GrantProjection upsertGrant(GrantProjection incoming) {
        Objects.requireNonNull(incoming, "incoming grant projection must not be null");
        GrantProjection stored = grantsById.compute(incoming.grantId(), (id, existing) -> {
            if (existing != null && !existing.tenantId().equals(incoming.tenantId())) {
                throw new IllegalArgumentException("grantId belongs to another tenant");
            }
            if (existing != null && incoming.version() < existing.version()) {
                return existing;
            }
            if (existing != null
                    && incoming.version() == existing.version()
                    && existing.status() == GrantStatus.REVOKED
                    && incoming.status() == GrantStatus.ACTIVE) {
                return existing;
            }
            return incoming;
        });

        DriverHubKey key = new DriverHubKey(stored.tenantId(), stored.driverRef(), stored.hubId());
        grantIdsByDriverHub.computeIfAbsent(key, ignored -> new CopyOnWriteArrayList<>())
                .addIfAbsent(stored.grantId());

        for (String purpose : stored.purposes()) {
            DriverPurposeKey dpKey = new DriverPurposeKey(stored.tenantId(), stored.driverRef(), purpose);
            grantIdsByDriverPurpose.computeIfAbsent(dpKey, ignored -> new CopyOnWriteArrayList<>())
                    .addIfAbsent(stored.grantId());
        }

        // Immediately evict cached ALLOW decisions on any grant mutation, and across all hubs on REVOKED.
        cache.invalidateGrant(stored.grantId());
        cache.invalidateDriverHub(stored.tenantId(), stored.driverRef(), stored.hubId());
        if (stored.status() == GrantStatus.REVOKED) {
            cache.invalidateDriverPurposes(stored.tenantId(), stored.driverRef(), stored.purposes());
        }
        return stored;
    }

    public SafeguardProjection upsertSafeguard(SafeguardProjection incoming) {
        Objects.requireNonNull(incoming, "incoming safeguard projection must not be null");
        SafeguardProjection stored = safeguardsById.compute(incoming.safeguardId(), (id, existing) -> {
            if (existing != null && incoming.version() < existing.version()) {
                return existing;
            }
            if (existing != null
                    && incoming.version() == existing.version()
                    && existing.status() != SafeguardStatus.ACTIVE
                    && incoming.status() == SafeguardStatus.ACTIVE) {
                return existing;
            }
            return incoming;
        });

        TenantHubKey key = new TenantHubKey(stored.tenantId(), stored.hubId());
        latestSafeguardByHub.compute(key, (ignored, currentId) -> {
            if (currentId == null) {
                return stored.safeguardId();
            }
            SafeguardProjection current = safeguardsById.get(currentId);
            if (current == null || stored.version() >= current.version()) {
                return stored.safeguardId();
            }
            return currentId;
        });

        // Immediately evict cached ALLOW decisions for this hub whenever safeguard changes.
        cache.invalidateHub(stored.tenantId(), stored.hubId());
        return stored;
    }

    public Optional<GrantProjection> findLatestGrant(
            String tenantId,
            String driverRef,
            String hubId,
            String purposeCode) {
        if (isBlank(tenantId) || isBlank(driverRef) || isBlank(hubId) || isBlank(purposeCode)) {
            return Optional.empty();
        }
        String normPurpose = purposeCode.trim().toUpperCase(Locale.ROOT);
        DriverHubKey key = new DriverHubKey(
                tenantId.trim().toLowerCase(Locale.ROOT),
                driverRef.trim(),
                hubId.trim().toLowerCase(Locale.ROOT));
        List<UUID> ids = grantIdsByDriverHub.get(key);
        if (ids == null || ids.isEmpty()) {
            return Optional.empty();
        }
        return ids.stream()
                .map(grantsById::get)
                .filter(Objects::nonNull)
                .filter(g -> g.purposes().contains(normPurpose))
                .max(Comparator.comparing(
                                (GrantProjection g) -> g.grantedAt() != null ? g.grantedAt() : g.updatedAt())
                        .thenComparing(GrantProjection::updatedAt)
                        .thenComparingLong(GrantProjection::version));
    }

    public Optional<GrantProjection> findLatestRevocationForDriverPurpose(
            String tenantId,
            String driverRef,
            String purposeCode) {
        if (isBlank(tenantId) || isBlank(driverRef) || isBlank(purposeCode)) {
            return Optional.empty();
        }
        DriverPurposeKey key = new DriverPurposeKey(
                tenantId.trim().toLowerCase(Locale.ROOT),
                driverRef.trim(),
                purposeCode.trim().toUpperCase(Locale.ROOT));
        List<UUID> ids = grantIdsByDriverPurpose.get(key);
        if (ids == null || ids.isEmpty()) {
            return Optional.empty();
        }
        return ids.stream()
                .map(grantsById::get)
                .filter(Objects::nonNull)
                .filter(g -> g.status() == GrantStatus.REVOKED)
                .max(Comparator.comparing(ConsentReadModelStore::effectiveRevokedAt)
                        .thenComparingLong(GrantProjection::version)
                        .thenComparing(GrantProjection::updatedAt));
    }

    public boolean isSupersededByRevocation(GrantProjection activeGrant) {
        if (activeGrant == null) {
            return false;
        }
        for (String purpose : activeGrant.purposes()) {
            Optional<GrantProjection> rev = findLatestRevocationForDriverPurpose(
                    activeGrant.tenantId(), activeGrant.driverRef(), purpose);
            if (rev.isPresent() && isGrantSuperseded(activeGrant, rev.get().grantId(), effectiveRevokedAt(rev.get()))) {
                return true;
            }
        }
        return false;
    }

    public static boolean isGrantSuperseded(
            GrantProjection activeGrant,
            UUID revokedGrantId,
            Instant effectiveRevokedAt) {
        if (activeGrant == null) {
            return true;
        }
        if (revokedGrantId != null && revokedGrantId.equals(activeGrant.grantId())) {
            return true;
        }
        if (activeGrant.grantedAt() == null || effectiveRevokedAt == null) {
            return true;
        }
        return !activeGrant.grantedAt().isAfter(effectiveRevokedAt);
    }

    public static Instant effectiveRevokedAt(GrantProjection revokedGrant) {
        return revokedGrant.revokedAt() != null ? revokedGrant.revokedAt() : revokedGrant.updatedAt();
    }

    public boolean hasOtherActivePurposeGrant(
            String tenantId,
            String driverRef,
            String hubId,
            String excludedPurpose) {
        return hasOtherActivePurposeGrant(tenantId, driverRef, hubId, excludedPurpose, null);
    }

    public boolean hasOtherActivePurposeGrant(
            String tenantId,
            String driverRef,
            String hubId,
            String excludedPurpose,
            Instant now) {
        if (isBlank(tenantId) || isBlank(driverRef) || isBlank(hubId) || isBlank(excludedPurpose)) {
            return false;
        }
        String normExcluded = excludedPurpose.trim().toUpperCase(Locale.ROOT);
        DriverHubKey key = new DriverHubKey(
                tenantId.trim().toLowerCase(Locale.ROOT),
                driverRef.trim(),
                hubId.trim().toLowerCase(Locale.ROOT));
        List<UUID> ids = grantIdsByDriverHub.get(key);
        if (ids == null || ids.isEmpty()) {
            return false;
        }
        return ids.stream()
                .map(grantsById::get)
                .filter(Objects::nonNull)
                .anyMatch(g -> g.status() == GrantStatus.ACTIVE
                        && !g.purposes().contains(normExcluded)
                        && (now == null || !g.isExpiredAt(now))
                        && !isSupersededByRevocation(g));
    }

    public Optional<SafeguardProjection> findSafeguard(String tenantId, String hubId, UUID preferredSafeguardId) {
        if (isBlank(tenantId) || isBlank(hubId)) {
            return Optional.empty();
        }
        String normTenant = tenantId.trim().toLowerCase(Locale.ROOT);
        String normHub = hubId.trim().toLowerCase(Locale.ROOT);
        if (preferredSafeguardId != null) {
            SafeguardProjection preferred = safeguardsById.get(preferredSafeguardId);
            if (preferred != null && preferred.tenantId().equals(normTenant) && preferred.hubId().equals(normHub)) {
                return Optional.of(preferred);
            }
        }
        UUID hubSafeguardId = latestSafeguardByHub.get(new TenantHubKey(normTenant, normHub));
        if (hubSafeguardId == null) {
            return Optional.empty();
        }
        return Optional.ofNullable(safeguardsById.get(hubSafeguardId));
    }

    public void clear() {
        grantsById.clear();
        grantIdsByDriverHub.clear();
        grantIdsByDriverPurpose.clear();
        safeguardsById.clear();
        latestSafeguardByHub.clear();
        cache.clear();
    }

    private static boolean isBlank(String value) {
        return value == null || value.isBlank();
    }

    private record DriverHubKey(String tenantId, String driverRef, String hubId) {
    }

    private record DriverPurposeKey(String tenantId, String driverRef, String purposeCode) {
    }

    private record TenantHubKey(String tenantId, String hubId) {
    }
}
