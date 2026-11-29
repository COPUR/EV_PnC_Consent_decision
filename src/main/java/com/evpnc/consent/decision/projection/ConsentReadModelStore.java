package com.evpnc.consent.decision.projection;

import com.evpnc.consent.decision.cache.BoundedDecisionCache;
import com.evpnc.consent.decision.model.GrantProjection;
import com.evpnc.consent.decision.model.GrantStatus;
import com.evpnc.consent.decision.model.SafeguardProjection;
import com.evpnc.consent.decision.model.SafeguardStatus;
import java.util.Comparator;
import java.util.List;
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
    private final ConcurrentHashMap<UUID, SafeguardProjection> safeguardsById = new ConcurrentHashMap<>();
    private final ConcurrentHashMap<TenantHubKey, UUID> latestSafeguardByHub = new ConcurrentHashMap<>();

    public ConsentReadModelStore(BoundedDecisionCache cache) {
        this.cache = Objects.requireNonNull(cache, "cache must not be null");
    }

    public GrantProjection upsertGrant(GrantProjection incoming) {
        Objects.requireNonNull(incoming, "incoming grant projection must not be null");
        GrantProjection stored = grantsById.compute(incoming.grantId(), (id, existing) -> {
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

        // Immediately evict cached ALLOW decisions for this driver/hub or grantId on any state update.
        cache.invalidateGrantId(stored.grantId());
        cache.invalidateDriverHub(stored.tenantId(), stored.driverRef(), stored.hubId());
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
        DriverHubKey key = new DriverHubKey(tenantId, driverRef, hubId);
        List<UUID> ids = grantIdsByDriverHub.get(key);
        if (ids == null || ids.isEmpty()) {
            return Optional.empty();
        }
        return ids.stream()
                .map(grantsById::get)
                .filter(Objects::nonNull)
                .filter(g -> g.purposes().contains(purposeCode))
                .max(Comparator.comparingLong(GrantProjection::version)
                        .thenComparing(GrantProjection::updatedAt));
    }

    public boolean hasOtherActivePurposeGrant(
            String tenantId,
            String driverRef,
            String hubId,
            String excludedPurpose) {
        DriverHubKey key = new DriverHubKey(tenantId, driverRef, hubId);
        List<UUID> ids = grantIdsByDriverHub.get(key);
        if (ids == null || ids.isEmpty()) {
            return false;
        }
        return ids.stream()
                .map(grantsById::get)
                .filter(Objects::nonNull)
                .anyMatch(g -> g.status() == GrantStatus.ACTIVE && !g.purposes().contains(excludedPurpose));
    }

    public Optional<SafeguardProjection> findSafeguard(String tenantId, String hubId, UUID preferredSafeguardId) {
        if (preferredSafeguardId != null) {
            SafeguardProjection preferred = safeguardsById.get(preferredSafeguardId);
            if (preferred != null && preferred.tenantId().equals(tenantId) && preferred.hubId().equals(hubId)) {
                return Optional.of(preferred);
            }
        }
        UUID hubSafeguardId = latestSafeguardByHub.get(new TenantHubKey(tenantId, hubId));
        if (hubSafeguardId == null) {
            return Optional.empty();
        }
        return Optional.ofNullable(safeguardsById.get(hubSafeguardId));
    }

    public void clear() {
        grantsById.clear();
        grantIdsByDriverHub.clear();
        safeguardsById.clear();
        latestSafeguardByHub.clear();
        cache.clear();
    }

    private record DriverHubKey(String tenantId, String driverRef, String hubId) {
    }

    private record TenantHubKey(String tenantId, String hubId) {
    }
}
