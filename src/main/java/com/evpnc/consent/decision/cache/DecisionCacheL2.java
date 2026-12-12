package com.evpnc.consent.decision.cache;

import com.evpnc.consent.decision.model.DecisionResponse;
import java.util.Collection;
import java.util.Optional;
import java.util.Set;
import java.util.UUID;
import java.util.function.BooleanSupplier;

/**
 * Distributed L2 decision cache port paired with Pub/Sub local-L1 invalidation.
 */
public interface DecisionCacheL2 {

    DecisionCacheL2 NO_OP = new NoOpDecisionCacheL2();

    Optional<BoundedDecisionCache.CachedDecision> get(
            String tenantId,
            String driverRef,
            String hubId,
            String purposeCode,
            Set<String> requestedCategories);

    default void put(DecisionResponse response) {
        put(response, () -> true);
    }

    void put(DecisionResponse response, BooleanSupplier stillValid);

    void invalidateDriverHub(String tenantId, String driverRef, String hubId);

    void invalidateDriverPurposes(String tenantId, String driverRef, Collection<String> purposes);

    void invalidateDriver(String tenantId, String driverRef);

    void invalidateGrant(UUID grantId);

    void invalidateHub(String tenantId, String hubId);

    void clear();

    /**
     * Default no-op implementation used when L2 caching is disabled or unconfigured.
     */
    final class NoOpDecisionCacheL2 implements DecisionCacheL2 {

        @Override
        public Optional<BoundedDecisionCache.CachedDecision> get(
                String tenantId,
                String driverRef,
                String hubId,
                String purposeCode,
                Set<String> requestedCategories) {
            return Optional.empty();
        }

        @Override
        public void put(DecisionResponse response, BooleanSupplier stillValid) {
        }

        @Override
        public void invalidateDriverHub(String tenantId, String driverRef, String hubId) {
        }

        @Override
        public void invalidateDriverPurposes(String tenantId, String driverRef, Collection<String> purposes) {
        }

        @Override
        public void invalidateDriver(String tenantId, String driverRef) {
        }

        @Override
        public void invalidateGrant(UUID grantId) {
        }

        @Override
        public void invalidateHub(String tenantId, String hubId) {
        }

        @Override
        public void clear() {
        }
    }
}
