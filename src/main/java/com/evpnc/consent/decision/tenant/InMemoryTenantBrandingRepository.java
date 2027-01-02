package com.evpnc.consent.decision.tenant;

import com.evpnc.consent.decision.api.DecisionApiException;
import java.util.Objects;
import java.util.Optional;
import java.util.concurrent.ConcurrentHashMap;
import org.springframework.http.HttpStatus;

/**
 * Bounded, thread-safe in-memory {@link TenantBrandingRepository} for local/test runs when
 * {@code DATABASE_URL} is not configured and {@code DATABASE_REQUIRED=false}.
 */
public class InMemoryTenantBrandingRepository implements TenantBrandingRepository {

    public static final String CODE_CAPACITY_EXCEEDED = "TENANT_BRANDING_CAPACITY_EXCEEDED";

    private final int maxEntries;
    private final ConcurrentHashMap<String, TenantBranding> brandingByTenant = new ConcurrentHashMap<>();

    public InMemoryTenantBrandingRepository(int maxEntries) {
        this.maxEntries = Math.max(1, maxEntries);
    }

    @Override
    public TenantBranding upsert(TenantBranding candidate) {
        Objects.requireNonNull(candidate, "candidate must not be null");
        return brandingByTenant.compute(candidate.tenantId(), (key, existing) -> {
            if (existing == null) {
                if (brandingByTenant.size() >= maxEntries) {
                    throw new DecisionApiException(
                            HttpStatus.SERVICE_UNAVAILABLE,
                            CODE_CAPACITY_EXCEEDED,
                            "Tenant branding store capacity exceeded");
                }
                return candidate;
            }
            if (existing.hasSameAttributes(candidate)) {
                return existing;
            }
            return new TenantBranding(
                    candidate.tenantId(),
                    candidate.displayName(),
                    candidate.primaryColor(),
                    candidate.accentColor(),
                    candidate.logoUrl(),
                    candidate.supportEmail(),
                    candidate.legalNoticeUrl(),
                    existing.version() + 1L,
                    candidate.updatedAt());
        });
    }

    @Override
    public Optional<TenantBranding> findByTenantId(String normalizedTenantId) {
        if (normalizedTenantId == null || normalizedTenantId.isBlank()) {
            return Optional.empty();
        }
        return Optional.ofNullable(brandingByTenant.get(normalizedTenantId));
    }

    @Override
    public int count() {
        return brandingByTenant.size();
    }

    @Override
    public void clear() {
        brandingByTenant.clear();
    }
}
