package com.evpnc.consent.decision.tenant;

import java.time.Instant;
import java.util.Objects;

/**
 * Validated, immutable per-eMSP tenant branding configuration ({@code RC-TEN-002}).
 */
public record TenantBranding(
        String tenantId,
        String displayName,
        String primaryColor,
        String accentColor,
        String logoUrl,
        String supportEmail,
        String legalNoticeUrl,
        long version,
        Instant updatedAt) {

    public TenantBranding {
        Objects.requireNonNull(tenantId, "tenantId must not be null");
        Objects.requireNonNull(displayName, "displayName must not be null");
        Objects.requireNonNull(primaryColor, "primaryColor must not be null");
        Objects.requireNonNull(accentColor, "accentColor must not be null");
        Objects.requireNonNull(logoUrl, "logoUrl must not be null");
        Objects.requireNonNull(supportEmail, "supportEmail must not be null");
        Objects.requireNonNull(updatedAt, "updatedAt must not be null");
        if (version < 1L) {
            throw new IllegalArgumentException("version must be >= 1");
        }
    }

    public boolean hasSameAttributes(TenantBranding other) {
        return other != null
                && displayName.equals(other.displayName)
                && primaryColor.equals(other.primaryColor)
                && accentColor.equals(other.accentColor)
                && logoUrl.equals(other.logoUrl)
                && supportEmail.equals(other.supportEmail)
                && Objects.equals(legalNoticeUrl, other.legalNoticeUrl);
    }
}
