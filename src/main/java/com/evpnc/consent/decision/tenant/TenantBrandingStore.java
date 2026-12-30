package com.evpnc.consent.decision.tenant;

import com.evpnc.consent.decision.api.DecisionApiException;
import java.net.URI;
import java.time.Instant;
import java.util.Locale;
import java.util.Objects;
import java.util.Optional;
import java.util.concurrent.ConcurrentHashMap;
import java.util.regex.Pattern;
import org.springframework.http.HttpStatus;
import org.springframework.stereotype.Component;

/**
 * Thread-safe, fail-closed, tenant-isolated store for per-eMSP portal branding ({@code RC-TEN-002}).
 * Rejects invalid branding inputs before mutating state and preserves idempotency on identical upserts.
 */
@Component
public class TenantBrandingStore {

    public static final String CODE_INVALID_BRANDING = "INVALID_BRANDING_CONFIG";
    public static final String CODE_INVALID_TENANT_ID = "INVALID_TENANT_ID";

    private static final Pattern TENANT_ID_PATTERN = Pattern.compile("^[a-z0-9][a-z0-9-]{1,62}$");
    private static final Pattern HEX_COLOR_PATTERN = Pattern.compile("^#[0-9A-Fa-f]{6}$");
    private static final Pattern EMAIL_PATTERN = Pattern.compile("^[^\\s@<>\"']+@[A-Za-z0-9.-]+\\.[A-Za-z]{2,}$");

    private final ConcurrentHashMap<String, TenantBranding> brandingByTenant = new ConcurrentHashMap<>();

    public TenantBranding upsert(String rawTenantId, TenantBrandingRequest request, Instant now) {
        String tenantId = normalizeAndValidateTenantId(rawTenantId);
        if (request == null) {
            throw invalidBranding("Branding payload is required");
        }
        Objects.requireNonNull(now, "now must not be null");

        String displayName = validateDisplayName(request.displayName());
        String primaryColor = validateHexColor(request.primaryColor(), "primaryColor");
        String accentColor = validateHexColor(request.accentColor(), "accentColor");
        String logoUrl = validateHttpsUrl(request.logoUrl(), "logoUrl", true);
        String supportEmail = validateEmail(request.supportEmail());
        String legalNoticeUrl = validateHttpsUrl(request.legalNoticeUrl(), "legalNoticeUrl", false);

        TenantBranding candidate = new TenantBranding(
                tenantId,
                displayName,
                primaryColor,
                accentColor,
                logoUrl,
                supportEmail,
                legalNoticeUrl,
                1L,
                now);

        return brandingByTenant.compute(tenantId, (key, existing) -> {
            if (existing == null) {
                return candidate;
            }
            if (existing.hasSameAttributes(candidate)) {
                return existing;
            }
            return new TenantBranding(
                    tenantId,
                    displayName,
                    primaryColor,
                    accentColor,
                    logoUrl,
                    supportEmail,
                    legalNoticeUrl,
                    existing.version() + 1L,
                    now);
        });
    }

    public Optional<TenantBranding> findByTenantId(String rawTenantId) {
        if (rawTenantId == null || rawTenantId.isBlank()) {
            return Optional.empty();
        }
        String normalized = rawTenantId.trim().toLowerCase(Locale.ROOT);
        return Optional.ofNullable(brandingByTenant.get(normalized));
    }

    public int count() {
        return brandingByTenant.size();
    }

    public void clear() {
        brandingByTenant.clear();
    }

    public static String normalizeAndValidateTenantId(String rawTenantId) {
        if (rawTenantId == null || rawTenantId.isBlank()) {
            throw new DecisionApiException(
                    HttpStatus.BAD_REQUEST, CODE_INVALID_TENANT_ID, "tenantId must not be blank");
        }
        String normalized = rawTenantId.trim().toLowerCase(Locale.ROOT);
        if (!TENANT_ID_PATTERN.matcher(normalized).matches()) {
            throw new DecisionApiException(
                    HttpStatus.BAD_REQUEST,
                    CODE_INVALID_TENANT_ID,
                    "tenantId must match [a-z0-9][a-z0-9-]{1,62}");
        }
        return normalized;
    }

    private static String validateDisplayName(String value) {
        if (value == null || value.isBlank()) {
            throw invalidBranding("displayName is required");
        }
        String trimmed = value.trim();
        if (trimmed.length() > 120) {
            throw invalidBranding("displayName must not exceed 120 characters");
        }
        if (trimmed.indexOf('<') >= 0 || trimmed.indexOf('>') >= 0) {
            throw invalidBranding("displayName must not contain HTML angle brackets");
        }
        return trimmed;
    }

    private static String validateHexColor(String value, String field) {
        if (value == null || !HEX_COLOR_PATTERN.matcher(value.trim()).matches()) {
            throw invalidBranding(field + " must be a valid 6-digit hex color (#RRGGBB)");
        }
        return value.trim().toUpperCase(Locale.ROOT);
    }

    private static String validateHttpsUrl(String value, String field, boolean required) {
        if (value == null || value.isBlank()) {
            if (required) {
                throw invalidBranding(field + " is required and must use https");
            }
            return null;
        }
        String trimmed = value.trim();
        URI uri;
        try {
            uri = URI.create(trimmed);
        } catch (IllegalArgumentException ex) {
            throw invalidBranding(field + " is not a valid URI");
        }
        if (!"https".equalsIgnoreCase(uri.getScheme()) || uri.getHost() == null || uri.getHost().isBlank()) {
            throw invalidBranding(field + " must be an absolute https:// URL");
        }
        return trimmed;
    }

    private static String validateEmail(String value) {
        if (value == null || value.isBlank()) {
            throw invalidBranding("supportEmail is required");
        }
        String trimmed = value.trim();
        if (!EMAIL_PATTERN.matcher(trimmed).matches()) {
            throw invalidBranding("supportEmail must be a valid email address");
        }
        return trimmed;
    }

    private static DecisionApiException invalidBranding(String detail) {
        return new DecisionApiException(HttpStatus.BAD_REQUEST, CODE_INVALID_BRANDING, detail);
    }
}
