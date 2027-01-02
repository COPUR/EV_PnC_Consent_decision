package com.evpnc.consent.decision.tenant;

import com.evpnc.consent.decision.api.DecisionApiException;
import java.net.URI;
import java.time.Instant;
import java.util.Locale;
import java.util.Objects;
import java.util.Optional;
import java.util.regex.Pattern;
import org.springframework.http.HttpStatus;

/**
 * Thread-safe, fail-closed, tenant-isolated store for per-eMSP portal branding ({@code RC-TEN-002}).
 * Rejects invalid branding inputs before mutating state and delegates persistence to a durable
 * {@link TenantBrandingRepository} while preserving idempotency on identical upserts.
 */
public class TenantBrandingStore {

    public static final String CODE_INVALID_BRANDING = "INVALID_BRANDING_CONFIG";
    public static final String CODE_INVALID_TENANT_ID = "INVALID_TENANT_ID";
    public static final int DEFAULT_MAX_ENTRIES = 10_000;

    private static final int MAX_DISPLAY_NAME_LENGTH = 120;
    private static final int MAX_URL_LENGTH = 512;
    private static final int MAX_EMAIL_LENGTH = 254;
    private static final Pattern TENANT_ID_PATTERN = Pattern.compile("^[a-z0-9][a-z0-9-]{1,62}$");
    private static final Pattern HEX_COLOR_PATTERN = Pattern.compile("^#[0-9A-Fa-f]{6}$");
    private static final Pattern EMAIL_PATTERN = Pattern.compile(
            "^[A-Za-z0-9](?:[A-Za-z0-9._%+-]*[A-Za-z0-9])?"
                    + "@[A-Za-z0-9](?:[A-Za-z0-9-]*[A-Za-z0-9])?"
                    + "(?:\\.[A-Za-z0-9](?:[A-Za-z0-9-]*[A-Za-z0-9])?)*\\.[A-Za-z]{2,}$");

    private final TenantBrandingRepository repository;

    public TenantBrandingStore() {
        this(new InMemoryTenantBrandingRepository(DEFAULT_MAX_ENTRIES));
    }

    public TenantBrandingStore(TenantBrandingRepository repository) {
        this.repository = Objects.requireNonNull(repository, "repository must not be null");
    }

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

        return repository.upsert(candidate);
    }

    public Optional<TenantBranding> findByTenantId(String rawTenantId) {
        if (rawTenantId == null || rawTenantId.isBlank()) {
            return Optional.empty();
        }
        String normalized = rawTenantId.trim().toLowerCase(Locale.ROOT);
        if (!TENANT_ID_PATTERN.matcher(normalized).matches()) {
            return Optional.empty();
        }
        return repository.findByTenantId(normalized);
    }

    public int count() {
        return repository.count();
    }

    public void clear() {
        repository.clear();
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
        if (trimmed.length() > MAX_DISPLAY_NAME_LENGTH) {
            throw invalidBranding("displayName must not exceed 120 characters");
        }
        if (trimmed.indexOf('<') >= 0 || trimmed.indexOf('>') >= 0 || containsControlChar(trimmed)) {
            throw invalidBranding("displayName must not contain HTML angle brackets or control characters");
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
        if (trimmed.length() > MAX_URL_LENGTH
                || containsControlChar(trimmed)
                || trimmed.indexOf('\\') >= 0) {
            throw invalidBranding(field + " exceeds maximum length or contains disallowed characters");
        }
        URI uri;
        try {
            uri = URI.create(trimmed);
        } catch (IllegalArgumentException ex) {
            throw invalidBranding(field + " is not a valid URI");
        }
        String host = uri.getHost();
        if (!"https".equalsIgnoreCase(uri.getScheme())
                || host == null
                || host.isBlank()
                || uri.getRawUserInfo() != null
                || isDisallowedUrlHost(host)) {
            throw invalidBranding(
                    field + " must be a public https:// URL without embedded credentials or internal hosts");
        }
        return trimmed;
    }

    private static boolean isDisallowedUrlHost(String rawHost) {
        String host = rawHost.trim().toLowerCase(Locale.ROOT);
        // 12f-allow: loopback/metadata host rejection for tenant branding URL validation
        if ("localhost".equals(host) || host.endsWith(".localhost")
                || "0.0.0.0".equals(host) || "::1".equals(host) || "[::1]".equals(host)
                || host.startsWith("127.") || host.startsWith("169.254.")
                || host.startsWith("[fe80:") || host.startsWith("fe80:")) {
            return true;
        }
        return !host.contains(".");
    }

    private static String validateEmail(String value) {
        if (value == null || value.isBlank()) {
            throw invalidBranding("supportEmail is required");
        }
        String trimmed = value.trim();
        if (trimmed.length() > MAX_EMAIL_LENGTH
                || containsControlChar(trimmed)
                || trimmed.contains("..")
                || !EMAIL_PATTERN.matcher(trimmed).matches()) {
            throw invalidBranding("supportEmail must be a valid email address");
        }
        return trimmed;
    }

    private static boolean containsControlChar(String value) {
        for (int i = 0; i < value.length(); i++) {
            if (Character.isISOControl(value.charAt(i))) {
                return true;
            }
        }
        return false;
    }

    private static DecisionApiException invalidBranding(String detail) {
        return new DecisionApiException(HttpStatus.BAD_REQUEST, CODE_INVALID_BRANDING, detail);
    }
}
