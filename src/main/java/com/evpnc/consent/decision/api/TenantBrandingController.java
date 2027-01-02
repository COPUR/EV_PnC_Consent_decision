package com.evpnc.consent.decision.api;

import com.evpnc.consent.decision.persistence.PostgresRedisConsentStore;
import com.evpnc.consent.decision.shared.CommandIdempotencyCache;
import com.evpnc.consent.decision.tenant.TenantBranding;
import com.evpnc.consent.decision.tenant.TenantBrandingRequest;
import com.evpnc.consent.decision.tenant.TenantBrandingStore;
import io.micrometer.core.instrument.Counter;
import io.micrometer.core.instrument.MeterRegistry;
import io.micrometer.core.instrument.simple.SimpleMeterRegistry;
import java.time.Clock;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Objects;
import org.springframework.beans.factory.ObjectProvider;
import org.springframework.http.CacheControl;
import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.PutMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestHeader;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

/**
 * Multi-tenant isolation and per-eMSP branding API ({@code CON-20}, {@code CON-93},
 * {@code CON-94}, {@code RC-TEN-001}, {@code RC-TEN-002}). Enforces strict tenant boundary checks
 * and {@code Cache-Control: no-store} on all branding and grant queries.
 */
@RestController
@RequestMapping("/v1/tenants")
public class TenantBrandingController {

    public static final String CODE_TENANT_BRANDING_NOT_FOUND = "TENANT_BRANDING_NOT_FOUND";
    public static final String METRIC_BRANDING_UPSERT = "evpnc.tenant.branding.upsert";
    public static final String METRIC_GRANTS_LIST = "evpnc.tenant.grants.list";
    public static final String METRIC_TENANT_MISMATCH = "evpnc.tenant.isolation.mismatch";
    private static final String HEADER_IDEMPOTENCY_KEY = "Idempotency-Key";
    private static final String VARY_TENANT_AUTH = "Authorization, X-Tenant-Id";

    private final TenantBrandingStore brandingStore;
    private final PostgresRedisConsentStore consentStore;
    private final CommandIdempotencyCache idempotencyCache;
    private final Clock clock;
    private final Counter upsertCounter;
    private final Counter grantsListCounter;
    private final Counter tenantMismatchCounter;

    public TenantBrandingController(
            TenantBrandingStore brandingStore,
            PostgresRedisConsentStore consentStore,
            CommandIdempotencyCache idempotencyCache,
            Clock clock,
            ObjectProvider<MeterRegistry> meterRegistryProvider) {
        this.brandingStore = Objects.requireNonNull(brandingStore, "brandingStore must not be null");
        this.consentStore = Objects.requireNonNull(consentStore, "consentStore must not be null");
        this.idempotencyCache = Objects.requireNonNull(idempotencyCache, "idempotencyCache must not be null");
        this.clock = Objects.requireNonNull(clock, "clock must not be null");
        MeterRegistry registry = meterRegistryProvider != null
                ? meterRegistryProvider.getIfAvailable(SimpleMeterRegistry::new)
                : new SimpleMeterRegistry();
        this.upsertCounter = Counter.builder(METRIC_BRANDING_UPSERT)
                .description("Per-eMSP tenant branding upsert requests")
                .register(registry);
        this.grantsListCounter = Counter.builder(METRIC_GRANTS_LIST)
                .description("Tenant-scoped consent grant list queries")
                .register(registry);
        this.tenantMismatchCounter = Counter.builder(METRIC_TENANT_MISMATCH)
                .description("Cross-tenant access rejections enforced at controller boundary")
                .register(registry);
    }

    @PutMapping("/{tenantId}/branding")
    public ResponseEntity<Map<String, Object>> putBranding(
            @PathVariable String tenantId,
            @RequestHeader(DecisionController.HEADER_TENANT_ID) String headerTenantId,
            @RequestHeader(value = HEADER_IDEMPOTENCY_KEY, required = false) String idempotencyKey,
            @RequestBody TenantBrandingRequest request) {
        return upsertBrandingInternal(tenantId, headerTenantId, idempotencyKey, request);
    }

    @PostMapping("/{tenantId}/branding")
    public ResponseEntity<Map<String, Object>> postBranding(
            @PathVariable String tenantId,
            @RequestHeader(DecisionController.HEADER_TENANT_ID) String headerTenantId,
            @RequestHeader(value = HEADER_IDEMPOTENCY_KEY, required = false) String idempotencyKey,
            @RequestBody TenantBrandingRequest request) {
        return upsertBrandingInternal(tenantId, headerTenantId, idempotencyKey, request);
    }

    @GetMapping("/{tenantId}/branding")
    public ResponseEntity<Map<String, Object>> getBranding(
            @PathVariable String tenantId,
            @RequestHeader(DecisionController.HEADER_TENANT_ID) String headerTenantId) {
        String normalizedTenant = assertTenantBoundary(tenantId, headerTenantId);
        TenantBranding branding = brandingStore.findByTenantId(normalizedTenant)
                .orElseThrow(() -> new DecisionApiException(
                        HttpStatus.NOT_FOUND,
                        CODE_TENANT_BRANDING_NOT_FOUND,
                        "Branding not configured for tenant: " + normalizedTenant));
        return ResponseEntity.ok()
                .cacheControl(CacheControl.noStore())
                .header(HttpHeaders.VARY, VARY_TENANT_AUTH)
                .header(DecisionController.HEADER_TENANT_ID, normalizedTenant)
                .body(toBody(branding));
    }

    @GetMapping("/{tenantId}/grants")
    public ResponseEntity<Map<String, Object>> listTenantGrants(
            @PathVariable String tenantId,
            @RequestHeader(DecisionController.HEADER_TENANT_ID) String headerTenantId) {
        String normalizedTenant = assertTenantBoundary(tenantId, headerTenantId);
        List<Map<String, Object>> grants = consentStore.findGrantsByTenant(normalizedTenant).stream()
                .map(TenantBrandingController::toGrantSummary)
                .toList();
        grantsListCounter.increment();
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("tenantId", normalizedTenant);
        body.put("grants", grants);
        return ResponseEntity.ok()
                .cacheControl(CacheControl.noStore())
                .header(HttpHeaders.VARY, VARY_TENANT_AUTH)
                .header(DecisionController.HEADER_TENANT_ID, normalizedTenant)
                .body(body);
    }

    private ResponseEntity<Map<String, Object>> upsertBrandingInternal(
            String pathTenantId,
            String headerTenantId,
            String idempotencyKey,
            TenantBrandingRequest request) {
        String normalizedTenant = assertTenantBoundary(pathTenantId, headerTenantId);
        String fingerprint = buildFingerprint(normalizedTenant, request);
        Map<String, Object> body = idempotencyCache.execute(
                "upsert_tenant_branding",
                normalizedTenant,
                idempotencyKey,
                fingerprint,
                () -> toBody(brandingStore.upsert(normalizedTenant, request, clock.instant())));
        upsertCounter.increment();
        return ResponseEntity.ok()
                .cacheControl(CacheControl.noStore())
                .header(HttpHeaders.VARY, VARY_TENANT_AUTH)
                .header(DecisionController.HEADER_TENANT_ID, normalizedTenant)
                .body(body);
    }

    private String assertTenantBoundary(String pathTenantId, String headerTenantId) {
        if (headerTenantId == null || headerTenantId.isBlank()) {
            throw new DecisionApiException(
                    HttpStatus.BAD_REQUEST,
                    "TENANT_HEADER_BLANK",
                    "X-Tenant-Id header must not be blank");
        }
        String normalizedPath = TenantBrandingStore.normalizeAndValidateTenantId(pathTenantId);
        String normalizedHeader = headerTenantId.trim().toLowerCase(Locale.ROOT);
        if (!normalizedPath.equals(normalizedHeader)) {
            tenantMismatchCounter.increment();
            throw new DecisionApiException(
                    HttpStatus.FORBIDDEN,
                    "TENANT_MISMATCH",
                    "Target tenantId does not match X-Tenant-Id header");
        }
        return normalizedPath;
    }

    public static String buildFingerprint(String tenantId, TenantBrandingRequest req) {
        if (req == null) {
            return encodeField(tenantId) + "null;";
        }
        return encodeField(tenantId)
                + encodeField(req.displayName())
                + encodeField(req.primaryColor())
                + encodeField(req.accentColor())
                + encodeField(req.logoUrl())
                + encodeField(req.supportEmail())
                + encodeField(req.legalNoticeUrl());
    }

    private static String encodeField(String value) {
        String trimmed = value == null ? "" : value.trim();
        return trimmed.length() + ":" + trimmed + ";";
    }

    private static Map<String, Object> toBody(TenantBranding branding) {
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("tenantId", branding.tenantId());
        body.put("displayName", branding.displayName());
        body.put("primaryColor", branding.primaryColor());
        body.put("accentColor", branding.accentColor());
        body.put("logoUrl", branding.logoUrl());
        body.put("supportEmail", branding.supportEmail());
        body.put("legalNoticeUrl", branding.legalNoticeUrl());
        body.put("version", branding.version());
        body.put("updatedAt", branding.updatedAt().toString());
        return body;
    }

    private static Map<String, Object> toGrantSummary(PostgresRedisConsentStore.GrantRecord record) {
        Map<String, Object> item = new LinkedHashMap<>();
        item.put("grantId", record.projection().grantId());
        item.put("tenantId", record.projection().tenantId());
        item.put("driverRef", record.projection().driverRef());
        item.put("hubId", record.projection().hubId());
        item.put("status", record.projection().status().name());
        item.put("mandateId", record.mandateId());
        item.put("emaid", record.emaid());
        item.put("spendCapMinor", record.spendCapMinor());
        return item;
    }
}
