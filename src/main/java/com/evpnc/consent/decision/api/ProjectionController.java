package com.evpnc.consent.decision.api;

import com.evpnc.consent.decision.auth.LocalOidcIssuerService;
import com.evpnc.consent.decision.model.GrantProjection;
import com.evpnc.consent.decision.model.SafeguardProjection;
import com.evpnc.consent.decision.persistence.PostgresRedisConsentStore;
import java.util.Locale;
import java.util.Objects;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestHeader;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

/**
 * CQRS projection ingestion endpoints updating the PDP read model and backing store.
 */
@RestController
@RequestMapping("/v1/projections")
public class ProjectionController {

    private final PostgresRedisConsentStore consentStore;
    private final LocalOidcIssuerService receiptSigner;
    private final String defaultEmaid;
    private final long defaultSpendCapMinor;

    public ProjectionController(
            PostgresRedisConsentStore consentStore,
            LocalOidcIssuerService receiptSigner) {
        this(consentStore, receiptSigner, "UNBOUND", 0L);
    }

    @Autowired
    public ProjectionController(
            PostgresRedisConsentStore consentStore,
            LocalOidcIssuerService receiptSigner,
            @Value("${evpnc.projections.default-emaid:UNBOUND}") String defaultEmaid,
            @Value("${evpnc.projections.default-spend-cap-minor:0}") long defaultSpendCapMinor) {
        this.consentStore = Objects.requireNonNull(consentStore, "consentStore must not be null");
        this.receiptSigner = Objects.requireNonNull(receiptSigner, "receiptSigner must not be null");
        this.defaultEmaid = (defaultEmaid == null || defaultEmaid.isBlank()) ? "UNBOUND" : defaultEmaid.trim();
        this.defaultSpendCapMinor = Math.max(0L, defaultSpendCapMinor);
    }

    @PostMapping("/grants")
    public ResponseEntity<GrantProjection> upsertGrant(
            @RequestHeader(DecisionController.HEADER_TENANT_ID) String tenantId,
            @RequestBody GrantProjection projection) {
        assertTenantMatches(tenantId, projection.tenantId());
        String mandateId = "mnd-" + projection.grantId().toString().substring(0, 8);
        String purpose = projection.purposes().iterator().next();
        String receiptJws = receiptSigner.signEs256Receipt(
                projection.grantId(),
                mandateId,
                projection.tenantId(),
                projection.driverRef(),
                projection.hubId(),
                purpose,
                projection.dataCategories(),
                projection.grantedAt() == null ? projection.updatedAt() : projection.grantedAt());
        PostgresRedisConsentStore.GrantRecord saved = consentStore.saveGrant(
                new PostgresRedisConsentStore.GrantRecord(
                        projection, mandateId, defaultEmaid, defaultSpendCapMinor, receiptJws));
        return ResponseEntity.accepted().body(saved.projection());
    }

    @PostMapping("/safeguards")
    public ResponseEntity<SafeguardProjection> upsertSafeguard(
            @RequestHeader(DecisionController.HEADER_TENANT_ID) String tenantId,
            @RequestBody SafeguardProjection projection) {
        assertTenantMatches(tenantId, projection.tenantId());
        SafeguardProjection stored = consentStore.saveSafeguard(projection);
        return ResponseEntity.accepted().body(stored);
    }

    private static void assertTenantMatches(String headerTenant, String bodyTenant) {
        if (headerTenant == null || headerTenant.isBlank()) {
            throw new DecisionApiException(HttpStatus.BAD_REQUEST, "TENANT_HEADER_BLANK",
                    "X-Tenant-Id header must not be blank");
        }
        String normalizedHeader = headerTenant.trim().toLowerCase(Locale.ROOT);
        if (!normalizedHeader.equals(bodyTenant)) {
            throw new DecisionApiException(HttpStatus.FORBIDDEN, "TENANT_MISMATCH",
                    "Projection tenantId does not match X-Tenant-Id header");
        }
    }
}
