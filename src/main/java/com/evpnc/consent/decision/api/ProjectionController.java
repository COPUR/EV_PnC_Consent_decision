package com.evpnc.consent.decision.api;

import com.evpnc.consent.decision.model.GrantProjection;
import com.evpnc.consent.decision.model.SafeguardProjection;
import com.evpnc.consent.decision.projection.ConsentReadModelStore;
import java.util.Locale;
import java.util.Objects;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestHeader;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

/**
 * CQRS projection ingestion endpoints updating the PDP read model and immediately invalidating caches.
 */
@RestController
@RequestMapping("/v1/projections")
public class ProjectionController {

    private final ConsentReadModelStore readModelStore;

    public ProjectionController(ConsentReadModelStore readModelStore) {
        this.readModelStore = Objects.requireNonNull(readModelStore, "readModelStore must not be null");
    }

    @PostMapping("/grants")
    public ResponseEntity<GrantProjection> upsertGrant(
            @RequestHeader(DecisionController.HEADER_TENANT_ID) String tenantId,
            @RequestBody GrantProjection projection) {
        assertTenantMatches(tenantId, projection.tenantId());
        GrantProjection stored = readModelStore.upsertGrant(projection);
        return ResponseEntity.accepted().body(stored);
    }

    @PostMapping("/safeguards")
    public ResponseEntity<SafeguardProjection> upsertSafeguard(
            @RequestHeader(DecisionController.HEADER_TENANT_ID) String tenantId,
            @RequestBody SafeguardProjection projection) {
        assertTenantMatches(tenantId, projection.tenantId());
        SafeguardProjection stored = readModelStore.upsertSafeguard(projection);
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
