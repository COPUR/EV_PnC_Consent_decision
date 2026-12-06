package com.evpnc.consent.decision.api;

import java.time.Clock;
import java.time.Instant;
import java.util.Arrays;
import java.util.LinkedHashMap;
import java.util.Locale;
import java.util.Map;
import java.util.Objects;
import java.util.Set;
import java.util.UUID;
import java.util.stream.Collectors;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestHeader;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

/**
 * Fail-closed dry-run partner revocation webhook receiver simulating external roaming hub
 * allowlisting and idempotent acknowledgement without contacting external partner networks.
 */
@RestController
@RequestMapping("/v1/partner-webhooks")
public class PartnerWebhookReceiverController {

    private static final int MAX_IDEMPOTENCY_ENTRIES = 10_000;

    private final Clock clock;
    private final boolean receiverEnabled;
    private final Set<String> allowlist;
    private final Map<String, PartnerWebhookAckResponse> idempotencyStore;

    @Autowired
    public PartnerWebhookReceiverController(
            Clock clock,
            @Value("${evpnc.partner.receiver.enabled:false}") boolean receiverEnabled,
            @Value("${evpnc.partner.receiver.allowlist:}") String allowlistCsv) {
        this.clock = Objects.requireNonNull(clock, "clock must not be null");
        this.receiverEnabled = receiverEnabled;
        this.allowlist = parseAllowlist(allowlistCsv);
        this.idempotencyStore = new LinkedHashMap<>(64, 0.75f, true) {
            @Override
            protected boolean removeEldestEntry(Map.Entry<String, PartnerWebhookAckResponse> eldest) {
                return size() > MAX_IDEMPOTENCY_ENTRIES;
            }
        };
    }

    @PostMapping("/{partnerId}/revocations")
    public ResponseEntity<PartnerWebhookAckResponse> receiveRevocation(
            @RequestHeader(DecisionController.HEADER_TENANT_ID) String tenantId,
            @PathVariable String partnerId,
            @RequestBody(required = false) PartnerRevocationWebhookRequest request) {
        if (tenantId == null || tenantId.isBlank()) {
            throw new DecisionApiException(
                    HttpStatus.BAD_REQUEST,
                    "TENANT_HEADER_BLANK",
                    "X-Tenant-Id header must not be blank");
        }
        String normalizedTenant = tenantId.trim().toLowerCase(Locale.ROOT);
        if (request != null && request.tenantId() != null && !request.tenantId().isBlank()) {
            String bodyTenant = request.tenantId().trim().toLowerCase(Locale.ROOT);
            if (!normalizedTenant.equals(bodyTenant)) {
                throw new DecisionApiException(
                        HttpStatus.FORBIDDEN,
                        "TENANT_MISMATCH",
                        "Webhook tenantId does not match X-Tenant-Id header");
            }
        }

        String normalizedPartner = partnerId == null ? "" : partnerId.trim().toLowerCase(Locale.ROOT);
        if (normalizedPartner.isBlank()) {
            throw new DecisionApiException(
                    HttpStatus.BAD_REQUEST,
                    "INVALID_PARTNER_ID",
                    "partnerId must not be blank");
        }
        if (!receiverEnabled) {
            throw new DecisionApiException(
                    HttpStatus.SERVICE_UNAVAILABLE,
                    "PARTNER_RECEIVER_DISABLED",
                    "Partner dry-run webhook receiver is disabled");
        }
        if (allowlist.isEmpty() || !allowlist.contains(normalizedPartner)) {
            throw new DecisionApiException(
                    HttpStatus.SERVICE_UNAVAILABLE,
                    "PARTNER_NOT_ALLOWLISTED",
                    "Partner is not allowlisted: " + normalizedPartner);
        }
        if (request == null || (request.taskId() == null && request.grantId() == null)) {
            throw new DecisionApiException(
                    HttpStatus.BAD_REQUEST,
                    "INVALID_WEBHOOK_PAYLOAD",
                    "taskId or grantId is required");
        }

        String effectiveTaskId = request.taskId() != null
                ? request.taskId().toString()
                : request.grantId().toString();
        String idempotencyKey = normalizedTenant + ":" + normalizedPartner + ":" + effectiveTaskId;
        PartnerWebhookAckResponse ack;
        synchronized (idempotencyStore) {
            ack = idempotencyStore.computeIfAbsent(idempotencyKey, ignored -> new PartnerWebhookAckResponse(
                    "dry-run",
                    "ACKNOWLEDGED",
                    normalizedPartner,
                    normalizedTenant,
                    request.taskId(),
                    request.grantId(),
                    "dryrun-" + normalizedPartner + "-" + effectiveTaskId,
                    clock.instant()));
        }
        return ResponseEntity.accepted().body(ack);
    }

    private static Set<String> parseAllowlist(String allowlistCsv) {
        if (allowlistCsv == null || allowlistCsv.isBlank()) {
            return Set.of();
        }
        return Arrays.stream(allowlistCsv.split(","))
                .map(String::trim)
                .filter(s -> !s.isEmpty())
                .map(s -> s.toLowerCase(Locale.ROOT))
                .collect(Collectors.toUnmodifiableSet());
    }

    /**
     * Inbound dry-run revocation webhook payload from {@code EV_PnC_Consent_registry}.
     */
    public record PartnerRevocationWebhookRequest(
            UUID taskId,
            UUID eventId,
            String tenantId,
            UUID grantId,
            Integer grantVersion,
            String driverRef,
            String hubId,
            String purposeCode,
            String reasonCode,
            String correlationId) {
    }

    /**
     * Dry-run partner revocation webhook acknowledgement payload.
     */
    public record PartnerWebhookAckResponse(
            String mode,
            String status,
            String partnerId,
            String tenantId,
            UUID taskId,
            UUID grantId,
            String ackReference,
            Instant receivedAt) {
    }
}
