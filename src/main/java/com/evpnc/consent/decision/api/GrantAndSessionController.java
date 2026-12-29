package com.evpnc.consent.decision.api;

import com.evpnc.consent.decision.audit.ExpiryAuditEntry;
import com.evpnc.consent.decision.audit.ImmutableExpiryAuditLedger;
import com.evpnc.consent.decision.auth.LocalOidcIssuerService;
import com.evpnc.consent.decision.model.DecisionOutcome;
import com.evpnc.consent.decision.model.DecisionResponse;
import com.evpnc.consent.decision.model.GrantProjection;
import com.evpnc.consent.decision.model.GrantStatus;
import com.evpnc.consent.decision.persistence.PostgresRedisConsentStore;
import com.evpnc.consent.decision.service.ConsentDecisionService;
import com.evpnc.consent.decision.service.PncConsentExpiryEnforcementService;
import com.evpnc.consent.decision.shared.CommandIdempotencyCache;
import io.micrometer.core.instrument.simple.SimpleMeterRegistry;
import java.net.URI;
import java.time.Clock;
import java.time.Instant;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Objects;
import java.util.Set;
import java.util.TreeSet;
import java.util.UUID;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestHeader;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

/**
 * REST endpoints for consent grant creation, signed ISO/IEC TS 27560 receipt retrieval,
 * and consented charging session authorization.
 */
@RestController
@RequestMapping("/v1")
public class GrantAndSessionController {

    private static final String HEADER_IDEMPOTENCY_KEY = "Idempotency-Key";

    private final PostgresRedisConsentStore consentStore;
    private final ConsentDecisionService decisionService;
    private final LocalOidcIssuerService receiptSigner;
    private final Clock clock;
    private final CommandIdempotencyCache idempotencyCache;
    private final PncConsentExpiryEnforcementService expiryEnforcementService;

    public GrantAndSessionController(
            PostgresRedisConsentStore consentStore,
            ConsentDecisionService decisionService,
            LocalOidcIssuerService receiptSigner,
            Clock clock) {
        this(consentStore, decisionService, receiptSigner, clock,
                new CommandIdempotencyCache(true, 10000, 3600L, clock, new SimpleMeterRegistry()),
                new PncConsentExpiryEnforcementService(consentStore, new ImmutableExpiryAuditLedger(), clock));
    }

    public GrantAndSessionController(
            PostgresRedisConsentStore consentStore,
            ConsentDecisionService decisionService,
            LocalOidcIssuerService receiptSigner,
            Clock clock,
            PncConsentExpiryEnforcementService expiryEnforcementService) {
        this(consentStore, decisionService, receiptSigner, clock,
                new CommandIdempotencyCache(true, 10000, 3600L, clock, new SimpleMeterRegistry()),
                expiryEnforcementService);
    }

    public GrantAndSessionController(
            PostgresRedisConsentStore consentStore,
            ConsentDecisionService decisionService,
            LocalOidcIssuerService receiptSigner,
            Clock clock,
            CommandIdempotencyCache idempotencyCache) {
        this(consentStore, decisionService, receiptSigner, clock, idempotencyCache,
                new PncConsentExpiryEnforcementService(consentStore, new ImmutableExpiryAuditLedger(), clock));
    }

    @Autowired
    public GrantAndSessionController(
            PostgresRedisConsentStore consentStore,
            ConsentDecisionService decisionService,
            LocalOidcIssuerService receiptSigner,
            Clock clock,
            CommandIdempotencyCache idempotencyCache,
            PncConsentExpiryEnforcementService expiryEnforcementService) {
        this.consentStore = Objects.requireNonNull(consentStore, "consentStore must not be null");
        this.decisionService = Objects.requireNonNull(decisionService, "decisionService must not be null");
        this.receiptSigner = Objects.requireNonNull(receiptSigner, "receiptSigner must not be null");
        this.clock = Objects.requireNonNull(clock, "clock must not be null");
        this.idempotencyCache = Objects.requireNonNull(idempotencyCache, "idempotencyCache must not be null");
        this.expiryEnforcementService = Objects.requireNonNull(
                expiryEnforcementService, "expiryEnforcementService must not be null");
    }

    @PostMapping("/grants")
    public ResponseEntity<Map<String, Object>> createGrant(
            @RequestHeader(DecisionController.HEADER_TENANT_ID) String tenantId,
            @RequestHeader(value = HEADER_IDEMPOTENCY_KEY, required = false) String idempotencyKey,
            @RequestHeader(value = DecisionController.HEADER_MANDATE_ID, required = false) String explicitMandateId,
            @RequestBody CreateGrantRequest request) {
        String normalizedTenant = normalizeTenant(tenantId);
        if (request == null || request.driverRef() == null || request.driverRef().isBlank()) {
            throw new DecisionApiException(HttpStatus.BAD_REQUEST, "INVALID_GRANT_REQUEST",
                    "driverRef is required");
        }
        String hubId = defaultText(request.hubId(), "hubject").toLowerCase(Locale.ROOT);
        String purposeCode = defaultText(request.purposeCode(), "CHARGING_AUTHORISATION")
                .toUpperCase(Locale.ROOT);
        Set<String> categories = (request.dataCategories() == null || request.dataCategories().isEmpty())
                ? Set.of("EMAID_CONTRACT_REF")
                : request.dataCategories();
        String emaid = defaultText(request.emaid(), "TR*EMS*C0001*1");
        long spendCapMinor = request.spendCapMinor() > 0 ? request.spendCapMinor() : 150000L;
        String fingerprint = normalizedTenant + "|" + request.driverRef().trim() + "|" + hubId + "|"
                + purposeCode + "|" + new TreeSet<>(categories) + "|" + request.safeguardId() + "|"
                + emaid + "|" + spendCapMinor + "|" + defaultText(explicitMandateId, "");

        Map<String, Object> body = idempotencyCache.execute(
                "create_grant", normalizedTenant, idempotencyKey, fingerprint, () -> {
                    Instant now = clock.instant();
                    UUID grantId = UUID.randomUUID();
                    String mandateId = defaultText(explicitMandateId,
                            "mnd-" + grantId.toString().substring(0, 8));
                    GrantProjection projection = new GrantProjection(
                            grantId, normalizedTenant, 1L, request.driverRef().trim(),
                            hubId, Set.of(purposeCode), categories, GrantStatus.ACTIVE,
                            request.safeguardId(), now, now.plusSeconds(86400L), null, now);
                    String receiptJws = receiptSigner.signEs256Receipt(
                            grantId, mandateId, normalizedTenant, projection.driverRef(),
                            hubId, purposeCode, projection.dataCategories(), now);
                    consentStore.saveGrant(new PostgresRedisConsentStore.GrantRecord(
                            projection, mandateId, emaid, spendCapMinor, receiptJws));

                    Map<String, Object> created = new LinkedHashMap<>();
                    created.put("grantId", grantId);
                    created.put("mandateId", mandateId);
                    created.put("tenantId", normalizedTenant);
                    created.put("driverRef", projection.driverRef());
                    created.put("hubId", hubId);
                    created.put("purposeCode", purposeCode);
                    created.put("status", GrantStatus.ACTIVE.name());
                    created.put("emaid", emaid);
                    created.put("spendCapMinor", spendCapMinor);
                    created.put("receiptJws", receiptJws);
                    return created;
                });
        return ResponseEntity.created(URI.create("/v1/grants/" + body.get("grantId"))).body(body);
    }

    @GetMapping("/grants/{grantId}/receipt")
    public ResponseEntity<Map<String, Object>> getReceipt(
            @RequestHeader(DecisionController.HEADER_TENANT_ID) String tenantId,
            @PathVariable UUID grantId) {
        String normalizedTenant = normalizeTenant(tenantId);
        PostgresRedisConsentStore.GrantRecord record = consentStore.findGrant(grantId)
                .orElseThrow(() -> new DecisionApiException(
                        HttpStatus.NOT_FOUND, "GRANT_NOT_FOUND", "Grant not found: " + grantId));
        if (!normalizedTenant.equals(record.projection().tenantId())) {
            throw new DecisionApiException(
                    HttpStatus.FORBIDDEN, "TENANT_MISMATCH", "Grant belongs to another tenant");
        }
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("schema", "ISO/IEC TS 27560");
        body.put("alg", "ES256");
        body.put("grantId", record.projection().grantId());
        body.put("mandateId", record.mandateId());
        body.put("status", record.projection().status().name());
        body.put("signatureValid", receiptSigner.verifyEs256Receipt(record.receiptJws()));
        body.put("receiptJws", record.receiptJws());
        return ResponseEntity.ok(body);
    }

    @PostMapping("/grants/{grantId}/expiry-check")
    public ResponseEntity<Map<String, Object>> checkGrantExpiry(
            @RequestHeader(DecisionController.HEADER_TENANT_ID) String tenantId,
            @PathVariable UUID grantId,
            @RequestBody(required = false) ExpiryCheckRequest request) {
        String normalizedTenant = normalizeTenant(tenantId);
        Instant evaluatedAt = request == null ? null : request.evaluatedAt();
        PncConsentExpiryEnforcementService.ExpiryEvaluationResult result =
                expiryEnforcementService.evaluateExpiry(
                        new PncConsentExpiryEnforcementService.ExpiryCheckCommand(
                                normalizedTenant, grantId, evaluatedAt));
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("grantId", result.grantId());
        body.put("tenantId", result.tenantId());
        body.put("decisionOutcome", result.outcome().name());
        body.put("reasonCode", result.reasonCode().name());
        body.put("expired", result.expired());
        body.put("evaluatedAt", result.evaluatedAt().toString());
        body.put("expiresAt", result.expiresAt() == null ? null : result.expiresAt().toString());
        body.put("auditId", result.auditEntry().auditId());
        body.put("auditSequence", result.auditEntry().sequence());
        body.put("auditEntryHash", result.auditEntry().entryHash());
        return ResponseEntity.ok(body);
    }

    @GetMapping("/grants/{grantId}/expiry-audit")
    public ResponseEntity<Map<String, Object>> getExpiryAudit(
            @RequestHeader(DecisionController.HEADER_TENANT_ID) String tenantId,
            @PathVariable UUID grantId) {
        String normalizedTenant = normalizeTenant(tenantId);
        List<ExpiryAuditEntry> entries = expiryEnforcementService.getAuditTrail(normalizedTenant, grantId);
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("grantId", grantId);
        body.put("tenantId", normalizedTenant);
        body.put("integrityVerified", expiryEnforcementService.verifyLedgerIntegrity(normalizedTenant));
        body.put("entries", entries);
        return ResponseEntity.ok(body);
    }

    @PostMapping("/sessions/authorize")
    public ResponseEntity<Map<String, Object>> authorizeSession(
            @RequestHeader(DecisionController.HEADER_TENANT_ID) String tenantId,
            @RequestHeader(value = DecisionController.HEADER_TRACEPARENT, required = false) String traceparent,
            @RequestHeader(value = HEADER_IDEMPOTENCY_KEY, required = false) String idempotencyKey,
            @RequestHeader(value = DecisionController.HEADER_MANDATE_ID, required = false) String mandateId,
            @RequestBody SessionAuthorizeRequest request) {
        String normalizedTenant = normalizeTenant(tenantId);
        if (request == null || request.driverRef() == null || request.driverRef().isBlank()) {
            throw new DecisionApiException(HttpStatus.BAD_REQUEST, "INVALID_SESSION_REQUEST",
                    "driverRef is required");
        }
        String hubId = defaultText(request.hubId(), "hubject").toLowerCase(Locale.ROOT);
        String purposeCode = defaultText(request.purposeCode(), "CHARGING_AUTHORISATION")
                .toUpperCase(Locale.ROOT);
        Set<String> categories = (request.requestedDataCategories() == null
                || request.requestedDataCategories().isEmpty())
                ? Set.of("EMAID_CONTRACT_REF")
                : request.requestedDataCategories();
        String emaid = defaultText(request.emaid(), "TR*EMS*C0001*1");
        String currency = defaultText(request.currency(), "TRY");
        long amountMinor = Math.max(0L, request.amountMinor());
        String fingerprint = normalizedTenant + "|" + request.driverRef().trim() + "|" + hubId + "|"
                + emaid + "|" + purposeCode + "|" + new TreeSet<>(categories) + "|" + amountMinor
                + "|" + currency + "|" + defaultText(mandateId, "");

        Map<String, Object> body = idempotencyCache.execute(
                "authorize_session", normalizedTenant, idempotencyKey, fingerprint, () -> {
                    String correlationId = "corr-sess-" + UUID.randomUUID().toString().substring(0, 8);
                    DecisionResponse decision = decisionService.evaluate(
                            new ConsentDecisionService.EvaluateCommand(
                                    normalizedTenant, request.driverRef().trim(), hubId, purposeCode,
                                    categories, correlationId, traceparent, mandateId));
                    UUID sessionId = UUID.randomUUID();
                    String sessionState = "DENIED";
                    String receiptJws = "";
                    if (decision.outcome() == DecisionOutcome.ALLOW) {
                        boolean capOk = consentStore.tryDebitSpendCap(
                                normalizedTenant, request.driverRef().trim(), amountMinor);
                        sessionState = capOk ? "CAPTURED" : "CAP_EXCEEDED";
                        if (decision.grantId() != null) {
                            receiptJws = consentStore.findGrant(decision.grantId())
                                    .map(PostgresRedisConsentStore.GrantRecord::receiptJws)
                                    .orElse("");
                        }
                    }
                    if (decision.grantId() != null) {
                        consentStore.saveSession(
                                sessionId, normalizedTenant, decision.grantId(), decision.decisionId(),
                                request.driverRef().trim(), emaid, amountMinor, currency,
                                sessionState, clock.instant());
                    }

                    Map<String, Object> created = new LinkedHashMap<>();
                    created.put("sessionId", sessionId);
                    created.put("decisionId", decision.decisionId());
                    created.put("decisionOutcome", decision.outcome().name());
                    created.put("reasonCode", decision.reasonCode().name());
                    created.put("sessionState", sessionState);
                    created.put("grantId", decision.grantId());
                    created.put("emaid", emaid);
                    created.put("amountMinor", amountMinor);
                    created.put("currency", currency);
                    created.put("receiptJws", receiptJws);
                    return created;
                });
        return ResponseEntity.ok(body);
    }

    private static String normalizeTenant(String tenantId) {
        if (tenantId == null || tenantId.isBlank()) {
            throw new DecisionApiException(HttpStatus.BAD_REQUEST, "TENANT_HEADER_BLANK",
                    "X-Tenant-Id header must not be blank");
        }
        return tenantId.trim().toLowerCase(Locale.ROOT);
    }

    private static String defaultText(String value, String fallback) {
        return (value == null || value.isBlank()) ? fallback : value.trim();
    }

    /**
     * Request payload for {@code POST /v1/grants}.
     */
    public record CreateGrantRequest(
            String driverRef,
            String hubId,
            String purposeCode,
            Set<String> dataCategories,
            UUID safeguardId,
            String emaid,
            long spendCapMinor) {
    }

    /**
     * Request payload for {@code POST /v1/grants/{grantId}/expiry-check}.
     */
    public record ExpiryCheckRequest(Instant evaluatedAt) {
    }

    /**
     * Request payload for {@code POST /v1/sessions/authorize}.
     */
    public record SessionAuthorizeRequest(
            String driverRef,
            String hubId,
            String emaid,
            String purposeCode,
            Set<String> requestedDataCategories,
            long amountMinor,
            String currency) {
    }
}
