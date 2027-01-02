package com.evpnc.consent.decision.fapi2;

import com.evpnc.consent.decision.api.DecisionController;
import com.evpnc.consent.decision.web.PublicOriginResolver;
import jakarta.servlet.http.HttpServletRequest;
import java.net.URI;
import java.time.Clock;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Objects;
import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.http.ProblemDetail;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.ExceptionHandler;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestHeader;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

/**
 * HTTP endpoints for the FAPI 2.0 Mock Mobility Consent Service (CON-21 / N-03):
 * discovery, JWKS (T-NHS-08), PAR, mTLS-bound token/assertion issuance, and SSF events.
 */
@RestController
public class MockMobilityConsentController {

    public static final String HEADER_MTLS_THUMBPRINT = "X-SSL-Client-Cert-Thumbprint";
    public static final String HEADER_IDEMPOTENCY_KEY = "Idempotency-Key";

    private final MockMobilityConsentService service;
    private final PublicOriginResolver originResolver;
    private final Clock clock;

    public MockMobilityConsentController(
            MockMobilityConsentService service,
            PublicOriginResolver originResolver,
            Clock clock) {
        this.service = Objects.requireNonNull(service, "service must not be null");
        this.originResolver = Objects.requireNonNull(originResolver, "originResolver must not be null");
        this.clock = Objects.requireNonNull(clock, "clock must not be null");
    }

    @GetMapping("/.well-known/fapi2-mobility-consent-configuration")
    public ResponseEntity<Map<String, Object>> fapi2Discovery(HttpServletRequest request) {
        if (!service.isEnabled()) {
            return ResponseEntity.status(HttpStatus.NOT_FOUND)
                    .header(HttpHeaders.CACHE_CONTROL, "no-store")
                    .build();
        }
        String issuer = originResolver.resolveOrigin(request);
        Map<String, Object> metadata = new LinkedHashMap<>();
        metadata.put("issuer", issuer);
        metadata.put("jwks_uri", originResolver.publicUrl(request, "/fapi2/jwks.json"));
        metadata.put("pushed_authorization_request_endpoint", originResolver.publicUrl(request, "/fapi2/par"));
        metadata.put("token_endpoint", originResolver.publicUrl(request, "/fapi2/token"));
        metadata.put("require_pushed_authorization_requests", true);
        metadata.put("tls_client_certificate_bound_access_tokens", true);
        metadata.put("grant_types_supported", List.of(
                MockMobilityConsentService.GRANT_TYPE_PAR_ASSERTION,
                MockMobilityConsentService.GRANT_TYPE_AUTH_CODE));
        metadata.put("token_endpoint_auth_methods_supported", List.of(
                "tls_client_auth",
                "self_signed_tls_client_auth"));
        metadata.put("code_challenge_methods_supported", List.of("S256"));
        metadata.put("id_token_signing_alg_values_supported", List.of("ES256"));
        metadata.put("scopes_supported", MockMobilityConsentService.SUPPORTED_SCOPES.stream().sorted().toList());
        metadata.put("consent_version", MockMobilityConsentService.CONSENT_VERSION);
        return ResponseEntity.ok(metadata);
    }

    @GetMapping("/.well-known/ssf-configuration")
    public ResponseEntity<Map<String, Object>> ssfDiscovery(HttpServletRequest request) {
        if (!service.isEnabled()) {
            return ResponseEntity.status(HttpStatus.NOT_FOUND)
                    .header(HttpHeaders.CACHE_CONTROL, "no-store")
                    .build();
        }
        String issuer = originResolver.resolveOrigin(request);
        Map<String, Object> metadata = new LinkedHashMap<>();
        metadata.put("issuer", issuer);
        metadata.put("jwks_uri", originResolver.publicUrl(request, "/fapi2/jwks.json"));
        metadata.put("events_endpoint", originResolver.publicUrl(request, "/fapi2/ssf/events"));
        // 12f-allow: RFC 8935 SSF poll delivery method identifier URI
        metadata.put("delivery_methods_supported", List.of(
                "https://schemas.openid.net/secevent/risc/delivery-method/poll"));
        metadata.put("events_supported", MockMobilityConsentService.SUPPORTED_SSF_EVENTS.stream().sorted().toList());
        return ResponseEntity.ok(metadata);
    }

    @GetMapping("/fapi2/jwks.json")
    public ResponseEntity<Map<String, Object>> jwks() {
        if (!service.isEnabled()) {
            return ResponseEntity.status(HttpStatus.NOT_FOUND)
                    .header(HttpHeaders.CACHE_CONTROL, "no-store")
                    .build();
        }
        return ResponseEntity.ok(service.jwkSetJson());
    }

    @PostMapping(value = "/fapi2/par", consumes = MediaType.APPLICATION_JSON_VALUE)
    public ResponseEntity<Map<String, Object>> pushedAuthorizationRequest(
            @RequestBody(required = false) Map<String, Object> body,
            @RequestHeader(name = HEADER_MTLS_THUMBPRINT, required = false) String certThumbprint,
            @RequestHeader(name = HEADER_IDEMPOTENCY_KEY, required = false) String idempotencyKey) {
        requireServiceEnabled();
        MockMobilityConsentService.ParCommand cmd = body == null ? null : new MockMobilityConsentService.ParCommand(
                asString(body, "client_id"),
                asString(body, "redirect_uri"),
                asString(body, "scope"),
                asString(body, "code_challenge"),
                asString(body, "code_challenge_method"),
                asString(body, "driver_ref"),
                asString(body, "hub_id"),
                asString(body, "state"));
        return createParResponse(cmd, certThumbprint, idempotencyKey);
    }

    @PostMapping(value = "/fapi2/par", consumes = MediaType.APPLICATION_FORM_URLENCODED_VALUE)
    public ResponseEntity<Map<String, Object>> pushedAuthorizationRequestForm(
            @RequestParam(name = "client_id", required = false) String clientId,
            @RequestParam(name = "redirect_uri", required = false) String redirectUri,
            @RequestParam(name = "scope", required = false) String scope,
            @RequestParam(name = "code_challenge", required = false) String codeChallenge,
            @RequestParam(name = "code_challenge_method", required = false) String codeChallengeMethod,
            @RequestParam(name = "driver_ref", required = false) String driverRef,
            @RequestParam(name = "hub_id", required = false) String hubId,
            @RequestParam(name = "state", required = false) String state,
            @RequestHeader(name = HEADER_MTLS_THUMBPRINT, required = false) String certThumbprint,
            @RequestHeader(name = HEADER_IDEMPOTENCY_KEY, required = false) String idempotencyKey) {
        requireServiceEnabled();
        MockMobilityConsentService.ParCommand cmd = new MockMobilityConsentService.ParCommand(
                clientId, redirectUri, scope, codeChallenge, codeChallengeMethod, driverRef, hubId, state);
        return createParResponse(cmd, certThumbprint, idempotencyKey);
    }

    private ResponseEntity<Map<String, Object>> createParResponse(
            MockMobilityConsentService.ParCommand cmd,
            String certThumbprint,
            String idempotencyKey) {
        MockMobilityConsentService.ParResult result =
                service.createPushedAuthorizationRequest(cmd, certThumbprint, idempotencyKey);
        Map<String, Object> payload = new LinkedHashMap<>();
        payload.put("request_uri", result.requestUri());
        payload.put("expires_in", result.expiresIn());
        return ResponseEntity.status(HttpStatus.CREATED)
                .header(HttpHeaders.CACHE_CONTROL, "no-store")
                .body(payload);
    }

    @PostMapping(value = "/fapi2/token", consumes = MediaType.APPLICATION_JSON_VALUE)
    public ResponseEntity<Map<String, Object>> issueTokenAndAssertion(
            @RequestBody(required = false) Map<String, Object> body,
            @RequestHeader(name = HEADER_MTLS_THUMBPRINT, required = false) String certThumbprint,
            @RequestHeader(name = HEADER_IDEMPOTENCY_KEY, required = false) String idempotencyKey,
            HttpServletRequest request) {
        requireServiceEnabled();
        MockMobilityConsentService.TokenCommand cmd = body == null
                ? null
                : new MockMobilityConsentService.TokenCommand(
                        asString(body, "grant_type"),
                        asString(body, "request_uri"),
                        asString(body, "client_id"),
                        asString(body, "code_verifier"));
        return issueTokenResponse(cmd, certThumbprint, idempotencyKey, request);
    }

    @PostMapping(value = "/fapi2/token", consumes = MediaType.APPLICATION_FORM_URLENCODED_VALUE)
    public ResponseEntity<Map<String, Object>> issueTokenAndAssertionForm(
            @RequestParam(name = "grant_type", required = false) String grantType,
            @RequestParam(name = "request_uri", required = false) String requestUri,
            @RequestParam(name = "client_id", required = false) String clientId,
            @RequestParam(name = "code_verifier", required = false) String codeVerifier,
            @RequestHeader(name = HEADER_MTLS_THUMBPRINT, required = false) String certThumbprint,
            @RequestHeader(name = HEADER_IDEMPOTENCY_KEY, required = false) String idempotencyKey,
            HttpServletRequest request) {
        requireServiceEnabled();
        MockMobilityConsentService.TokenCommand cmd = new MockMobilityConsentService.TokenCommand(
                grantType, requestUri, clientId, codeVerifier);
        return issueTokenResponse(cmd, certThumbprint, idempotencyKey, request);
    }

    private ResponseEntity<Map<String, Object>> issueTokenResponse(
            MockMobilityConsentService.TokenCommand cmd,
            String certThumbprint,
            String idempotencyKey,
            HttpServletRequest request) {
        String issuer = originResolver.resolveOrigin(request);
        MockMobilityConsentService.TokenAssertionResult result =
                service.exchangeParForAssertion(cmd, certThumbprint, issuer, idempotencyKey);
        Map<String, Object> payload = new LinkedHashMap<>();
        payload.put("access_token", result.accessToken());
        payload.put("consent_assertion", result.consentAssertion());
        payload.put("token_type", result.tokenType());
        payload.put("expires_in", result.expiresIn());
        payload.put("scope", result.scope());
        payload.put("consent_version", result.consentVersion());
        payload.put("cnf", Map.of("x5t#S256", result.cnfX5tS256()));
        return ResponseEntity.ok()
                .header(HttpHeaders.CACHE_CONTROL, "no-store")
                .body(payload);
    }

    @PostMapping(value = "/fapi2/ssf/events", consumes = MediaType.APPLICATION_JSON_VALUE)
    public ResponseEntity<Map<String, Object>> emitSsfEvent(
            @RequestBody(required = false) Map<String, Object> body,
            @RequestHeader(name = HEADER_MTLS_THUMBPRINT, required = false) String certThumbprint,
            @RequestHeader(name = HEADER_IDEMPOTENCY_KEY, required = false) String idempotencyKey,
            HttpServletRequest request) {
        requireServiceEnabled();
        MockMobilityConsentService.SsfEventCommand cmd = body == null
                ? null
                : new MockMobilityConsentService.SsfEventCommand(
                        asString(body, "event_type"),
                        asString(body, "driver_ref"),
                        asString(body, "hub_id"),
                        asString(body, "consent_id"),
                        asString(body, "reason"));
        String issuer = originResolver.resolveOrigin(request);
        MockMobilityConsentService.SsfEventRecord record =
                service.emitSsfEvent(cmd, certThumbprint, issuer, idempotencyKey);
        return ResponseEntity.accepted()
                .header(HttpHeaders.CACHE_CONTROL, "no-store")
                .body(toEventMap(record));
    }

    @GetMapping("/fapi2/ssf/events")
    public ResponseEntity<Map<String, Object>> listSsfEvents(
            @RequestParam(name = "driver_ref", required = false) String driverRef,
            @RequestParam(name = "event_type", required = false) String eventType) {
        if (!service.isEnabled()) {
            return ResponseEntity.status(HttpStatus.NOT_FOUND)
                    .header(HttpHeaders.CACHE_CONTROL, "no-store")
                    .build();
        }
        List<Map<String, Object>> events = service.listSsfEvents(driverRef, eventType).stream()
                .map(MockMobilityConsentController::toEventMap)
                .toList();
        return ResponseEntity.ok()
                .header(HttpHeaders.CACHE_CONTROL, "no-store")
                .body(Map.of("events", events));
    }

    @ExceptionHandler(MockMobilityConsentException.class)
    public ResponseEntity<ProblemDetail> handleFapi2Exception(
            MockMobilityConsentException ex,
            HttpServletRequest request) {
        ProblemDetail problem = ProblemDetail.forStatusAndDetail(ex.status(), ex.getMessage());
        problem.setType(URI.create("https://errors.evpnc.org/fapi2-mobility-consent/"
                + ex.code().toLowerCase(Locale.ROOT).replace('_', '-')));
        problem.setTitle(ex.status().getReasonPhrase());
        problem.setInstance(URI.create(request.getRequestURI()));
        problem.setProperty("code", ex.code());
        problem.setProperty("timestamp", clock.instant().toString());
        String correlation = request.getHeader(DecisionController.HEADER_CORRELATION_ID);
        if (correlation != null && !correlation.isBlank()) {
            problem.setProperty("correlationId", correlation.trim());
        }
        return ResponseEntity.status(ex.status())
                .header(HttpHeaders.CACHE_CONTROL, "no-store")
                .contentType(MediaType.APPLICATION_PROBLEM_JSON)
                .body(problem);
    }

    private void requireServiceEnabled() {
        if (!service.isEnabled()) {
            throw new MockMobilityConsentException(
                    HttpStatus.NOT_FOUND, "MOCK_SERVICE_DISABLED", "Mock Mobility Consent Service is disabled");
        }
    }

    private static Map<String, Object> toEventMap(MockMobilityConsentService.SsfEventRecord record) {
        Map<String, Object> map = new LinkedHashMap<>();
        map.put("event_id", record.eventId());
        map.put("event_type", record.eventType());
        map.put("driver_ref", record.driverRef());
        map.put("hub_id", record.hubId());
        map.put("consent_id", record.consentId());
        map.put("issued_at", record.issuedAt().toString());
        map.put("set_jwt", record.setJwt());
        return map;
    }

    private static String asString(Map<String, Object> body, String field) {
        Object value = body.get(field);
        if (value == null) {
            return null;
        }
        if (!(value instanceof String str)) {
            throw new MockMobilityConsentException(
                    HttpStatus.BAD_REQUEST,
                    "INVALID_REQUEST",
                    "Field '" + field + "' must be a JSON string");
        }
        return str;
    }
}
