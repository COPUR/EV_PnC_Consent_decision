package com.evpnc.consent.decision.auth;

import com.evpnc.consent.decision.api.DecisionController;
import com.evpnc.consent.decision.web.PublicOriginResolver;
import jakarta.servlet.http.HttpServletRequest;
import java.net.URI;
import java.time.Clock;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.http.ProblemDetail;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

/**
 * Local OIDC discovery, JWKS, and RS256 token endpoints ({@code AUTH_MODE=local-issuer}).
 */
@RestController
public class OidcDiscoveryController {

    private final LocalOidcIssuerService issuerService;
    private final PublicOriginResolver originResolver;
    private final Clock clock;

    public OidcDiscoveryController(
            LocalOidcIssuerService issuerService,
            PublicOriginResolver originResolver,
            Clock clock) {
        this.issuerService = Objects.requireNonNull(issuerService, "issuerService must not be null");
        this.originResolver = Objects.requireNonNull(originResolver, "originResolver must not be null");
        this.clock = Objects.requireNonNull(clock, "clock must not be null");
    }

    @GetMapping("/.well-known/openid-configuration")
    public ResponseEntity<Map<String, Object>> discovery(HttpServletRequest request) {
        if (!issuerService.isLocalIssuerEnabled()) {
            return ResponseEntity.notFound().build();
        }
        String issuer = originResolver.resolveOrigin(request);
        Map<String, Object> metadata = new LinkedHashMap<>();
        metadata.put("issuer", issuer);
        metadata.put("jwks_uri", originResolver.publicUrl(request, "/jwks.json"));
        metadata.put("token_endpoint", originResolver.publicUrl(request, "/oauth/token"));
        metadata.put("response_types_supported", List.of("token"));
        metadata.put("subject_types_supported", List.of("public"));
        metadata.put("id_token_signing_alg_values_supported", List.of("RS256"));
        metadata.put("scopes_supported", LocalOidcIssuerService.DEFAULT_SCOPES);
        return ResponseEntity.ok(metadata);
    }

    @GetMapping("/jwks.json")
    public ResponseEntity<Map<String, Object>> jwks() {
        if (!issuerService.isLocalIssuerEnabled()) {
            return ResponseEntity.notFound().build();
        }
        return ResponseEntity.ok(issuerService.jwkSetJson());
    }

    @PostMapping(value = "/oauth/token", consumes = MediaType.APPLICATION_JSON_VALUE)
    public ResponseEntity<?> issueTokenJson(
            @RequestBody(required = false) Map<String, Object> body,
            HttpServletRequest request) {
        String username = body == null ? null : asString(body.get("username"));
        String password = body == null ? null : asString(body.get("password"));
        String tenantId = body == null ? null : asString(body.get("tenant_id"));
        return issueTokenResponse(username, password, tenantId, request);
    }

    @PostMapping(value = "/oauth/token", consumes = MediaType.APPLICATION_FORM_URLENCODED_VALUE)
    public ResponseEntity<?> issueTokenForm(
            @RequestParam(required = false) String username,
            @RequestParam(required = false) String password,
            @RequestParam(name = "tenant_id", required = false) String tenantId,
            HttpServletRequest request) {
        return issueTokenResponse(username, password, tenantId, request);
    }

    private ResponseEntity<?> issueTokenResponse(
            String username,
            String password,
            String tenantId,
            HttpServletRequest request) {
        if (!issuerService.isLocalIssuerEnabled()) {
            return ResponseEntity.status(HttpStatus.NOT_FOUND).build();
        }
        String issuer = originResolver.resolveOrigin(request);
        Optional<LocalOidcIssuerService.TokenResponse> issued = issuerService.authenticateAndIssue(
                username, password, tenantId, issuer);
        if (issued.isEmpty()) {
            ProblemDetail problem = ProblemDetail.forStatusAndDetail(
                    HttpStatus.UNAUTHORIZED, "Invalid operator credentials");
            problem.setType(URI.create("https://errors.evpnc.org/consent-decision/invalid-credentials"));
            problem.setTitle(HttpStatus.UNAUTHORIZED.getReasonPhrase());
            problem.setInstance(URI.create(request.getRequestURI()));
            problem.setProperty("code", "INVALID_CREDENTIALS");
            problem.setProperty("timestamp", clock.instant().toString());
            String corr = request.getHeader(DecisionController.HEADER_CORRELATION_ID);
            if (corr != null && !corr.isBlank()) {
                problem.setProperty("correlationId", corr.trim());
            }
            return ResponseEntity.status(HttpStatus.UNAUTHORIZED)
                    .header(HttpHeaders.WWW_AUTHENTICATE,
                            "Bearer realm=\"evpnc-consent\", error=\"invalid_client\"")
                    .contentType(MediaType.APPLICATION_PROBLEM_JSON)
                    .body(problem);
        }

        LocalOidcIssuerService.TokenResponse tok = issued.get();
        Map<String, Object> payload = new LinkedHashMap<>();
        payload.put("access_token", tok.accessToken());
        payload.put("token_type", tok.tokenType());
        payload.put("expires_in", tok.expiresIn());
        payload.put("scope", tok.scope());
        payload.put("issuer", tok.issuer());
        return ResponseEntity.ok()
                .header(HttpHeaders.CACHE_CONTROL, "no-store")
                .body(payload);
    }

    private static String asString(Object value) {
        return value == null ? null : String.valueOf(value);
    }
}
