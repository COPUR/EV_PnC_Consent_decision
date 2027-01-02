package com.evpnc.consent.decision.auth;

import com.evpnc.consent.decision.api.DecisionController;
import com.evpnc.consent.decision.web.PublicOriginResolver;
import com.nimbusds.jose.JOSEException;
import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.crypto.RSASSAVerifier;
import com.nimbusds.jose.jwk.JWK;
import com.nimbusds.jose.jwk.JWKSet;
import com.nimbusds.jose.jwk.RSAKey;
import com.nimbusds.jwt.JWTClaimsSet;
import com.nimbusds.jwt.SignedJWT;
import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import java.io.IOException;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.text.ParseException;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.Arrays;
import java.util.Date;
import java.util.List;
import java.util.Locale;
import java.util.Objects;
import java.util.Set;
import java.util.stream.Collectors;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.core.Ordered;
import org.springframework.core.annotation.Order;
import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.http.ProblemDetail;
import org.springframework.stereotype.Component;
import org.springframework.web.filter.OncePerRequestFilter;
// Spring Boot 4.1.2 ships Jackson 3 under tools.jackson.databind (verified by ./gradlew check)
import tools.jackson.databind.ObjectMapper;

/**
 * Enforces OAuth2/OIDC {@code Authorization: Bearer <JWT>} authentication and scope/tenant checks
 * on {@code /v1/**} endpoints across all environments using Nimbus JOSE+JWT.
 */
@Component
@Order(Ordered.HIGHEST_PRECEDENCE + 20)
public class BearerJwtAuthFilter extends OncePerRequestFilter {

    private static final long MAX_CLOCK_SKEW_SECONDS = 60L;
    private static final long JWKS_CACHE_TTL_SECONDS = 300L;

    private final LocalOidcIssuerService localIssuerService;
    private final PublicOriginResolver originResolver;
    private final ObjectMapper objectMapper;
    private final Clock clock;
    private final String expectedAudience;
    private final String configuredIssuerUrl;
    private final String configuredJwksUrl;
    private final HttpClient httpClient;

    private volatile CachedJwks cachedJwks;

    public BearerJwtAuthFilter(
            LocalOidcIssuerService localIssuerService,
            PublicOriginResolver originResolver,
            ObjectMapper objectMapper,
            Clock clock,
            @Value("${evpnc.auth.audience:evpnc-consent-decision}") String expectedAudience,
            @Value("${evpnc.auth.issuer-url:}") String configuredIssuerUrl,
            @Value("${evpnc.auth.jwks-url:}") String configuredJwksUrl) {
        this.localIssuerService = Objects.requireNonNull(
                localIssuerService, "localIssuerService must not be null");
        this.originResolver = Objects.requireNonNull(originResolver, "originResolver must not be null");
        this.objectMapper = Objects.requireNonNull(objectMapper, "objectMapper must not be null");
        this.clock = Objects.requireNonNull(clock, "clock must not be null");
        this.expectedAudience = expectedAudience.trim();
        this.configuredIssuerUrl = configuredIssuerUrl == null ? "" : configuredIssuerUrl.trim();
        this.configuredJwksUrl = configuredJwksUrl == null ? "" : configuredJwksUrl.trim();
        this.httpClient = HttpClient.newBuilder().connectTimeout(Duration.ofSeconds(3)).build();
    }

    @Override
    protected boolean shouldNotFilter(HttpServletRequest request) {
        String uri = request.getRequestURI();
        return uri == null || (!uri.startsWith("/v1/") && !uri.startsWith("/api/v1/"));
    }

    @Override
    protected void doFilterInternal(
            HttpServletRequest request,
            HttpServletResponse response,
            FilterChain filterChain) throws ServletException, IOException {
        String authHeader = request.getHeader(HttpHeaders.AUTHORIZATION);
        if (authHeader == null || !authHeader.startsWith("Bearer ") || authHeader.length() <= 7) {
            writeProblem(request, response, HttpStatus.UNAUTHORIZED, "MISSING_BEARER_TOKEN",
                    "Authorization: Bearer <JWT> token is required", true);
            return;
        }
        String token = authHeader.substring(7).trim();
        if (token.isEmpty()) {
            writeProblem(request, response, HttpStatus.UNAUTHORIZED, "MISSING_BEARER_TOKEN",
                    "Bearer token must not be blank", true);
            return;
        }

        SignedJWT signedJwt;
        JWTClaimsSet claims;
        try {
            signedJwt = SignedJWT.parse(token);
            if (!JWSAlgorithm.RS256.equals(signedJwt.getHeader().getAlgorithm())) {
                writeProblem(request, response, HttpStatus.UNAUTHORIZED, "INVALID_TOKEN",
                        "Unsupported JWT signing algorithm", true);
                return;
            }
            if (!verifySignature(signedJwt)) {
                writeProblem(request, response, HttpStatus.UNAUTHORIZED, "INVALID_TOKEN",
                        "JWT signature verification failed", true);
                return;
            }
            claims = signedJwt.getJWTClaimsSet();
        } catch (ParseException | JOSEException ex) {
            writeProblem(request, response, HttpStatus.UNAUTHORIZED, "INVALID_TOKEN",
                    "Malformed or unverifiable JWT token", true);
            return;
        }

        Instant now = clock.instant();
        Date exp = claims.getExpirationTime();
        if (exp == null || exp.toInstant().plusSeconds(MAX_CLOCK_SKEW_SECONDS).isBefore(now)) {
            writeProblem(request, response, HttpStatus.UNAUTHORIZED, "TOKEN_EXPIRED",
                    "Bearer JWT has expired", true);
            return;
        }
        Date nbf = claims.getNotBeforeTime();
        if (nbf != null && nbf.toInstant().minusSeconds(MAX_CLOCK_SKEW_SECONDS).isAfter(now)) {
            writeProblem(request, response, HttpStatus.UNAUTHORIZED, "TOKEN_NOT_YET_VALID",
                    "Bearer JWT is not active yet", true);
            return;
        }

        String expectedIssuer = configuredIssuerUrl.isBlank()
                ? originResolver.resolveOrigin(request)
                : configuredIssuerUrl;
        if (!expectedIssuer.equals(claims.getIssuer())) {
            writeProblem(request, response, HttpStatus.UNAUTHORIZED, "INVALID_ISSUER",
                    "Bearer JWT issuer mismatch", true);
            return;
        }

        List<String> audiences = claims.getAudience();
        if (audiences == null || !audiences.contains(expectedAudience)) {
            writeProblem(request, response, HttpStatus.UNAUTHORIZED, "INVALID_AUDIENCE",
                    "Bearer JWT audience mismatch", true);
            return;
        }

        String requiredScope = resolveRequiredScope(request);
        Set<String> tokenScopes = extractScopes(claims);
        if (requiredScope != null && !tokenScopes.contains(requiredScope)) {
            writeProblem(request, response, HttpStatus.FORBIDDEN, "INSUFFICIENT_SCOPE",
                    "Token lacks required scope: " + requiredScope, false);
            return;
        }

        String headerTenant = request.getHeader(DecisionController.HEADER_TENANT_ID);
        Object claimTenantObj = claims.getClaim("tenant_id");
        if (headerTenant != null && !headerTenant.isBlank()) {
            String claimTenant = claimTenantObj == null
                    ? ""
                    : String.valueOf(claimTenantObj).trim().toLowerCase(Locale.ROOT);
            if (claimTenant.isBlank() || !claimTenant.equals(headerTenant.trim().toLowerCase(Locale.ROOT))) {
                writeProblem(request, response, HttpStatus.FORBIDDEN, "TENANT_MISMATCH",
                        "Authenticated token tenant_id does not match X-Tenant-Id header", false);
                return;
            }
        }

        filterChain.doFilter(request, response);
    }

    private boolean verifySignature(SignedJWT signedJwt) throws JOSEException {
        String kid = signedJwt.getHeader().getKeyID();
        if (configuredJwksUrl.isBlank() && localIssuerService.isLocalIssuerEnabled()) {
            RSAKey key = localIssuerService.publicRsaKey();
            if (kid != null && !kid.equals(key.getKeyID())) {
                return false;
            }
            return signedJwt.verify(new RSASSAVerifier(key));
        }

        JWKSet jwkSet = fetchJwks();
        if (jwkSet == null) {
            return false;
        }
        for (JWK candidate : jwkSet.getKeys()) {
            if (candidate instanceof RSAKey rsa && (kid == null || kid.equals(rsa.getKeyID()))) {
                if (signedJwt.verify(new RSASSAVerifier(rsa))) {
                    return true;
                }
            }
        }
        return false;
    }

    private JWKSet fetchJwks() {
        if (configuredJwksUrl.isBlank()) {
            return null;
        }
        Instant now = clock.instant();
        CachedJwks current = this.cachedJwks;
        if (current != null && current.expiresAt().isAfter(now)) {
            return current.jwkSet();
        }
        try {
            HttpRequest req = HttpRequest.newBuilder(URI.create(configuredJwksUrl))
                    .timeout(Duration.ofSeconds(3))
                    .GET()
                    .build();
            HttpResponse<String> res = httpClient.send(req, HttpResponse.BodyHandlers.ofString());
            if (res.statusCode() != 200) {
                return null;
            }
            JWKSet loaded = JWKSet.parse(res.body());
            this.cachedJwks = new CachedJwks(loaded, now.plusSeconds(JWKS_CACHE_TTL_SECONDS));
            return loaded;
        } catch (Exception ex) {
            return null;
        }
    }

    private static Set<String> extractScopes(JWTClaimsSet claims) {
        Object scopeClaim = claims.getClaim("scope");
        if (scopeClaim == null) {
            return Set.of();
        }
        return Arrays.stream(String.valueOf(scopeClaim).split("\\s+"))
                .map(String::trim)
                .filter(s -> !s.isEmpty())
                .collect(Collectors.toSet());
    }

    private static String resolveRequiredScope(HttpServletRequest request) {
        String uri = request.getRequestURI();
        String method = request.getMethod();
        if (uri.contains("/decisions")) {
            return "consent:decisions:evaluate";
        }
        if (uri.contains("/projections")) {
            return "consent:projections:write";
        }
        if (uri.contains("/grants") && "GET".equalsIgnoreCase(method)) {
            return "consent:receipts:read";
        }
        if (uri.contains("/grants")) {
            return "consent:grants:write";
        }
        if (uri.contains("/sessions")) {
            return "consent:decisions:evaluate";
        }
        if (isPilotComprehensionPath(uri)) {
            return "GET".equalsIgnoreCase(method)
                    ? "consent:receipts:read"
                    : "consent:grants:write";
        }
        return null;
    }

    private static boolean isPilotComprehensionPath(String uri) {
        return "/v1/pilot/comprehension-tests".equals(uri)
                || uri.startsWith("/v1/pilot/comprehension-tests/")
                || "/api/v1/pilot/comprehension-tests".equals(uri)
                || uri.startsWith("/api/v1/pilot/comprehension-tests/");
    }

    private void writeProblem(
            HttpServletRequest request,
            HttpServletResponse response,
            HttpStatus status,
            String code,
            String detail,
            boolean includeWwwAuthenticate) throws IOException {
        if (includeWwwAuthenticate) {
            response.setHeader(HttpHeaders.WWW_AUTHENTICATE,
                    "Bearer realm=\"evpnc-consent\", error=\"invalid_token\"");
        }
        ProblemDetail problem = ProblemDetail.forStatusAndDetail(status, detail);
        problem.setType(URI.create("https://errors.evpnc.org/consent-decision/"
                + code.toLowerCase(Locale.ROOT).replace('_', '-')));
        problem.setTitle(status.getReasonPhrase());
        problem.setInstance(URI.create(request.getRequestURI()));
        problem.setProperty("code", code);
        problem.setProperty("timestamp", clock.instant().toString());
        response.setStatus(status.value());
        response.setContentType(MediaType.APPLICATION_PROBLEM_JSON_VALUE);
        response.getWriter().write(objectMapper.writeValueAsString(problem));
    }

    private record CachedJwks(JWKSet jwkSet, Instant expiresAt) {
    }
}
