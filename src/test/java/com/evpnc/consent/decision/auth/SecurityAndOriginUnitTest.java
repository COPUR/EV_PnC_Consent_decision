package com.evpnc.consent.decision.auth;

import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.header;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import com.evpnc.consent.decision.persistence.PostgresRedisConsentStore;
import com.evpnc.consent.decision.projection.ConsentReadModelStore;
import com.evpnc.consent.decision.web.PublicOriginResolver;
import com.nimbusds.jose.JOSEObjectType;
import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.JWSHeader;
import com.nimbusds.jose.crypto.RSASSASigner;
import com.nimbusds.jose.jwk.JWKSet;
import com.nimbusds.jose.jwk.KeyUse;
import com.nimbusds.jose.jwk.RSAKey;
import com.nimbusds.jose.jwk.gen.RSAKeyGenerator;
import com.nimbusds.jwt.JWTClaimsSet;
import com.nimbusds.jwt.SignedJWT;
import com.sun.net.httpserver.HttpServer;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.time.Clock;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.Date;
import java.util.Set;
import java.util.UUID;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc;
import org.springframework.http.MediaType;
import org.springframework.mock.web.MockFilterChain;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.mock.web.MockHttpServletResponse;
import org.springframework.test.web.servlet.MockMvc;
import tools.jackson.databind.ObjectMapper;

/**
 * Unit and security negative tests for {@link PublicOriginResolver}, {@link LocalOidcIssuerService},
 * {@link BearerJwtAuthFilter}, and {@link PostgresRedisConsentStore}.
 */
@SpringBootTest
@AutoConfigureMockMvc
class SecurityAndOriginUnitTest {

    @Autowired
    private MockMvc mockMvc;

    @Autowired
    private LocalOidcIssuerService issuerService;

    @Autowired
    private PostgresRedisConsentStore consentStore;

    @Autowired
    private ObjectMapper objectMapper;

    @Test
    void originResolverDerivesFromPublicBaseUrlOrForwardedHeaders() {
        PublicOriginResolver configured = new PublicOriginResolver("https://consent.example.test///");
        MockHttpServletRequest req = new MockHttpServletRequest("GET", "/jwks.json");
        assertThat(configured.publicUrl(req, "jwks.json")).isEqualTo("https://consent.example.test/jwks.json");

        PublicOriginResolver forwarded = new PublicOriginResolver("");
        req.addHeader("X-Forwarded-Proto", "https");
        req.addHeader("X-Forwarded-Host", "roaming.example.test:8443");
        assertThat(forwarded.resolveOrigin(req)).isEqualTo("https://roaming.example.test:8443");

        MockHttpServletRequest direct = new MockHttpServletRequest("GET", "/");
        direct.setScheme("http");
        direct.setServerName("localhost");
        direct.setServerPort(18100);
        assertThat(forwarded.resolveOrigin(direct)).isEqualTo("http://localhost:18100");

        assertThat(PublicOriginResolver.isLoopbackOrigin("http://localhost:18100")).isTrue();
        assertThat(PublicOriginResolver.isLoopbackOrigin("https://prod.example.com")).isFalse();
        assertThat(PublicOriginResolver.isLoopbackOrigin("://bad")).isFalse();
        assertThat(PublicOriginResolver.isLoopbackOrigin(null)).isFalse();
        assertThat(PublicOriginResolver.isLoopbackOrigin("")).isFalse();
    }

    @Test
    void localIssuerRefusesProductionNonLoopbackAndPersistsKeys(@TempDir Path tempDir) {
        Clock clock = Clock.fixed(Instant.parse("2026-12-05T19:00:00Z"), ZoneOffset.UTC);
        org.assertj.core.api.Assertions.assertThatThrownBy(() -> new LocalOidcIssuerService(
                "local-issuer",
                "production",
                "https://consent.example.com",
                "evpnc-consent-decision",
                "operator",
                LocalOidcIssuerService.hashPasswordPbkdf2("secret"),
                tempDir.toString(),
                600L,
                clock))
                .isInstanceOf(IllegalStateException.class)
                .hasMessageContaining("forbidden");
        org.assertj.core.api.Assertions.assertThatThrownBy(() -> new LocalOidcIssuerService(
                "local-issuer",
                "production",
                "",
                "evpnc-consent-decision",
                "operator",
                LocalOidcIssuerService.hashPasswordPbkdf2("secret"),
                tempDir.toString(),
                600L,
                clock))
                .isInstanceOf(IllegalStateException.class)
                .hasMessageContaining("forbidden");

        String pbkdf2Hash = LocalOidcIssuerService.hashPasswordPbkdf2("secret");
        assertThat(LocalOidcIssuerService.verifyPassword("secret", pbkdf2Hash)).isTrue();
        assertThat(LocalOidcIssuerService.verifyPassword("wrong", pbkdf2Hash)).isFalse();
        assertThat(LocalOidcIssuerService.verifyPassword(null, pbkdf2Hash)).isFalse();
        assertThat(LocalOidcIssuerService.verifyPassword("secret", "")).isFalse();
        assertThat(LocalOidcIssuerService.verifyPassword("secret", "deadbeef")).isFalse();
        assertThat(LocalOidcIssuerService.verifyPassword("secret", "pbkdf2:1000:00:00")).isFalse();
        assertThat(LocalOidcIssuerService.verifyPassword("secret", "pbkdf2:120000:00:00")).isFalse();
        assertThat(LocalOidcIssuerService.verifyPassword("secret", "pbkdf2:notnum:00:00")).isFalse();

        LocalOidcIssuerService persistent = new LocalOidcIssuerService(
                "local-issuer",
                "local",
                "http://localhost:18100",
                "evpnc-consent-decision",
                "operator",
                pbkdf2Hash,
                tempDir.toString(),
                600L,
                clock);
        String kid1 = persistent.publicRsaKey().getKeyID();
        assertThat(persistent.jwkSetJson()).containsKey("keys");
        assertThat(persistent.authenticateAndIssue("wrong-user", "secret", null, "http://localhost")).isEmpty();
        assertThat(persistent.authenticateAndIssue("operator", "wrong", null, "http://localhost")).isEmpty();
        assertThat(persistent.authenticateAndIssue("operator", "secret", " ", "http://localhost")).isPresent();

        LocalOidcIssuerService externalMode = new LocalOidcIssuerService(
                "external-oidc",
                "production",
                "https://consent.example.com",
                "evpnc-consent-decision",
                "operator",
                "",
                "",
                600L,
                clock);
        assertThat(externalMode.isLocalIssuerEnabled()).isFalse();
        assertThat(externalMode.authenticateAndIssue("operator", "secret", "emsp-alpha", "https://consent.example.com"))
                .isEmpty();

        LocalOidcIssuerService reloaded = new LocalOidcIssuerService(
                "local-issuer",
                "local",
                "http://localhost:18100",
                "evpnc-consent-decision",
                "operator",
                pbkdf2Hash,
                tempDir.toString(),
                600L,
                clock);
        assertThat(reloaded.publicRsaKey().getKeyID()).isEqualTo(kid1);
    }

    @Test
    void filterValidatesRemoteJwksAndRejectsExpiredWrongAudWrongIssuerAndMissingScope() throws Exception {
        RSAKey remoteKey = new RSAKeyGenerator(2048)
                .keyID("remote-kid-1")
                .keyUse(KeyUse.SIGNATURE)
                .algorithm(JWSAlgorithm.RS256)
                .generate();
        byte[] jwksBytes = new JWKSet(remoteKey.toPublicJWK()).toString().getBytes(StandardCharsets.UTF_8);

        HttpServer jwksServer = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        jwksServer.createContext("/jwks.json", exchange -> {
            exchange.getResponseHeaders().add("Content-Type", "application/json");
            exchange.sendResponseHeaders(200, jwksBytes.length);
            exchange.getResponseBody().write(jwksBytes);
            exchange.close();
        });
        jwksServer.start();
        try {
            String jwksUrl = "http://127.0.0.1:" + jwksServer.getAddress().getPort() + "/jwks.json";
            BearerJwtAuthFilter filter = new BearerJwtAuthFilter(
                    issuerService,
                    new PublicOriginResolver("http://localhost:18100"),
                    objectMapper,
                    Clock.systemUTC(),
                    "evpnc-consent-decision",
                    "https://issuer.local",
                    jwksUrl);

            Instant now = Instant.now();
            String validToken = signToken(remoteKey, "https://issuer.local", "evpnc-consent-decision",
                    now.minusSeconds(10), now.plusSeconds(300), "consent:decisions:evaluate");
            MockHttpServletResponse okRes = invokeFilter(filter, "/v1/decisions/evaluate", validToken);
            assertThat(okRes.getStatus()).isEqualTo(200);

            String expiredToken = signToken(remoteKey, "https://issuer.local", "evpnc-consent-decision",
                    now.minusSeconds(600), now.minusSeconds(120), "consent:decisions:evaluate");
            assertThat(invokeFilter(filter, "/v1/decisions/evaluate", expiredToken).getStatus()).isEqualTo(401);

            String futureToken = signToken(remoteKey, "https://issuer.local", "evpnc-consent-decision",
                    now.plusSeconds(600), now.plusSeconds(900), "consent:decisions:evaluate");
            assertThat(invokeFilter(filter, "/v1/decisions/evaluate", futureToken).getStatus()).isEqualTo(401);

            String wrongIssuer = signToken(remoteKey, "https://other.local", "evpnc-consent-decision",
                    now.minusSeconds(10), now.plusSeconds(300), "consent:decisions:evaluate");
            assertThat(invokeFilter(filter, "/v1/decisions/evaluate", wrongIssuer).getStatus()).isEqualTo(401);

            String wrongAud = signToken(remoteKey, "https://issuer.local", "other-aud",
                    now.minusSeconds(10), now.plusSeconds(300), "consent:decisions:evaluate");
            assertThat(invokeFilter(filter, "/v1/decisions/evaluate", wrongAud).getStatus()).isEqualTo(401);

            String missingScope = signToken(remoteKey, "https://issuer.local", "evpnc-consent-decision",
                    now.minusSeconds(10), now.plusSeconds(300), "consent:grants:write");
            assertThat(invokeFilter(filter, "/v1/decisions/evaluate", missingScope).getStatus()).isEqualTo(403);

            SignedJWT missingTenantJwt = new SignedJWT(
                    new JWSHeader.Builder(JWSAlgorithm.RS256)
                            .keyID(remoteKey.getKeyID())
                            .type(JOSEObjectType.JWT)
                            .build(),
                    new JWTClaimsSet.Builder()
                            .issuer("https://issuer.local")
                            .subject("operator")
                            .audience("evpnc-consent-decision")
                            .notBeforeTime(Date.from(now.minusSeconds(10)))
                            .expirationTime(Date.from(now.plusSeconds(300)))
                            .claim("scope", "consent:decisions:evaluate")
                            .build());
            missingTenantJwt.sign(new RSASSASigner(remoteKey));
            assertThat(invokeFilter(filter, "/v1/decisions/evaluate", missingTenantJwt.serialize()).getStatus())
                    .isEqualTo(403);

            // Tenant endpoints must enforce exact tenant scopes even when path ends in /grants.
            String tenantReadOnly = signToken(remoteKey, "https://issuer.local", "evpnc-consent-decision",
                    now.minusSeconds(10), now.plusSeconds(300), "consent:tenants:read");
            String tenantWriteOnly = signToken(remoteKey, "https://issuer.local", "evpnc-consent-decision",
                    now.minusSeconds(10), now.plusSeconds(300), "consent:tenants:write");
            String receiptsReadOnly = signToken(remoteKey, "https://issuer.local", "evpnc-consent-decision",
                    now.minusSeconds(10), now.plusSeconds(300), "consent:receipts:read");

            assertThat(invokeFilter(filter, "GET", "/v1/tenants/tr-evpnc-emsp-01/grants", tenantReadOnly).getStatus())
                    .isEqualTo(200);
            assertThat(invokeFilter(filter, "GET", "/api/v1/tenants/tr-evpnc-emsp-01/grants", tenantReadOnly)
                    .getStatus())
                    .isEqualTo(200);
            assertThat(invokeFilter(filter, "GET", "/v1/tenants/tr-evpnc-emsp-01/branding", tenantReadOnly)
                    .getStatus())
                    .isEqualTo(200);
            assertThat(invokeFilter(filter, "GET", "/v1/tenants/tr-evpnc-emsp-01/grants", receiptsReadOnly)
                    .getStatus())
                    .isEqualTo(403);
            assertThat(invokeFilter(filter, "PUT", "/v1/tenants/tr-evpnc-emsp-01/branding", tenantReadOnly)
                    .getStatus())
                    .isEqualTo(403);
            assertThat(invokeFilter(filter, "PUT", "/v1/tenants/tr-evpnc-emsp-01/branding", tenantWriteOnly)
                    .getStatus())
                    .isEqualTo(200);
            assertThat(invokeFilter(filter, "GET", "/v1/tenants/tr-evpnc-emsp-01/branding", tenantWriteOnly)
                    .getStatus())
                    .isEqualTo(403);
            assertThat(invokeFilter(filter, "POST", "/v1/decisions/evaluate/tenants", tenantWriteOnly).getStatus())
                    .isEqualTo(403);

            // CON-94: tenant IDs containing "decisions" or "projections", matrix params, and HEAD requests
            // must still resolve exact tenant scopes and never bypass via substring matching.
            String decisionsScopeOnly = signToken(remoteKey, "https://issuer.local", "evpnc-consent-decision",
                    now.minusSeconds(10), now.plusSeconds(300), "consent:decisions:evaluate");
            String projectionsScopeOnly = signToken(remoteKey, "https://issuer.local", "evpnc-consent-decision",
                    now.minusSeconds(10), now.plusSeconds(300), "consent:projections:write");
            String decisionsTenantRead = signTokenForTenant(remoteKey, "https://issuer.local",
                    "evpnc-consent-decision", now.minusSeconds(10), now.plusSeconds(300),
                    "decisions", "consent:tenants:read");
            String decisionsTenantWrite = signTokenForTenant(remoteKey, "https://issuer.local",
                    "evpnc-consent-decision", now.minusSeconds(10), now.plusSeconds(300),
                    "decisions", "consent:tenants:write");
            String decisionsEvalForDecisionsTenant = signTokenForTenant(remoteKey, "https://issuer.local",
                    "evpnc-consent-decision", now.minusSeconds(10), now.plusSeconds(300),
                    "decisions", "consent:decisions:evaluate");
            String projectionsWriteForProjTenant = signTokenForTenant(remoteKey, "https://issuer.local",
                    "evpnc-consent-decision", now.minusSeconds(10), now.plusSeconds(300),
                    "projections", "consent:projections:write");

            assertThat(invokeFilterWithTenant(filter, "PUT", "/v1/tenants/decisions/branding",
                    decisionsEvalForDecisionsTenant, "decisions").getStatus())
                    .isEqualTo(403);
            assertThat(invokeFilterWithTenant(filter, "GET", "/v1/tenants/decisions/grants",
                    decisionsEvalForDecisionsTenant, "decisions").getStatus())
                    .isEqualTo(403);
            assertThat(invokeFilterWithTenant(filter, "PUT", "/v1/tenants/projections/branding",
                    projectionsWriteForProjTenant, "projections").getStatus())
                    .isEqualTo(403);
            assertThat(invokeFilterWithTenant(filter, "GET", "/v1/tenants/decisions/grants",
                    decisionsTenantRead, "decisions").getStatus())
                    .isEqualTo(200);
            assertThat(invokeFilterWithTenant(filter, "PUT", "/v1/tenants/decisions/branding",
                    decisionsTenantWrite, "decisions").getStatus())
                    .isEqualTo(200);
            assertThat(invokeFilter(filter, "HEAD", "/v1/tenants/tr-evpnc-emsp-01/branding", tenantReadOnly)
                    .getStatus())
                    .isEqualTo(200);
            assertThat(invokeFilter(filter, "GET", "/v1/tenants;v=1/tr-evpnc-emsp-01;k=2/grants", receiptsReadOnly)
                    .getStatus())
                    .isEqualTo(403);
            assertThat(invokeFilter(filter, "GET", "/v1/tenants;v=1/tr-evpnc-emsp-01;k=2/grants", tenantReadOnly)
                    .getStatus())
                    .isEqualTo(200);
            assertThat(invokeFilter(filter, "PUT", "/v1/tenants/decisions-emsp/branding", decisionsScopeOnly)
                    .getStatus())
                    .isEqualTo(403);
            assertThat(invokeFilter(filter, "GET", "/v1/tenants/projections-emsp/grants", projectionsScopeOnly)
                    .getStatus())
                    .isEqualTo(403);

            // CON-94: cross-tenant path access fails closed at auth filter even when X-Tenant-Id header is omitted.
            MockHttpServletRequest crossTenantNoHeader = new MockHttpServletRequest(
                    "GET", "/v1/tenants/emsp-other/branding");
            crossTenantNoHeader.addHeader("Authorization", "Bearer " + tenantReadOnly);
            MockHttpServletResponse crossTenantNoHeaderRes = new MockHttpServletResponse();
            filter.doFilter(crossTenantNoHeader, crossTenantNoHeaderRes, new MockFilterChain());
            assertThat(crossTenantNoHeaderRes.getStatus()).isEqualTo(403);
            assertThat(crossTenantNoHeaderRes.getContentAsString()).contains("TENANT_MISMATCH");

            SignedJWT missingTenantReadJwt = new SignedJWT(
                    new JWSHeader.Builder(JWSAlgorithm.RS256)
                            .keyID(remoteKey.getKeyID())
                            .type(JOSEObjectType.JWT)
                            .build(),
                    new JWTClaimsSet.Builder()
                            .issuer("https://issuer.local")
                            .subject("operator")
                            .audience("evpnc-consent-decision")
                            .notBeforeTime(Date.from(now.minusSeconds(10)))
                            .expirationTime(Date.from(now.plusSeconds(300)))
                            .claim("scope", "consent:tenants:read")
                            .build());
            missingTenantReadJwt.sign(new RSASSASigner(remoteKey));
            MockHttpServletRequest missingClaimReq = new MockHttpServletRequest(
                    "GET", "/v1/tenants/tr-evpnc-emsp-01/branding");
            missingClaimReq.addHeader("Authorization", "Bearer " + missingTenantReadJwt.serialize());
            MockHttpServletResponse missingClaimRes = new MockHttpServletResponse();
            filter.doFilter(missingClaimReq, missingClaimRes, new MockFilterChain());
            assertThat(missingClaimRes.getStatus()).isEqualTo(403);
            assertThat(missingClaimRes.getContentAsString()).contains("TENANT_MISMATCH");
        } finally {
            jwksServer.stop(0);
        }
    }

    @Test
    void rejectsAlgNoneAndHandlesGrantAndSessionEdgeCases() throws Exception {
        String algNoneJwt = java.util.Base64.getUrlEncoder().withoutPadding()
                .encodeToString("{\"alg\":\"none\",\"typ\":\"JWT\"}".getBytes(StandardCharsets.UTF_8))
                + "."
                + java.util.Base64.getUrlEncoder().withoutPadding()
                .encodeToString("{\"sub\":\"untrusted\"}".getBytes(StandardCharsets.UTF_8))
                + ".";
        mockMvc.perform(post("/v1/decisions/evaluate")
                        .header("Authorization", "Bearer " + algNoneJwt)
                        .header("X-Tenant-Id", "tr-evpnc-emsp-01")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"driverRef\":\"d1\",\"hubId\":\"hubject\","
                                + "\"purposeCode\":\"P\",\"requestedDataCategories\":[\"C\"]}"))
                .andExpect(status().isUnauthorized())
                .andExpect(jsonPath("$.code").value("INVALID_TOKEN"));

        mockMvc.perform(get("/operator"))
                .andExpect(status().isFound())
                .andExpect(header().string("Location", "/operator/"));

        String tokenBody = mockMvc.perform(post("/oauth/token")
                        .contentType(MediaType.APPLICATION_FORM_URLENCODED)
                        .param("username", "operator")
                        .param("password", "local-dev-operator-pass")
                        .param("tenant_id", "tr-evpnc-emsp-01"))
                .andExpect(status().isOk())
                .andReturn().getResponse().getContentAsString();
        String jwt = objectMapper.readTree(tokenBody).get("access_token").asString();

        mockMvc.perform(get("/v1/grants/" + UUID.randomUUID() + "/receipt")
                        .header("Authorization", "Bearer " + jwt)
                        .header("X-Tenant-Id", "tr-evpnc-emsp-01"))
                .andExpect(status().isNotFound());

        mockMvc.perform(post("/v1/sessions/authorize")
                        .header("Authorization", "Bearer " + jwt)
                        .header("X-Tenant-Id", "tr-evpnc-emsp-01")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"driverRef\":\"drv-no-grant\",\"hubId\":\"hubject\","
                                + "\"amountMinor\":1000,\"currency\":\"TRY\"}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.sessionState").value("DENIED"));
    }

    @Test
    void es256ReceiptVerificationRejectsTamperingAndBackingStoreRequiresUrlWhenEnforced() {
        UUID grantId = UUID.randomUUID();
        String jws = issuerService.signEs256Receipt(
                grantId, "mnd-1", "tr-evpnc-emsp-01", "drv-1", "hubject",
                "CHARGING_AUTHORISATION", Set.of("EMAID_CONTRACT_REF"), Instant.now());
        assertThat(issuerService.verifyEs256Receipt(jws)).isTrue();
        assertThat(issuerService.verifyEs256Receipt(jws + "tamper")).isFalse();
        assertThat(issuerService.verifyEs256Receipt("bad")).isFalse();

        ConsentReadModelStore readModel = new ConsentReadModelStore(
                new com.evpnc.consent.decision.cache.BoundedDecisionCache(100, Clock.systemUTC()));
        PostgresRedisConsentStore strictStore = new PostgresRedisConsentStore(
                readModel, "", "", "", true, "");
        org.assertj.core.api.Assertions.assertThatThrownBy(strictStore::initializeAndHydrate)
                .isInstanceOf(IllegalStateException.class)
                .hasMessageContaining("DATABASE_URL");
        assertThat(consentStore.tryDebitSpendCap("tr-evpnc-emsp-01", "drv-unbounded", 500L)).isTrue();
    }

    private static MockHttpServletResponse invokeFilter(
            BearerJwtAuthFilter filter,
            String path,
            String token) throws Exception {
        return invokeFilter(filter, "POST", path, token);
    }

    private static MockHttpServletResponse invokeFilter(
            BearerJwtAuthFilter filter,
            String method,
            String path,
            String token) throws Exception {
        return invokeFilterWithTenant(filter, method, path, token, "tr-evpnc-emsp-01");
    }

    private static MockHttpServletResponse invokeFilterWithTenant(
            BearerJwtAuthFilter filter,
            String method,
            String path,
            String token,
            String tenantId) throws Exception {
        MockHttpServletRequest req = new MockHttpServletRequest(method, path);
        req.addHeader("Authorization", "Bearer " + token);
        req.addHeader("X-Tenant-Id", tenantId);
        MockHttpServletResponse res = new MockHttpServletResponse();
        filter.doFilter(req, res, new MockFilterChain());
        return res;
    }

    private static String signToken(
            RSAKey key,
            String issuer,
            String audience,
            Instant nbf,
            Instant exp,
            String scope) throws Exception {
        return signTokenForTenant(key, issuer, audience, nbf, exp, "tr-evpnc-emsp-01", scope);
    }

    private static String signTokenForTenant(
            RSAKey key,
            String issuer,
            String audience,
            Instant nbf,
            Instant exp,
            String tenantId,
            String scope) throws Exception {
        SignedJWT jwt = new SignedJWT(
                new JWSHeader.Builder(JWSAlgorithm.RS256)
                        .keyID(key.getKeyID())
                        .type(JOSEObjectType.JWT)
                        .build(),
                new JWTClaimsSet.Builder()
                        .issuer(issuer)
                        .subject("operator")
                        .audience(audience)
                        .notBeforeTime(Date.from(nbf))
                        .expirationTime(Date.from(exp))
                        .claim("tenant_id", tenantId)
                        .claim("scope", scope)
                        .build());
        jwt.sign(new RSASSASigner(key));
        return jwt.serialize();
    }
}
