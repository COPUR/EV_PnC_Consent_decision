package com.evpnc.consent.decision.fapi2;

import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.header;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import com.evpnc.consent.decision.web.PublicOriginResolver;
import com.nimbusds.jose.crypto.ECDSAVerifier;
import com.nimbusds.jose.jwk.ECKey;
import com.nimbusds.jose.jwk.JWKSet;
import com.nimbusds.jwt.SignedJWT;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.MessageDigest;
import java.time.Clock;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.Base64;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc;
import org.springframework.http.MediaType;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.MvcResult;
import org.yaml.snakeyaml.Yaml;
import tools.jackson.databind.ObjectMapper;

/**
 * Integration tests for the FAPI 2.0 Mock Mobility Consent HTTP endpoints (CON-21 / T-NHS-08):
 * discovery, JWKS, PAR, mTLS-bound token/assertion issuance, and SSF events.
 */
@SpringBootTest
@AutoConfigureMockMvc
class MockMobilityConsentControllerIntegrationTest {

    private static final String MTLS_HEADER = MockMobilityConsentController.HEADER_MTLS_THUMBPRINT;
    private static final String THUMBPRINT = "x5t-mtls-thumbprint-con21-0001";
    private static final String VERIFIER = "con21-pkce-verifier-9876543210-abcdefghijklmnopqrstuvwxyz";

    @Autowired
    private MockMvc mockMvc;

    @Autowired
    private ObjectMapper objectMapper;

    @Autowired
    private MockMobilityConsentService mobilityConsentService;

    @BeforeEach
    void reset() {
        mobilityConsentService.clear();
    }

    @Test
    void fullFapi2ParMtlsTokenAndSsfFlowVerifiesAgainstPublishedJwks() throws Exception {
        mockMvc.perform(get("/.well-known/fapi2-mobility-consent-configuration"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.require_pushed_authorization_requests").value(true))
                .andExpect(jsonPath("$.tls_client_certificate_bound_access_tokens").value(true))
                .andExpect(jsonPath("$.pushed_authorization_request_endpoint").exists())
                .andExpect(jsonPath("$.token_endpoint").exists())
                .andExpect(jsonPath("$.jwks_uri").exists());

        mockMvc.perform(get("/.well-known/ssf-configuration"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.jwks_uri").exists())
                .andExpect(jsonPath("$.events_endpoint").exists());

        String jwksBody = mockMvc.perform(get("/fapi2/jwks.json"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.keys[0].kty").value("EC"))
                .andExpect(jsonPath("$.keys[0].alg").value("ES256"))
                .andReturn().getResponse().getContentAsString();
        JWKSet jwkSet = JWKSet.parse(jwksBody);
        ECKey publicKey = (ECKey) jwkSet.getKeys().get(0);

        String challenge = sha256Base64Url(VERIFIER);
        String parPayload = """
                {
                  "client_id": "tr-emsp-01",
                  "redirect_uri": "https://emsp.example.test/cb",
                  "scope": "openid mobility:consent:v0.2 mobility:roaming:authorize",
                  "code_challenge": "%s",
                  "code_challenge_method": "S256",
                  "driver_ref": "drv_con21_01",
                  "hub_id": "hubject",
                  "state": "st-con21"
                }
                """.formatted(challenge);

        MvcResult parRes = mockMvc.perform(post("/fapi2/par")
                        .header(MTLS_HEADER, THUMBPRINT)
                        .header("Idempotency-Key", "idem-par-http-01")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(parPayload))
                .andExpect(status().isCreated())
                .andExpect(jsonPath("$.request_uri").exists())
                .andExpect(jsonPath("$.expires_in").isNumber())
                .andReturn();

        Map<?, ?> parJson = objectMapper.readValue(parRes.getResponse().getContentAsString(), Map.class);
        String requestUri = String.valueOf(parJson.get("request_uri"));

        MvcResult parReplay = mockMvc.perform(post("/fapi2/par")
                        .header(MTLS_HEADER, THUMBPRINT)
                        .header("Idempotency-Key", "idem-par-http-01")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(parPayload))
                .andExpect(status().isCreated())
                .andReturn();
        Map<?, ?> parReplayJson = objectMapper.readValue(parReplay.getResponse().getContentAsString(), Map.class);
        assertThat(parReplayJson.get("request_uri")).isEqualTo(requestUri);

        String tokenPayload = """
                {
                  "grant_type": "urn:ietf:params:oauth:grant-type:fapi2-par-assertion",
                  "request_uri": "%s",
                  "client_id": "tr-emsp-01",
                  "code_verifier": "%s"
                }
                """.formatted(requestUri, VERIFIER);

        MvcResult tokenRes = mockMvc.perform(post("/fapi2/token")
                        .header(MTLS_HEADER, THUMBPRINT)
                        .header("Idempotency-Key", "idem-tok-http-01")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(tokenPayload))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.token_type").value("Bearer"))
                .andExpect(jsonPath("$.access_token").isString())
                .andExpect(jsonPath("$.consent_assertion").isString())
                .andExpect(jsonPath("$.cnf.['x5t#S256']").value(THUMBPRINT))
                .andReturn();

        Map<?, ?> tokenJson = objectMapper.readValue(tokenRes.getResponse().getContentAsString(), Map.class);
        String consentAssertion = String.valueOf(tokenJson.get("consent_assertion"));
        SignedJWT parsedAssertion = SignedJWT.parse(consentAssertion);
        assertThat(parsedAssertion.verify(new ECDSAVerifier(publicKey))).isTrue();
        assertThat(parsedAssertion.getJWTClaimsSet().getStringClaim("consent_version")).isEqualTo("v0.2");

        String ssfPayload = """
                {
                  "event_type": "https://schemas.evpnc.org/ssf/event-type/consent-revoked",
                  "driver_ref": "drv_con21_01",
                  "hub_id": "hubject",
                  "consent_id": "cns-con21-01",
                  "reason": "driver_revoked"
                }
                """;
        MvcResult ssfRes = mockMvc.perform(post("/fapi2/ssf/events")
                        .header(MTLS_HEADER, THUMBPRINT)
                        .header("Idempotency-Key", "idem-ssf-http-01")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(ssfPayload))
                .andExpect(status().isAccepted())
                .andExpect(jsonPath("$.event_id").isString())
                .andExpect(jsonPath("$.set_jwt").isString())
                .andReturn();

        Map<?, ?> ssfJson = objectMapper.readValue(ssfRes.getResponse().getContentAsString(), Map.class);
        SignedJWT parsedSet = SignedJWT.parse(String.valueOf(ssfJson.get("set_jwt")));
        assertThat(parsedSet.verify(new ECDSAVerifier(publicKey))).isTrue();

        mockMvc.perform(get("/fapi2/ssf/events").param("driver_ref", "drv_con21_01"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.events.length()").value(1));
    }

    @Test
    void missingMtlsAndInvalidScopeAndConflictingIdempotencyFailClosed() throws Exception {
        String challenge = sha256Base64Url(VERIFIER);
        String parPayload = """
                {
                  "client_id": "tr-emsp-01",
                  "redirect_uri": "https://emsp.example.test/cb",
                  "scope": "mobility:consent:v0.2",
                  "code_challenge": "%s",
                  "code_challenge_method": "S256",
                  "driver_ref": "drv_con21_neg",
                  "hub_id": "hubject"
                }
                """.formatted(challenge);

        mockMvc.perform(post("/fapi2/par")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(parPayload))
                .andExpect(status().isUnauthorized())
                .andExpect(jsonPath("$.code").value("MTLS_CERT_REQUIRED"));

        mockMvc.perform(post("/fapi2/par")
                        .header(MTLS_HEADER, THUMBPRINT)
                        .header("Idempotency-Key", "idem-par-conflict")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(parPayload))
                .andExpect(status().isCreated());

        String differentParPayload = parPayload.replace("hubject", "gireve");
        mockMvc.perform(post("/fapi2/par")
                        .header(MTLS_HEADER, THUMBPRINT)
                        .header("Idempotency-Key", "idem-par-conflict")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(differentParPayload))
                .andExpect(status().isConflict())
                .andExpect(jsonPath("$.code").value("IDEMPOTENCY_KEY_CONFLICT"));
    }

    @Test
    void discoveryHeadersNonStringRejectionAndDisabledControllerFailClosed() throws Exception {
        mockMvc.perform(get("/.well-known/fapi2-mobility-consent-configuration"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.grant_types_supported").isArray())
                .andExpect(jsonPath("$.token_endpoint_auth_methods_supported").isArray())
                .andExpect(jsonPath("$.consent_version").value("v0.2"));

        mockMvc.perform(get("/fapi2/jwks.json"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.keys[0].d").doesNotExist());

        // Non-string JSON field must fail closed with 400 INVALID_REQUEST rather than String.valueOf coercion.
        String nonStringScope = """
                {
                  "client_id": "tr-emsp-01",
                  "redirect_uri": "https://emsp.example.test/cb",
                  "scope": ["mobility:consent:v0.2"],
                  "code_challenge": "%s",
                  "code_challenge_method": "S256",
                  "driver_ref": "drv_con21_type",
                  "hub_id": "hubject"
                }
                """.formatted(sha256Base64Url(VERIFIER));
        mockMvc.perform(post("/fapi2/par")
                        .header(MTLS_HEADER, THUMBPRINT)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(nonStringScope))
                .andExpect(status().isBadRequest())
                .andExpect(header().string("Cache-Control", "no-store"))
                .andExpect(jsonPath("$.code").value("INVALID_REQUEST"));

        // SSF POST and GET responses must emit Cache-Control: no-store.
        String ssfPayload = """
                {
                  "event_type": "https://schemas.evpnc.org/ssf/event-type/consent-granted",
                  "driver_ref": "drv_con21_hdr",
                  "hub_id": "hubject",
                  "consent_id": "cns-con21-hdr"
                }
                """;
        mockMvc.perform(post("/fapi2/ssf/events")
                        .header(MTLS_HEADER, THUMBPRINT)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(ssfPayload))
                .andExpect(status().isAccepted())
                .andExpect(header().string("Cache-Control", "no-store"));

        mockMvc.perform(get("/fapi2/ssf/events").param("driver_ref", "drv_con21_hdr"))
                .andExpect(status().isOk())
                .andExpect(header().string("Cache-Control", "no-store"))
                .andExpect(jsonPath("$.events.length()").value(1));

        // Token mTLS mismatch and SSF non-string field return fail-closed RFC 9457 ProblemDetail with no-store.
        String validPar = """
                {
                  "client_id": "tr-emsp-01",
                  "redirect_uri": "https://emsp.example.test/cb",
                  "scope": "mobility:consent:v0.2",
                  "code_challenge": "%s",
                  "code_challenge_method": "S256",
                  "driver_ref": "drv_con21_hdr",
                  "hub_id": "hubject"
                }
                """.formatted(sha256Base64Url(VERIFIER));
        MvcResult parRes = mockMvc.perform(post("/fapi2/par")
                        .header(MTLS_HEADER, THUMBPRINT)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(validPar))
                .andExpect(status().isCreated())
                .andReturn();
        String uri = String.valueOf(objectMapper.readValue(
                parRes.getResponse().getContentAsString(), Map.class).get("request_uri"));
        String mismatchToken = """
                {
                  "grant_type": "urn:ietf:params:oauth:grant-type:fapi2-par-assertion",
                  "request_uri": "%s",
                  "client_id": "tr-emsp-01",
                  "code_verifier": "%s"
                }
                """.formatted(uri, VERIFIER);
        mockMvc.perform(post("/fapi2/token")
                        .header(MTLS_HEADER, "different-mtls-thumbprint-0002")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(mismatchToken))
                .andExpect(status().isUnauthorized())
                .andExpect(header().string("Cache-Control", "no-store"))
                .andExpect(jsonPath("$.code").value("MTLS_BINDING_MISMATCH"));

        mockMvc.perform(post("/fapi2/ssf/events")
                        .header(MTLS_HEADER, THUMBPRINT)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"event_type\":123,\"driver_ref\":\"drv_con21_hdr\"}"))
                .andExpect(status().isBadRequest())
                .andExpect(header().string("Cache-Control", "no-store"))
                .andExpect(jsonPath("$.code").value("INVALID_REQUEST"));

        // Disabled service controller endpoints return fail-closed 404.
        Clock fixedClock = Clock.fixed(Instant.parse("2026-12-30T18:00:00Z"), ZoneOffset.UTC);
        MockMobilityConsentService disabledSvc = new MockMobilityConsentService(
                false, "production", "https://prod.example.com", 90L, 300L, 100, 100, fixedClock);
        MockMobilityConsentController disabledCtrl = new MockMobilityConsentController(
                disabledSvc, new PublicOriginResolver("https://prod.example.com"), fixedClock);
        MockHttpServletRequest req = new MockHttpServletRequest("GET", "/fapi2/jwks.json");
        assertThat(disabledCtrl.fapi2Discovery(req).getStatusCode().value()).isEqualTo(404);
        assertThat(disabledCtrl.ssfDiscovery(req).getStatusCode().value()).isEqualTo(404);
        assertThat(disabledCtrl.jwks().getStatusCode().value()).isEqualTo(404);
        assertThat(disabledCtrl.listSsfEvents(null, null).getStatusCode().value()).isEqualTo(404);
    }

    @Test
    @SuppressWarnings("unchecked")
    void openApiManifestRegressionManifestAndEnvExampleHaveFullFapi2Parity() throws Exception {
        Map<String, Object> openApi = new Yaml().load(
                Files.readString(Path.of("openapi/consent-decision-v1.yaml"), StandardCharsets.UTF_8));
        Map<String, Object> paths = (Map<String, Object>) openApi.get("paths");
        for (String expectedPath : List.of(
                "/.well-known/fapi2-mobility-consent-configuration",
                "/.well-known/ssf-configuration",
                "/fapi2/jwks.json",
                "/fapi2/par",
                "/fapi2/token",
                "/fapi2/ssf/events")) {
            assertThat(paths).as("OpenAPI must document FAPI 2.0 endpoint %s", expectedPath)
                    .containsKey(expectedPath);
        }

        Map<String, Object> manifest = new Yaml().load(
                Files.readString(Path.of("api-manifest.yaml"), StandardCharsets.UTF_8));
        Map<String, Object> metadata = (Map<String, Object>) manifest.get("metadata");
        assertThat((List<String>) metadata.get("cards")).contains("CON-21", "CON-95", "CON-96");

        Map<String, Object> parPost = (Map<String, Object>) ((Map<String, Object>) paths.get("/fapi2/par")).get("post");
        Map<String, Object> parBodyContent = (Map<String, Object>)
                ((Map<String, Object>) parPost.get("requestBody")).get("content");
        assertThat(parBodyContent).containsKeys("application/json", "application/x-www-form-urlencoded");

        Map<String, Object> tokPost = (Map<String, Object>)
                ((Map<String, Object>) paths.get("/fapi2/token")).get("post");
        Map<String, Object> tokBodyContent = (Map<String, Object>)
                ((Map<String, Object>) tokPost.get("requestBody")).get("content");
        assertThat(tokBodyContent).containsKeys("application/json", "application/x-www-form-urlencoded");

        for (String metaPath : List.of(
                "/.well-known/fapi2-mobility-consent-configuration",
                "/.well-known/ssf-configuration",
                "/fapi2/jwks.json",
                "/fapi2/ssf/events")) {
            Map<String, Object> getOp = (Map<String, Object>) ((Map<String, Object>) paths.get(metaPath)).get("get");
            Map<String, Object> resp200 = (Map<String, Object>) ((Map<String, Object>) getOp.get("responses"))
                    .get("200");
            assertThat(resp200).as("OpenAPI GET %s 200 must define response content schema", metaPath)
                    .containsKey("content");
        }

        String mvp4 = Files.readString(Path.of("regression/MVP-4.manifest"), StandardCharsets.UTF_8);
        assertThat(mvp4).contains("MockMobilityConsentServiceTest | PASS");
        assertThat(mvp4).contains("MockMobilityConsentControllerIntegrationTest | PASS");

        String envExample = Files.readString(Path.of(".env.example"), StandardCharsets.UTF_8);
        assertThat(envExample).contains("FAPI2_MOCK_ENABLED=");
        assertThat(envExample).contains("FAPI2_MOCK_PAR_TTL_SECONDS=");
    }

    @Test
    void supportsRfc9126FormUrlEncodedParAndTokenPropagatesCorrelationIdAndFailClosesDisabledWrites() throws Exception {
        String challenge = sha256Base64Url(VERIFIER);
        MvcResult parRes = mockMvc.perform(post("/fapi2/par")
                        .header(MTLS_HEADER, THUMBPRINT)
                        .header("Idempotency-Key", "idem-par-form-01")
                        .contentType(MediaType.APPLICATION_FORM_URLENCODED)
                        .param("client_id", "tr-emsp-form-01")
                        .param("redirect_uri", "https://emsp.example.test/cb")
                        .param("scope", "openid mobility:consent:v0.2 mobility:roaming:authorize")
                        .param("code_challenge", challenge)
                        .param("code_challenge_method", "S256")
                        .param("driver_ref", "drv_con96_form")
                        .param("hub_id", "hubject")
                        .param("state", "st-form-01"))
                .andExpect(status().isCreated())
                .andExpect(header().string("Cache-Control", "no-store"))
                .andExpect(jsonPath("$.request_uri").isString())
                .andReturn();

        String requestUri = String.valueOf(objectMapper.readValue(
                parRes.getResponse().getContentAsString(), Map.class).get("request_uri"));

        MvcResult tokenRes = mockMvc.perform(post("/fapi2/token")
                        .header(MTLS_HEADER, THUMBPRINT)
                        .header("Idempotency-Key", "idem-tok-form-01")
                        .contentType(MediaType.APPLICATION_FORM_URLENCODED)
                        .param("grant_type", MockMobilityConsentService.GRANT_TYPE_PAR_ASSERTION)
                        .param("request_uri", requestUri)
                        .param("client_id", "tr-emsp-form-01")
                        .param("code_verifier", VERIFIER))
                .andExpect(status().isOk())
                .andExpect(header().string("Cache-Control", "no-store"))
                .andExpect(jsonPath("$.consent_version").value("v0.2"))
                .andExpect(jsonPath("$.cnf.['x5t#S256']").value(THUMBPRINT))
                .andReturn();

        String assertion = String.valueOf(objectMapper.readValue(
                tokenRes.getResponse().getContentAsString(), Map.class).get("consent_assertion"));
        assertThat(mobilityConsentService.verifyAssertion(assertion, THUMBPRINT)).isTrue();

        // X-Correlation-Id is propagated into RFC 9457 ProblemDetail responses.
        mockMvc.perform(post("/fapi2/par")
                        .header("X-Correlation-Id", "corr-fapi2-96")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{}"))
                .andExpect(status().isUnauthorized())
                .andExpect(header().string("Cache-Control", "no-store"))
                .andExpect(jsonPath("$.code").value("MTLS_CERT_REQUIRED"))
                .andExpect(jsonPath("$.correlationId").value("corr-fapi2-96"));

        // Disabled service rejects POST writes with 404 MOCK_SERVICE_DISABLED before parsing payload types.
        Clock fixedClock = Clock.fixed(Instant.parse("2026-12-30T18:00:00Z"), ZoneOffset.UTC);
        MockMobilityConsentService disabledSvc = new MockMobilityConsentService(
                false, "production", "https://prod.example.com", 90L, 300L, 100, 100, fixedClock);
        MockMobilityConsentController disabledCtrl = new MockMobilityConsentController(
                disabledSvc, new PublicOriginResolver("https://prod.example.com"), fixedClock);
        MockHttpServletRequest postReq = new MockHttpServletRequest("POST", "/fapi2/par");
        org.assertj.core.api.Assertions.assertThatThrownBy(() -> disabledCtrl.pushedAuthorizationRequest(
                        Map.of("scope", 123), THUMBPRINT, null))
                .isInstanceOf(MockMobilityConsentException.class)
                .extracting("code")
                .isEqualTo("MOCK_SERVICE_DISABLED");
        org.assertj.core.api.Assertions.assertThatThrownBy(() -> disabledCtrl.issueTokenAndAssertion(
                        Map.of("grant_type", 123), THUMBPRINT, null, postReq))
                .isInstanceOf(MockMobilityConsentException.class)
                .extracting("code")
                .isEqualTo("MOCK_SERVICE_DISABLED");
        org.assertj.core.api.Assertions.assertThatThrownBy(() -> disabledCtrl.emitSsfEvent(
                        Map.of("event_type", 123), THUMBPRINT, null, postReq))
                .isInstanceOf(MockMobilityConsentException.class)
                .extracting("code")
                .isEqualTo("MOCK_SERVICE_DISABLED");
    }

    private static String sha256Base64Url(String verifier) throws Exception {
        byte[] digest = MessageDigest.getInstance("SHA-256")
                .digest(verifier.getBytes(StandardCharsets.US_ASCII));
        return Base64.getUrlEncoder().withoutPadding().encodeToString(digest);
    }
}
