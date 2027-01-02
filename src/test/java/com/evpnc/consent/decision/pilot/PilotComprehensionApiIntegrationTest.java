package com.evpnc.consent.decision.pilot;

import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.header;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import com.evpnc.consent.decision.auth.BearerJwtAuthFilter;
import com.evpnc.consent.decision.auth.LocalOidcIssuerService;
import com.evpnc.consent.decision.web.PublicOriginResolver;
import com.nimbusds.jose.JOSEObjectType;
import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.JWSHeader;
import com.nimbusds.jose.crypto.RSASSASigner;
import com.nimbusds.jose.jwk.KeyUse;
import com.nimbusds.jose.jwk.RSAKey;
import com.nimbusds.jose.jwk.gen.RSAKeyGenerator;
import com.nimbusds.jwt.JWTClaimsSet;
import com.nimbusds.jwt.SignedJWT;
import com.sun.net.httpserver.HttpServer;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Clock;
import java.time.Instant;
import java.util.Date;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc;
import org.springframework.http.MediaType;
import org.springframework.mock.web.MockFilterChain;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.mock.web.MockHttpServletResponse;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.MvcResult;
import org.yaml.snakeyaml.Yaml;
import tools.jackson.databind.ObjectMapper;

/**
 * Acceptance and integration tests for CON-19 ([K-13] Pilot readiness: comprehension test with 20 drivers).
 */
@SpringBootTest
@AutoConfigureMockMvc
class PilotComprehensionApiIntegrationTest {

    private static final String TENANT = "tr-evpnc-emsp-01";
    private static final String ENDPOINT = "/v1/pilot/comprehension-tests";

    @Autowired
    private MockMvc mockMvc;

    @Autowired
    private ObjectMapper objectMapper;

    @Autowired
    private LocalOidcIssuerService localIssuerService;

    @Autowired
    private PilotComprehensionService comprehensionService;

    @Autowired
    private PilotComprehensionRepository comprehensionRepository;

    private String bearerToken;

    @BeforeEach
    void setUp() {
        if (comprehensionRepository instanceof InMemoryPilotComprehensionRepository mem) {
            mem.clear();
        }
        bearerToken = localIssuerService.authenticateAndIssue(
                "operator", "local-dev-operator-pass", TENANT, "http://localhost")
                .orElseThrow()
                .accessToken();
    }

    @Test
    void gherkinFeatureFileExistsForCon19() throws Exception {
        Path featurePath = Path.of("features/backlog/con_19.feature");
        assertThat(Files.isRegularFile(featurePath)).isTrue();
        String content = Files.readString(featurePath, StandardCharsets.UTF_8);
        assertThat(content).contains("@CON-19", "T-RC-16", "20", "80");
    }

    @Test
    void happyPathRecords20DriverComprehensionTestWithAtLeast80PercentAccuracy() throws Exception {
        ComprehensionTestRequest payload = PilotComprehensionServiceTest.buildCohort(
                "cohort-api-pass", "notice-v2026.1", 20, 84);

        MvcResult created = mockMvc.perform(post(ENDPOINT)
                        .header("Authorization", "Bearer " + bearerToken)
                        .header("X-Tenant-Id", TENANT)
                        .header("Idempotency-Key", "con19-happy-001")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(payload)))
                .andExpect(status().isCreated())
                .andExpect(header().exists("Location"))
                .andExpect(jsonPath("$.evidenceCode").value("T-RC-16"))
                .andExpect(jsonPath("$.workflowId").value(PilotComprehensionService.WORKFLOW_ID))
                .andExpect(jsonPath("$.driverCount").value(20))
                .andExpect(jsonPath("$.accuracyPercent").value(84.0))
                .andExpect(jsonPath("$.gateStatus").value("PASSED"))
                .andReturn();

        @SuppressWarnings("unchecked")
        Map<String, Object> body = objectMapper.readValue(
                created.getResponse().getContentAsString(), Map.class);
        String runId = String.valueOf(body.get("runId"));

        mockMvc.perform(get(ENDPOINT + "/" + runId)
                        .header("Authorization", "Bearer " + bearerToken)
                        .header("X-Tenant-Id", TENANT))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.runId").value(runId))
                .andExpect(jsonPath("$.gateStatus").value("PASSED"));

        mockMvc.perform(get(ENDPOINT)
                        .header("Authorization", "Bearer " + bearerToken)
                        .header("X-Tenant-Id", TENANT))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.length()").value(1));
    }

    @Test
    void negativePathRejectsIncompleteSampleAndWritesNoPartialState() throws Exception {
        ComprehensionTestRequest payload = PilotComprehensionServiceTest.buildCohort(
                "cohort-api-short", "notice-v2026.1", 12, 60);

        mockMvc.perform(post(ENDPOINT)
                        .header("Authorization", "Bearer " + bearerToken)
                        .header("X-Tenant-Id", TENANT)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(payload)))
                .andExpect(status().isBadRequest())
                .andExpect(jsonPath("$.code").value("INSUFFICIENT_DRIVER_SAMPLE"));

        assertThat(comprehensionService.listResults(TENANT)).isEmpty();
    }

    @Test
    void idempotencyReplayReturnsIdenticalRunWithoutDuplicationAndRejectsConflict() throws Exception {
        ComprehensionTestRequest payload = PilotComprehensionServiceTest.buildCohort(
                "cohort-api-idem", "notice-v2026.1", 20, 88);
        String json = objectMapper.writeValueAsString(payload);

        MvcResult first = mockMvc.perform(post(ENDPOINT)
                        .header("Authorization", "Bearer " + bearerToken)
                        .header("X-Tenant-Id", TENANT)
                        .header("Idempotency-Key", "con19-idem-001")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(json))
                .andExpect(status().isCreated())
                .andReturn();

        MvcResult replay = mockMvc.perform(post(ENDPOINT)
                        .header("Authorization", "Bearer " + bearerToken)
                        .header("X-Tenant-Id", TENANT)
                        .header("Idempotency-Key", "con19-idem-001")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(json))
                .andExpect(status().isCreated())
                .andReturn();

        assertThat(replay.getResponse().getContentAsString())
                .isEqualTo(first.getResponse().getContentAsString());
        assertThat(comprehensionService.listResults(TENANT)).hasSize(1);

        ComprehensionTestRequest differentPayload = PilotComprehensionServiceTest.buildCohort(
                "cohort-api-idem-different", "notice-v2026.1", 20, 90);
        mockMvc.perform(post(ENDPOINT)
                        .header("Authorization", "Bearer " + bearerToken)
                        .header("X-Tenant-Id", TENANT)
                        .header("Idempotency-Key", "con19-idem-001")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(differentPayload)))
                .andExpect(status().isConflict())
                .andExpect(jsonPath("$.code").value("IDEMPOTENCY_KEY_CONFLICT"));
    }

    @Test
    void unauthenticatedRequestIsRejectedWith401() throws Exception {
        ComprehensionTestRequest payload = PilotComprehensionServiceTest.buildCohort(
                "cohort-unauth", "notice-v2026.1", 20, 90);

        mockMvc.perform(post(ENDPOINT)
                        .header("X-Tenant-Id", TENANT)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(payload)))
                .andExpect(status().isUnauthorized())
                .andExpect(jsonPath("$.code").value("MISSING_BEARER_TOKEN"));
    }

    @Test
    @SuppressWarnings("unchecked")
    void rc16OpenApiAndManifestsIncludePilotComprehensionContractsAndSuites() throws Exception {
        Map<String, Object> openapi = new Yaml().load(
                Files.readString(Path.of("openapi/consent-decision-v1.yaml"), StandardCharsets.UTF_8));
        Map<String, Object> paths = (Map<String, Object>) openapi.get("paths");
        assertThat(paths).containsKey("/v1/pilot/comprehension-tests");
        assertThat(paths).containsKey("/v1/pilot/comprehension-tests/{runId}");
        Map<String, Object> collectionPath = (Map<String, Object>) paths.get("/v1/pilot/comprehension-tests");
        assertThat(collectionPath).containsKeys("post", "get");
        Map<String, Object> itemPath = (Map<String, Object>) paths.get("/v1/pilot/comprehension-tests/{runId}");
        assertThat(itemPath).containsKey("get");
        Map<String, Object> itemGet = (Map<String, Object>) itemPath.get("get");
        Map<String, Object> itemResponses = (Map<String, Object>) itemGet.get("responses");
        assertThat(itemResponses).containsKeys("200", "400", "401", "403", "404");

        Map<String, Object> apiManifest = new Yaml().load(
                Files.readString(Path.of("api-manifest.yaml"), StandardCharsets.UTF_8));
        Map<String, Object> metadata = (Map<String, Object>) apiManifest.get("metadata");
        assertThat((List<String>) metadata.get("cards")).contains("CON-19", "CON-91", "CON-92");

        String regressionManifest = Files.readString(
                Path.of("regression/MVP-4.manifest"), StandardCharsets.UTF_8);
        assertThat(regressionManifest).contains(
                "CON-19 | features/backlog/con_19.feature",
                "PilotComprehensionServiceTest | PASS",
                "PilotComprehensionApiIntegrationTest | PASS",
                "PostgresPilotComprehensionRepositoryTest | PASS");
    }

    @Test
    void rc16BearerFilterUsesExactPathMatchingAndEnforcesReadWriteScopes() throws Exception {
        RSAKey remoteKey = new RSAKeyGenerator(2048)
                .keyID("pilot-scope-kid")
                .keyUse(KeyUse.SIGNATURE)
                .algorithm(JWSAlgorithm.RS256)
                .generate();
        byte[] jwksBytes = new com.nimbusds.jose.jwk.JWKSet(remoteKey.toPublicJWK())
                .toString()
                .getBytes(StandardCharsets.UTF_8);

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
                    localIssuerService,
                    new PublicOriginResolver("http://localhost:18100"),
                    objectMapper,
                    Clock.systemUTC(),
                    "evpnc-consent-decision",
                    "https://issuer.local",
                    jwksUrl);

            String readOnlyToken = signScopedToken(remoteKey, "consent:receipts:read");
            String writeOnlyToken = signScopedToken(remoteKey, "consent:grants:write");

            // Exact paths enforce write for POST and read for GET
            assertThat(invokeFilter(filter, "POST", "/v1/pilot/comprehension-tests", readOnlyToken).getStatus())
                    .isEqualTo(403);
            assertThat(invokeFilter(filter, "POST", "/v1/pilot/comprehension-tests", writeOnlyToken).getStatus())
                    .isEqualTo(200);
            assertThat(invokeFilter(filter, "GET", "/v1/pilot/comprehension-tests", writeOnlyToken).getStatus())
                    .isEqualTo(403);
            assertThat(invokeFilter(filter, "GET", "/v1/pilot/comprehension-tests", readOnlyToken).getStatus())
                    .isEqualTo(200);
            assertThat(invokeFilter(filter, "GET",
                    "/v1/pilot/comprehension-tests/11111111-1111-1111-1111-111111111111", readOnlyToken).getStatus())
                    .isEqualTo(200);
            assertThat(invokeFilter(filter, "POST", "/api/v1/pilot/comprehension-tests", readOnlyToken).getStatus())
                    .isEqualTo(403);
            assertThat(invokeFilter(
                    filter,
                    "GET",
                    "/api/v1/pilot/comprehension-tests/11111111-1111-1111-1111-111111111111",
                    readOnlyToken).getStatus())
                    .isEqualTo(200);

            // Non-matching sibling or nested paths must NOT falsely inherit pilot comprehension scopes
            String unrelatedScopeToken = signScopedToken(remoteKey, "consent:other:none");
            assertThat(invokeFilter(filter, "POST", "/v1/pilot/comprehension-tests-other", unrelatedScopeToken)
                    .getStatus()).isEqualTo(200);
            assertThat(invokeFilter(filter, "POST", "/v1/other/pilot/comprehension-tests", unrelatedScopeToken)
                    .getStatus()).isEqualTo(200);
        } finally {
            jwksServer.stop(0);
        }
    }

    @Test
    void rc16CrossTenantLookupReturnsForbiddenAndListIsIsolated() throws Exception {
        ComprehensionTestRequest payload = PilotComprehensionServiceTest.buildCohort(
                "cohort-tenant-a", "notice-v2026.1", 20, 86);
        MvcResult created = mockMvc.perform(post(ENDPOINT)
                        .header("Authorization", "Bearer " + bearerToken)
                        .header("X-Tenant-Id", TENANT)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(payload)))
                .andExpect(status().isCreated())
                .andReturn();
        @SuppressWarnings("unchecked")
        Map<String, Object> body = objectMapper.readValue(
                created.getResponse().getContentAsString(), Map.class);
        String runId = String.valueOf(body.get("runId"));

        String otherTenant = "tr-evpnc-emsp-02";
        String otherToken = localIssuerService.authenticateAndIssue(
                "operator", "local-dev-operator-pass", otherTenant, "http://localhost")
                .orElseThrow()
                .accessToken();

        mockMvc.perform(get(ENDPOINT + "/" + runId)
                        .header("Authorization", "Bearer " + otherToken)
                        .header("X-Tenant-Id", otherTenant))
                .andExpect(status().isForbidden())
                .andExpect(jsonPath("$.code").value("TENANT_MISMATCH"));

        mockMvc.perform(get(ENDPOINT)
                        .header("Authorization", "Bearer " + otherToken)
                        .header("X-Tenant-Id", otherTenant))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.length()").value(0));
    }

    @Test
    void rc16InvalidRunIdReturnsBadRequestRfc9457Problem() throws Exception {
        mockMvc.perform(get(ENDPOINT + "/not-a-uuid")
                        .header("Authorization", "Bearer " + bearerToken)
                        .header("X-Tenant-Id", TENANT))
                .andExpect(status().isBadRequest())
                .andExpect(jsonPath("$.code").value("INVALID_RUN_ID"));
    }

    @Test
    void rc16ThresholdFailPersistsFailedGateAndMalformedPayloadsDoNotPoisonIdempotencyKey() throws Exception {
        ComprehensionTestRequest belowThreshold = PilotComprehensionServiceTest.buildCohort(
                "cohort-api-threshold-fail", "notice-v2026.1", 20, 78);

        MvcResult failedRun = mockMvc.perform(post(ENDPOINT)
                        .header("Authorization", "Bearer " + bearerToken)
                        .header("X-Tenant-Id", TENANT)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(belowThreshold)))
                .andExpect(status().isCreated())
                .andExpect(jsonPath("$.accuracyPercent").value(78.0))
                .andExpect(jsonPath("$.gateStatus").value("FAILED"))
                .andReturn();

        @SuppressWarnings("unchecked")
        Map<String, Object> failedBody = objectMapper.readValue(
                failedRun.getResponse().getContentAsString(), Map.class);
        mockMvc.perform(get(ENDPOINT + "/" + failedBody.get("runId"))
                        .header("Authorization", "Bearer " + bearerToken)
                        .header("X-Tenant-Id", TENANT))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.gateStatus").value("FAILED"));

        String idemKey = "con91-malformed-retry-001";
        List<String> malformedPayloads = List.of(
                "{\"cohortId\":null,\"noticeVersion\":\"v1\",\"submissions\":null}",
                "{\"cohortId\":\"c1\",\"noticeVersion\":\"v1\",\"submissions\":[null]}",
                "{\"cohortId\":\"c1\",\"noticeVersion\":\"v1\","
                        + "\"submissions\":[{\"driverRef\":\"drv_01\",\"answers\":null}]}",
                "{\"cohortId\":\"c1\",\"noticeVersion\":\"v1\","
                        + "\"submissions\":[{\"driverRef\":\"drv_01\",\"answers\":[null]}]}",
                "{\"cohortId\":\"c1\",\"noticeVersion\":\"v1\","
                        + "\"submissions\":[{\"driverRef\":\"drv_01\","
                        + "\"answers\":[{\"questionId\":null,\"category\":null,\"correct\":true}]}]}");

        for (String invalidJson : malformedPayloads) {
            mockMvc.perform(post(ENDPOINT)
                            .header("Authorization", "Bearer " + bearerToken)
                            .header("X-Tenant-Id", TENANT)
                            .header("Idempotency-Key", idemKey)
                            .contentType(MediaType.APPLICATION_JSON)
                            .content(invalidJson))
                    .andExpect(status().isBadRequest());
        }

        // Rejected 400 requests must not poison Idempotency-Key for a subsequent valid submission
        ComprehensionTestRequest validPayload = PilotComprehensionServiceTest.buildCohort(
                "cohort-api-after-malformed", "notice-v2026.1", 20, 82);
        mockMvc.perform(post(ENDPOINT)
                        .header("Authorization", "Bearer " + bearerToken)
                        .header("X-Tenant-Id", TENANT)
                        .header("Idempotency-Key", idemKey)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(validPayload)))
                .andExpect(status().isCreated())
                .andExpect(jsonPath("$.gateStatus").value("PASSED"));
    }

    private static MockHttpServletResponse invokeFilter(
            BearerJwtAuthFilter filter,
            String method,
            String path,
            String token) throws Exception {
        MockHttpServletRequest req = new MockHttpServletRequest(method, path);
        req.addHeader("Authorization", "Bearer " + token);
        req.addHeader("X-Tenant-Id", TENANT);
        MockHttpServletResponse res = new MockHttpServletResponse();
        filter.doFilter(req, res, new MockFilterChain());
        return res;
    }

    private static String signScopedToken(RSAKey key, String scope) throws Exception {
        Instant now = Instant.now();
        SignedJWT jwt = new SignedJWT(
                new JWSHeader.Builder(JWSAlgorithm.RS256)
                        .keyID(key.getKeyID())
                        .type(JOSEObjectType.JWT)
                        .build(),
                new JWTClaimsSet.Builder()
                        .issuer("https://issuer.local")
                        .subject("operator")
                        .audience("evpnc-consent-decision")
                        .notBeforeTime(Date.from(now.minusSeconds(10)))
                        .expirationTime(Date.from(now.plusSeconds(300)))
                        .claim("tenant_id", TENANT)
                        .claim("scope", scope)
                        .build());
        jwt.sign(new RSASSASigner(key));
        return jwt.serialize();
    }
}
