package com.evpnc.consent.decision.api;

import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import com.evpnc.consent.decision.audit.AsyncDecisionAuditSink;
import com.evpnc.consent.decision.auth.LocalOidcIssuerService;
import com.evpnc.consent.decision.model.SafeguardProjection;
import com.evpnc.consent.decision.model.SafeguardStatus;
import com.evpnc.consent.decision.persistence.PostgresRedisConsentStore;
import com.evpnc.consent.decision.projection.ConsentReadModelStore;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Instant;
import java.util.Map;
import java.util.UUID;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc;
import org.springframework.http.MediaType;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.MvcResult;
import tools.jackson.databind.ObjectMapper;

/**
 * CON-88 Gherkin-first acceptance tests locked before implementation, covering
 * {@code e2e/pnc_consent_revocation_audit_followup_1.feature}: atomic PnC consent revocation,
 * idempotent replay of repeated requests, fail-closed rejection on already-revoked grants or
 * conflicting idempotency keys, immutable hash-chained audit trail integrity, and Gate B
 * Java 25 LTS / free self-hosted CI invariants.
 */
@SpringBootTest
@AutoConfigureMockMvc
class PncConsentRevocationIdempotencyAcceptanceTest {

    private static final String TENANT_A = "tr-evpnc-emsp-01";
    private static final String TENANT_B = "tr-evpnc-emsp-02";
    private static final String HUB = "hubject";
    private static final String PURPOSE = "CHARGING_AUTHORISATION";

    @Autowired
    private MockMvc mockMvc;

    @Autowired
    private ObjectMapper objectMapper;

    @Autowired
    private ConsentReadModelStore readModelStore;

    @Autowired
    private PostgresRedisConsentStore consentStore;

    @Autowired
    private AsyncDecisionAuditSink auditSink;

    @Autowired
    private LocalOidcIssuerService localIssuerService;

    private String bearerTenantA;
    private String bearerTenantB;

    @BeforeEach
    void reset() {
        readModelStore.clear();
        consentStore.clearLocal();
        auditSink.clear();
        bearerTenantA = localIssuerService.authenticateAndIssue(
                "operator", "local-dev-operator-pass", TENANT_A, "http://localhost")
                .orElseThrow()
                .accessToken();
        bearerTenantB = localIssuerService.authenticateAndIssue(
                "operator", "local-dev-operator-pass", TENANT_B, "http://localhost")
                .orElseThrow()
                .accessToken();
    }

    @Test
    void repeatedRevocationWithSameIdempotencyKeyReplaysIdenticallyWithSingleImmutableAuditEntry()
            throws Exception {
        Path featurePath = Path.of("e2e/pnc_consent_revocation_audit_followup_1.feature");
        assertThat(Files.exists(featurePath)).isTrue();
        String featureText = Files.readString(featurePath, StandardCharsets.UTF_8);
        assertThat(featureText)
                .contains("@CON-88", "@UC-EV-04", "@CON-FS-04", "@CON-F12", "@ba-mvp")
                .contains("@p0", "@happy", "@negative")
                .contains("README.md");

        String driverRef = "drv_con88_happy";
        UUID grantId = seedActiveGrant(TENANT_A, bearerTenantA, driverRef);

        String evalPayload = """
                {
                  "driverRef": "%s",
                  "hubId": "%s",
                  "purposeCode": "%s",
                  "requestedDataCategories": ["EMAID_CONTRACT_REF"],
                  "correlationId": "corr-con88-before"
                }
                """.formatted(driverRef, HUB, PURPOSE);

        mockMvc.perform(post("/v1/decisions/evaluate")
                        .header("Authorization", "Bearer " + bearerTenantA)
                        .header("X-Tenant-Id", TENANT_A)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(evalPayload))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.outcome").value("ALLOW"));

        String revokeBody = """
                {
                  "reason": "DRIVER_REQUESTED_REVOCATION"
                }
                """;

        MvcResult first = mockMvc.perform(post("/v1/grants/" + grantId + "/revoke")
                        .header("Authorization", "Bearer " + bearerTenantA)
                        .header("X-Tenant-Id", TENANT_A)
                        .header("Idempotency-Key", "idem-con88-001")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(revokeBody))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.grantId").value(grantId.toString()))
                .andExpect(jsonPath("$.tenantId").value(TENANT_A))
                .andExpect(jsonPath("$.status").value("REVOKED"))
                .andExpect(jsonPath("$.version").value(2))
                .andExpect(jsonPath("$.idempotentReplay").value(false))
                .andExpect(jsonPath("$.chainValid").value(true))
                .andReturn();

        MvcResult replay = mockMvc.perform(post("/v1/grants/" + grantId + "/revoke")
                        .header("Authorization", "Bearer " + bearerTenantA)
                        .header("X-Tenant-Id", TENANT_A)
                        .header("Idempotency-Key", "idem-con88-001")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(revokeBody))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.grantId").value(grantId.toString()))
                .andExpect(jsonPath("$.status").value("REVOKED"))
                .andExpect(jsonPath("$.idempotentReplay").value(true))
                .andExpect(jsonPath("$.chainValid").value(true))
                .andReturn();

        Map<?, ?> firstJson = objectMapper.readValue(first.getResponse().getContentAsString(), Map.class);
        Map<?, ?> replayJson = objectMapper.readValue(replay.getResponse().getContentAsString(), Map.class);
        assertThat(String.valueOf(firstJson.get("entryHash"))).matches("^[0-9a-f]{64}$");
        assertThat(replayJson.get("auditEntryId")).isEqualTo(firstJson.get("auditEntryId"));
        assertThat(replayJson.get("entryHash")).isEqualTo(firstJson.get("entryHash"));
        assertThat(replayJson.get("previousHash")).isEqualTo(firstJson.get("previousHash"));
        assertThat(replayJson.get("sequence")).isEqualTo(firstJson.get("sequence"));
        assertThat(replayJson.get("revokedAt")).isEqualTo(firstJson.get("revokedAt"));
        assertThat(replayJson.get("version")).isEqualTo(firstJson.get("version"));

        mockMvc.perform(post("/v1/decisions/evaluate")
                        .header("Authorization", "Bearer " + bearerTenantA)
                        .header("X-Tenant-Id", TENANT_A)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(evalPayload))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.outcome").value("DENY"))
                .andExpect(jsonPath("$.reasonCode").value("GRANT_REVOKED"));

        mockMvc.perform(post("/v1/grants/" + grantId + "/revoke")
                        .header("X-Tenant-Id", TENANT_A)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("""
                                {"reason": "NO_AUTH_TOKEN"}
                                """))
                .andExpect(status().isUnauthorized())
                .andExpect(jsonPath("$.code").value("MISSING_BEARER_TOKEN"));

        mockMvc.perform(get("/v1/grants/" + grantId + "/revocation-audit")
                        .header("X-Tenant-Id", TENANT_A))
                .andExpect(status().isUnauthorized())
                .andExpect(jsonPath("$.code").value("MISSING_BEARER_TOKEN"));

        mockMvc.perform(get("/v1/grants/" + grantId + "/revocation-audit")
                        .header("Authorization", "Bearer " + bearerTenantA)
                        .header("X-Tenant-Id", TENANT_A))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.grantId").value(grantId.toString()))
                .andExpect(jsonPath("$.tenantId").value(TENANT_A))
                .andExpect(jsonPath("$.chainValid").value(true))
                .andExpect(jsonPath("$.entryCount").value(1))
                .andExpect(jsonPath("$.entries[0].entryHash").value(firstJson.get("entryHash")))
                .andExpect(jsonPath("$.entries[0].idempotencyKey").value("idem-con88-001"));
    }

    @Test
    void alreadyRevokedAndConflictingOrMalformedRequestsFailClosedWithoutAuditCorruption() throws Exception {
        UUID grantId = seedActiveGrant(TENANT_A, bearerTenantA, "drv_con88_neg");

        MvcResult initial = mockMvc.perform(post("/v1/grants/" + grantId + "/revoke")
                        .header("Authorization", "Bearer " + bearerTenantA)
                        .header("X-Tenant-Id", TENANT_A)
                        .header("Idempotency-Key", "idem-con88-neg-1")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("""
                                {"reason": "KVKK_WITHDRAWAL"}
                                """))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.status").value("REVOKED"))
                .andExpect(jsonPath("$.idempotentReplay").value(false))
                .andExpect(jsonPath("$.chainValid").value(true))
                .andReturn();
        Map<?, ?> initialJson = objectMapper.readValue(initial.getResponse().getContentAsString(), Map.class);

        mockMvc.perform(post("/v1/grants/" + grantId + "/revoke")
                        .header("Authorization", "Bearer " + bearerTenantA)
                        .header("X-Tenant-Id", TENANT_A)
                        .header("Idempotency-Key", "idem-con88-neg-different-key")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("""
                                {"reason": "KVKK_WITHDRAWAL"}
                                """))
                .andExpect(status().isConflict())
                .andExpect(jsonPath("$.code").value("GRANT_ALREADY_REVOKED"));

        mockMvc.perform(post("/v1/grants/" + grantId + "/revoke")
                        .header("Authorization", "Bearer " + bearerTenantA)
                        .header("X-Tenant-Id", TENANT_A)
                        .header("Idempotency-Key", "idem-con88-neg-1")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("""
                                {"reason": "CONFLICTING_REASON"}
                                """))
                .andExpect(status().isConflict())
                .andExpect(jsonPath("$.code").value("IDEMPOTENCY_KEY_CONFLICT"));

        mockMvc.perform(post("/v1/grants/" + grantId + "/revoke")
                        .header("Authorization", "Bearer " + bearerTenantA)
                        .header("X-Tenant-Id", TENANT_A)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("""
                                {"reason": "   "}
                                """))
                .andExpect(status().isBadRequest())
                .andExpect(jsonPath("$.code").value("INVALID_REVOCATION_REQUEST"));

        mockMvc.perform(post("/v1/grants/" + grantId + "/revoke")
                        .header("Authorization", "Bearer " + bearerTenantB)
                        .header("X-Tenant-Id", TENANT_B)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("""
                                {"reason": "CROSS_TENANT_ATTEMPT"}
                                """))
                .andExpect(status().isForbidden())
                .andExpect(jsonPath("$.code").value("TENANT_MISMATCH"));

        mockMvc.perform(post("/v1/grants/" + UUID.randomUUID() + "/revoke")
                        .header("Authorization", "Bearer " + bearerTenantA)
                        .header("X-Tenant-Id", TENANT_A)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("""
                                {"reason": "UNKNOWN_GRANT"}
                                """))
                .andExpect(status().isNotFound())
                .andExpect(jsonPath("$.code").value("GRANT_NOT_FOUND"));

        mockMvc.perform(get("/v1/grants/" + grantId + "/revocation-audit")
                        .header("Authorization", "Bearer " + bearerTenantB)
                        .header("X-Tenant-Id", TENANT_B))
                .andExpect(status().isForbidden())
                .andExpect(jsonPath("$.code").value("TENANT_MISMATCH"));

        mockMvc.perform(post("/v1/grants/" + grantId + "/revoke")
                        .header("X-Tenant-Id", TENANT_A)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("""
                                {"reason": "NO_AUTH_TOKEN"}
                                """))
                .andExpect(status().isUnauthorized())
                .andExpect(jsonPath("$.code").value("MISSING_BEARER_TOKEN"));

        mockMvc.perform(get("/v1/grants/" + grantId + "/revocation-audit")
                        .header("X-Tenant-Id", TENANT_A))
                .andExpect(status().isUnauthorized())
                .andExpect(jsonPath("$.code").value("MISSING_BEARER_TOKEN"));

        mockMvc.perform(get("/v1/grants/" + grantId + "/revocation-audit")
                        .header("Authorization", "Bearer " + bearerTenantA)
                        .header("X-Tenant-Id", TENANT_A))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.chainValid").value(true))
                .andExpect(jsonPath("$.entryCount").value(1))
                .andExpect(jsonPath("$.entries[0].entryHash").value(initialJson.get("entryHash")));
    }

    @Test
    void gateBCiFreeRunnerActionlintJava25AndManifestGovernanceInvariantsHold() throws IOException {
        Path actionlint = Path.of(".github/actionlint.yaml");
        assertThat(Files.exists(actionlint)).isTrue();
        assertThat(Files.readString(actionlint, StandardCharsets.UTF_8))
                .contains("self-hosted-runner:")
                .contains("copur-free");

        String ciYml = Files.readString(Path.of(".github/workflows/ci.yml"), StandardCharsets.UTF_8);
        assertThat(ciYml)
                .contains("[self-hosted, linux, copur-free]")
                .contains("java-version: \"25\"")
                .contains("./gradlew clean check --no-daemon")
                .contains("jacocoTestReport.xml")
                .contains("GITHUB_STEP_SUMMARY")
                .doesNotContain("ubuntu-latest")
                .doesNotContain("java-version: \"26\"");

        String mergedInfraSha = "07711e3e384eb1c4659875272266735fad5d033e";
        String auditorYml = Files.readString(Path.of(".github/workflows/auditor.yml"), StandardCharsets.UTF_8);
        assertThat(auditorYml)
                .contains("ci-auditor.yml@" + mergedInfraSha)
                .contains("auditor-ref: " + mergedInfraSha)
                .contains("ci-approver.yml@" + mergedInfraSha)
                .contains("approver-ref: " + mergedInfraSha)
                .contains("runner: copur-free")
                .contains("linux-agent-host-pilot[bot]")
                .doesNotContain("d186d8f0c64fd3395df8309cd0c882dc2bcec641");

        String reviewYml = Files.readString(Path.of(".github/workflows/review.yml"), StandardCharsets.UTF_8);
        assertThat(reviewYml)
                .contains("ci-reviewer.yml@" + mergedInfraSha)
                .contains("reviewer-ref: " + mergedInfraSha)
                .contains("runner: copur-free")
                .contains("req-id-pattern: \"RC-[0-9]+\"")
                .doesNotContain("d186d8f0c64fd3395df8309cd0c882dc2bcec641");

        String dockerfile = Files.readString(Path.of("Dockerfile"), StandardCharsets.UTF_8);
        assertThat(dockerfile)
                .contains("FROM eclipse-temurin:25-jdk-alpine@sha256:")
                .contains("FROM gcr.io/distroless/java25-debian13:nonroot@sha256:")
                .contains("HealthProbe.class")
                .contains("USER nonroot:nonroot")
                .doesNotContain("26-jdk")
                .doesNotContain("26-jre");

        String composeYml = Files.readString(Path.of("compose.yml"), StandardCharsets.UTF_8);
        assertThat(composeYml)
                .contains("com.evpnc.consent.decision.HealthProbe")
                .doesNotContain("wget -qO-");

        String buildGradle = Files.readString(Path.of("build.gradle"), StandardCharsets.UTF_8);
        assertThat(buildGradle)
                .contains("JavaLanguageVersion.of(25)")
                .contains("options.release.set(25)")
                .contains("minimum = 0.85");
    }

    private UUID seedActiveGrant(String tenantId, String bearer, String driverRef) throws Exception {
        UUID safeguardId = UUID.randomUUID();
        Instant now = Instant.now();
        readModelStore.upsertSafeguard(new SafeguardProjection(
                safeguardId,
                tenantId,
                1L,
                HUB,
                "DE",
                "STANDARD_CONTRACT",
                SafeguardStatus.ACTIVE,
                "kvkk-scc-con88-01",
                now.minusSeconds(60),
                now.plusSeconds(3600),
                now));

        String grantReq = """
                {
                  "driverRef": "%s",
                  "hubId": "%s",
                  "purposeCode": "%s",
                  "dataCategories": ["EMAID_CONTRACT_REF"],
                  "safeguardId": "%s",
                  "emaid": "TR*EMS*CON88*001",
                  "spendCapMinor": 150000
                }
                """.formatted(driverRef, HUB, PURPOSE, safeguardId);

        MvcResult created = mockMvc.perform(post("/v1/grants")
                        .header("Authorization", "Bearer " + bearer)
                        .header("X-Tenant-Id", tenantId)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(grantReq))
                .andExpect(status().isCreated())
                .andReturn();
        Map<?, ?> body = objectMapper.readValue(created.getResponse().getContentAsString(), Map.class);
        return UUID.fromString(String.valueOf(body.get("grantId")));
    }
}
