package com.evpnc.consent.decision.tenant;

import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.put;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.content;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.header;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import com.evpnc.consent.decision.audit.AsyncDecisionAuditSink;
import com.evpnc.consent.decision.auth.LocalOidcIssuerService;
import com.evpnc.consent.decision.model.SafeguardProjection;
import com.evpnc.consent.decision.model.SafeguardStatus;
import com.evpnc.consent.decision.persistence.PostgresRedisConsentStore;
import com.evpnc.consent.decision.projection.ConsentReadModelStore;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Instant;
import java.util.UUID;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc;
import org.springframework.http.MediaType;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.MvcResult;

/**
 * Acceptance test suite for CON-20 ({@code T-RC-13}, {@code RC-TEN-001}, {@code RC-TEN-002}):
 * multi-tenant isolation, per-eMSP portal branding, fail-closed validation, and idempotency.
 */
@SpringBootTest
@AutoConfigureMockMvc
class TenantIsolationAndBrandingAcceptanceTest {

    private static final String TENANT_ALPHA = "emsp-alpha";
    private static final String TENANT_BETA = "emsp-beta";

    @Autowired
    private MockMvc mockMvc;

    @Autowired
    private LocalOidcIssuerService issuerService;

    @Autowired
    private ConsentReadModelStore readModelStore;

    @Autowired
    private PostgresRedisConsentStore consentStore;

    @Autowired
    private AsyncDecisionAuditSink auditSink;

    @Autowired
    private TenantBrandingStore brandingStore;

    private String alphaToken;
    private String betaToken;

    @BeforeEach
    void resetState() {
        readModelStore.clear();
        consentStore.clearInMemory();
        brandingStore.clear();
        auditSink.clear();
        alphaToken = issueToken(TENANT_ALPHA);
        betaToken = issueToken(TENANT_BETA);
    }

    private String issueToken(String tenantId) {
        return issuerService.authenticateAndIssue(
                        "operator", "local-dev-operator-pass", tenantId, "http://localhost")
                .orElseThrow()
                .accessToken();
    }

    @Test
    void gherkinFeatureFileExistsWithRequiredTags() throws Exception {
        String feature = Files.readString(Path.of("features/backlog/con_20.feature"), StandardCharsets.UTF_8);
        assertThat(feature).contains("@CON-20");
        assertThat(feature).contains("@T-RC-13");
        assertThat(feature).contains("@RC-TEN-001");
        assertThat(feature).contains("@RC-TEN-002");
    }

    @Test
    void tenantPortalIsolatesConsentDataAndAppliesPerEmspBranding() throws Exception {
        String alphaBranding = """
                {
                  "displayName": "Alpha Charge Mobility",
                  "primaryColor": "#0A4D68",
                  "accentColor": "#05BFDB",
                  "logoUrl": "https://cdn.alpha-emsp.example/logo.svg",
                  "supportEmail": "privacy@alpha-emsp.example",
                  "legalNoticeUrl": "https://alpha-emsp.example/kvkk"
                }
                """;
        String betaBranding = """
                {
                  "displayName": "Beta Volt Roaming",
                  "primaryColor": "#7A1CAC",
                  "accentColor": "#EBD3F8",
                  "logoUrl": "https://cdn.beta-emsp.example/logo.svg",
                  "supportEmail": "privacy@beta-emsp.example",
                  "legalNoticeUrl": "https://beta-emsp.example/kvkk"
                }
                """;

        mockMvc.perform(put("/v1/tenants/{tenantId}/branding", TENANT_ALPHA)
                        .header("Authorization", "Bearer " + alphaToken)
                        .header("X-Tenant-Id", TENANT_ALPHA)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(alphaBranding))
                .andExpect(status().isOk())
                .andExpect(header().string("X-Tenant-Id", TENANT_ALPHA))
                .andExpect(header().string("Cache-Control", "no-store"))
                .andExpect(header().string("Vary", "Authorization, X-Tenant-Id"))
                .andExpect(jsonPath("$.tenantId").value(TENANT_ALPHA))
                .andExpect(jsonPath("$.displayName").value("Alpha Charge Mobility"))
                .andExpect(jsonPath("$.primaryColor").value("#0A4D68"))
                .andExpect(jsonPath("$.version").value(1));

        mockMvc.perform(put("/v1/tenants/{tenantId}/branding", TENANT_BETA)
                        .header("Authorization", "Bearer " + betaToken)
                        .header("X-Tenant-Id", TENANT_BETA)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(betaBranding))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.tenantId").value(TENANT_BETA))
                .andExpect(jsonPath("$.displayName").value("Beta Volt Roaming"))
                .andExpect(jsonPath("$.version").value(1));

        // Portal renders only Tenant Alpha branding, with zero leakage of Tenant Beta.
        MvcResult portalResult = mockMvc.perform(get("/portal/{tenantId}", TENANT_ALPHA))
                .andExpect(status().isOk())
                .andExpect(content().contentTypeCompatibleWith(MediaType.TEXT_HTML))
                .andExpect(header().string("Cache-Control", "no-store"))
                .andExpect(header().string("X-Content-Type-Options", "nosniff"))
                .andExpect(header().string("Referrer-Policy", "no-referrer"))
                .andExpect(header().string("X-Frame-Options", "DENY"))
                .andExpect(header().string("X-Tenant-Id", TENANT_ALPHA))
                .andReturn();
        String portalHtml = portalResult.getResponse().getContentAsString();
        assertThat(portalHtml).contains("Alpha Charge Mobility");
        assertThat(portalHtml).contains("#0A4D68");
        assertThat(portalHtml).contains("https://cdn.alpha-emsp.example/logo.svg");
        assertThat(portalHtml).doesNotContain("Beta Volt Roaming");
        assertThat(portalHtml).doesNotContain("#7A1CAC");

        // Provision safeguards and active grants for the same driverRef in both tenants.
        Instant now = Instant.now();
        UUID alphaSafeguardId = UUID.randomUUID();
        UUID betaSafeguardId = UUID.randomUUID();
        consentStore.saveSafeguard(new SafeguardProjection(
                alphaSafeguardId, TENANT_ALPHA, 1L, "hubject", "DE", "SCC",
                SafeguardStatus.ACTIVE, "KVKK-2026-ALPHA", now.minusSeconds(60), now.plusSeconds(86400), now));
        consentStore.saveSafeguard(new SafeguardProjection(
                betaSafeguardId, TENANT_BETA, 1L, "hubject", "DE", "SCC",
                SafeguardStatus.ACTIVE, "KVKK-2026-BETA", now.minusSeconds(60), now.plusSeconds(86400), now));

        String grantPayload = """
                {
                  "driverRef": "drv-shared-001",
                  "hubId": "hubject",
                  "purposeCode": "CHARGING_AUTHORISATION",
                  "dataCategories": ["EMAID_CONTRACT_REF"],
                  "safeguardId": "%s",
                  "emaid": "%s",
                  "spendCapMinor": 100000
                }
                """;
        mockMvc.perform(post("/v1/grants")
                        .header("Authorization", "Bearer " + alphaToken)
                        .header("X-Tenant-Id", TENANT_ALPHA)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(grantPayload.formatted(alphaSafeguardId, "TR*ALP*C0001*1")))
                .andExpect(status().isCreated());
        mockMvc.perform(post("/v1/grants")
                        .header("Authorization", "Bearer " + betaToken)
                        .header("X-Tenant-Id", TENANT_BETA)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(grantPayload.formatted(betaSafeguardId, "TR*BET*C0001*1")))
                .andExpect(status().isCreated());

        // Tenant Alpha grant listing returns ONLY Tenant Alpha grants (RC-TEN-001) with no-store cache headers.
        MvcResult grantsResult = mockMvc.perform(get("/v1/tenants/{tenantId}/grants", TENANT_ALPHA)
                        .header("Authorization", "Bearer " + alphaToken)
                        .header("X-Tenant-Id", TENANT_ALPHA))
                .andExpect(status().isOk())
                .andExpect(header().string("Cache-Control", "no-store"))
                .andExpect(header().string("Vary", "Authorization, X-Tenant-Id"))
                .andExpect(jsonPath("$.tenantId").value(TENANT_ALPHA))
                .andExpect(jsonPath("$.grants.length()").value(1))
                .andExpect(jsonPath("$.grants[0].tenantId").value(TENANT_ALPHA))
                .andExpect(jsonPath("$.grants[0].emaid").value("TR*ALP*C0001*1"))
                .andReturn();
        assertThat(grantsResult.getResponse().getContentAsString()).doesNotContain("TR*BET*C0001*1");
        assertThat(grantsResult.getResponse().getContentAsString()).doesNotContain(TENANT_BETA);

        // Cross-tenant API access is strictly denied with 403 TENANT_MISMATCH.
        mockMvc.perform(get("/v1/tenants/{tenantId}/branding", TENANT_BETA)
                        .header("Authorization", "Bearer " + alphaToken)
                        .header("X-Tenant-Id", TENANT_ALPHA))
                .andExpect(status().isForbidden())
                .andExpect(jsonPath("$.code").value("TENANT_MISMATCH"));

        mockMvc.perform(get("/v1/tenants/{tenantId}/grants", TENANT_BETA)
                        .header("Authorization", "Bearer " + alphaToken)
                        .header("X-Tenant-Id", TENANT_ALPHA))
                .andExpect(status().isForbidden())
                .andExpect(jsonPath("$.code").value("TENANT_MISMATCH"));

        mockMvc.perform(put("/v1/tenants/{tenantId}/branding", TENANT_BETA)
                        .header("Authorization", "Bearer " + alphaToken)
                        .header("X-Tenant-Id", TENANT_ALPHA)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(alphaBranding))
                .andExpect(status().isForbidden())
                .andExpect(jsonPath("$.code").value("TENANT_MISMATCH"));

        // Cross-tenant access without X-Tenant-Id also fails closed 403 TENANT_MISMATCH.
        mockMvc.perform(get("/v1/tenants/{tenantId}/branding", TENANT_BETA)
                        .header("Authorization", "Bearer " + alphaToken))
                .andExpect(status().isForbidden())
                .andExpect(jsonPath("$.code").value("TENANT_MISMATCH"));

        // Malformed JSON and unsupported HTTP methods produce RFC 9457 ProblemDetail with correlationId.
        mockMvc.perform(put("/v1/tenants/{tenantId}/branding", TENANT_ALPHA)
                        .header("Authorization", "Bearer " + alphaToken)
                        .header("X-Tenant-Id", TENANT_ALPHA)
                        .header("X-Correlation-Id", "corr-con94-malformed")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{not-valid-json"))
                .andExpect(status().isBadRequest())
                .andExpect(jsonPath("$.code").value("INVALID_JSON"))
                .andExpect(jsonPath("$.correlationId").value("corr-con94-malformed"));

        mockMvc.perform(org.springframework.test.web.servlet.request.MockMvcRequestBuilders
                        .delete("/v1/tenants/{tenantId}/branding", TENANT_ALPHA)
                        .header("Authorization", "Bearer " + alphaToken)
                        .header("X-Tenant-Id", TENANT_ALPHA))
                .andExpect(status().isMethodNotAllowed())
                .andExpect(jsonPath("$.code").value("METHOD_NOT_ALLOWED"));

        mockMvc.perform(get("/v1/tenants/{tenantId}/branding", TENANT_ALPHA)
                        .header("Authorization", "Bearer " + alphaToken)
                        .header("X-Tenant-Id", " "))
                .andExpect(status().isBadRequest())
                .andExpect(jsonPath("$.code").value("TENANT_HEADER_BLANK"));

        mockMvc.perform(get("/v1/tenants/{tenantId}/branding", TENANT_ALPHA)
                        .header("Authorization", "Bearer " + alphaToken))
                .andExpect(status().isBadRequest())
                .andExpect(jsonPath("$.code").value("MISSING_HEADER"));

        // Decision cache isolation: Alpha decision ALLOW never leaks into unconsented tenant Gamma.
        String evalPayload = """
                {
                  "driverRef": "drv-shared-001",
                  "hubId": "hubject",
                  "purposeCode": "CHARGING_AUTHORISATION",
                  "requestedDataCategories": ["EMAID_CONTRACT_REF"]
                }
                """;
        mockMvc.perform(post("/v1/decisions/evaluate")
                        .header("Authorization", "Bearer " + alphaToken)
                        .header("X-Tenant-Id", TENANT_ALPHA)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(evalPayload))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.outcome").value("ALLOW"));

        String gammaToken = issueToken("emsp-gamma");
        mockMvc.perform(post("/v1/decisions/evaluate")
                        .header("Authorization", "Bearer " + gammaToken)
                        .header("X-Tenant-Id", "emsp-gamma")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(evalPayload))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.outcome").value("DENY"))
                .andExpect(jsonPath("$.failClosed").value(true));
    }

    @Test
    void invalidBrandingInputFailsClosedWithoutWritingPartialState() throws Exception {
        String invalidColorPayload = """
                {
                  "displayName": "Broken Brand",
                  "primaryColor": "not-a-hex",
                  "accentColor": "#05BFDB",
                  "logoUrl": "https://cdn.alpha-emsp.example/logo.svg",
                  "supportEmail": "privacy@alpha-emsp.example"
                }
                """;
        mockMvc.perform(put("/v1/tenants/{tenantId}/branding", TENANT_ALPHA)
                        .header("Authorization", "Bearer " + alphaToken)
                        .header("X-Tenant-Id", TENANT_ALPHA)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(invalidColorPayload))
                .andExpect(status().isBadRequest())
                .andExpect(jsonPath("$.code").value("INVALID_BRANDING_CONFIG"));

        String unsafeLogoPayload = """
                {
                  "displayName": "Unsafe Brand",
                  "primaryColor": "#0A4D68",
                  "accentColor": "#05BFDB",
                  "logoUrl": "javascript:alert(1)",
                  "supportEmail": "privacy@alpha-emsp.example"
                }
                """;
        mockMvc.perform(put("/v1/tenants/{tenantId}/branding", TENANT_ALPHA)
                        .header("Authorization", "Bearer " + alphaToken)
                        .header("X-Tenant-Id", TENANT_ALPHA)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(unsafeLogoPayload))
                .andExpect(status().isBadRequest())
                .andExpect(jsonPath("$.code").value("INVALID_BRANDING_CONFIG"));

        // Verify no partial branding state was written.
        mockMvc.perform(get("/v1/tenants/{tenantId}/branding", TENANT_ALPHA)
                        .header("Authorization", "Bearer " + alphaToken)
                        .header("X-Tenant-Id", TENANT_ALPHA))
                .andExpect(status().isNotFound())
                .andExpect(jsonPath("$.code").value("TENANT_BRANDING_NOT_FOUND"));
    }

    @Test
    void rerunningBrandingProvisioningIsIdempotent() throws Exception {
        String payload = """
                {
                  "displayName": "Alpha Charge Mobility",
                  "primaryColor": "#0A4D68",
                  "accentColor": "#05BFDB",
                  "logoUrl": "https://cdn.alpha-emsp.example/logo.svg",
                  "supportEmail": "privacy@alpha-emsp.example",
                  "legalNoticeUrl": "https://alpha-emsp.example/kvkk"
                }
                """;

        MvcResult first = mockMvc.perform(put("/v1/tenants/{tenantId}/branding", TENANT_ALPHA)
                        .header("Authorization", "Bearer " + alphaToken)
                        .header("X-Tenant-Id", TENANT_ALPHA)
                        .header("Idempotency-Key", "idem-con20-alpha-01")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(payload))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.version").value(1))
                .andReturn();

        MvcResult second = mockMvc.perform(put("/v1/tenants/{tenantId}/branding", TENANT_ALPHA)
                        .header("Authorization", "Bearer " + alphaToken)
                        .header("X-Tenant-Id", TENANT_ALPHA)
                        .header("Idempotency-Key", "idem-con20-alpha-01")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(payload))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.version").value(1))
                .andReturn();

        assertThat(second.getResponse().getContentAsString())
                .isEqualTo(first.getResponse().getContentAsString());

        // Even without Idempotency-Key, identical payload does not bump version or duplicate state.
        mockMvc.perform(put("/v1/tenants/{tenantId}/branding", TENANT_ALPHA)
                        .header("Authorization", "Bearer " + alphaToken)
                        .header("X-Tenant-Id", TENANT_ALPHA)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(payload))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.version").value(1));

        // Reusing Idempotency-Key with a conflicting payload fails closed with 409.
        String conflictingPayload = """
                {
                  "displayName": "Alpha Charge Mobility Updated",
                  "primaryColor": "#0A4D68",
                  "accentColor": "#05BFDB",
                  "logoUrl": "https://cdn.alpha-emsp.example/logo.svg",
                  "supportEmail": "privacy@alpha-emsp.example",
                  "legalNoticeUrl": "https://alpha-emsp.example/kvkk"
                }
                """;
        mockMvc.perform(put("/v1/tenants/{tenantId}/branding", TENANT_ALPHA)
                        .header("Authorization", "Bearer " + alphaToken)
                        .header("X-Tenant-Id", TENANT_ALPHA)
                        .header("Idempotency-Key", "idem-con20-alpha-01")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(conflictingPayload))
                .andExpect(status().isConflict())
                .andExpect(jsonPath("$.code").value("IDEMPOTENCY_KEY_CONFLICT"));

        // Invalid payload must not poison an Idempotency-Key for a subsequent valid call.
        String invalidPayload = """
                {
                  "displayName": "Bad",
                  "primaryColor": "invalid",
                  "accentColor": "#05BFDB",
                  "logoUrl": "https://cdn.alpha-emsp.example/logo.svg",
                  "supportEmail": "privacy@alpha-emsp.example"
                }
                """;
        mockMvc.perform(put("/v1/tenants/{tenantId}/branding", TENANT_ALPHA)
                        .header("Authorization", "Bearer " + alphaToken)
                        .header("X-Tenant-Id", TENANT_ALPHA)
                        .header("Idempotency-Key", "idem-con93-non-poison")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(invalidPayload))
                .andExpect(status().isBadRequest())
                .andExpect(jsonPath("$.code").value("INVALID_BRANDING_CONFIG"));

        mockMvc.perform(put("/v1/tenants/{tenantId}/branding", TENANT_ALPHA)
                        .header("Authorization", "Bearer " + alphaToken)
                        .header("X-Tenant-Id", TENANT_ALPHA)
                        .header("Idempotency-Key", "idem-con93-non-poison")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(payload))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.version").value(1));
    }

    @Test
    @SuppressWarnings("unchecked")
    void openApiManifestRegressionAndAnonymityEvidenceAreConsistent() throws Exception {
        String openApi = Files.readString(Path.of("openapi/consent-decision-v1.yaml"), StandardCharsets.UTF_8);
        java.util.Map<String, Object> parsed = new org.yaml.snakeyaml.Yaml().load(openApi);
        java.util.Map<String, Object> paths = (java.util.Map<String, Object>) parsed.get("paths");
        assertThat(paths).containsKey("/v1/tenants/{tenantId}/branding");
        assertThat(paths).containsKey("/v1/tenants/{tenantId}/grants");
        java.util.Map<String, Object> brandingPath =
                (java.util.Map<String, Object>) paths.get("/v1/tenants/{tenantId}/branding");
        assertThat((java.util.Map<String, Object>) ((java.util.Map<String, Object>) brandingPath.get("put"))
                .get("responses")).containsKeys("200", "400", "401", "403", "409", "503");
        assertThat((java.util.Map<String, Object>) ((java.util.Map<String, Object>) brandingPath.get("post"))
                .get("responses")).containsKeys("200", "400", "401", "403", "409", "503");
        assertThat((java.util.Map<String, Object>) ((java.util.Map<String, Object>) brandingPath.get("get"))
                .get("responses")).containsKeys("200", "400", "401", "403", "404");
        java.util.Map<String, Object> grantsPath =
                (java.util.Map<String, Object>) paths.get("/v1/tenants/{tenantId}/grants");
        assertThat((java.util.Map<String, Object>) ((java.util.Map<String, Object>) grantsPath.get("get"))
                .get("responses")).containsKeys("200", "400", "401", "403");
        java.util.Map<String, Object> components = (java.util.Map<String, Object>) parsed.get("components");
        java.util.Map<String, Object> schemas = (java.util.Map<String, Object>) components.get("schemas");
        assertThat(schemas).containsKeys(
                "TenantBrandingRequest", "TenantBrandingResponse", "TenantGrantSummary", "TenantGrantsResponse");

        String apiManifest = Files.readString(Path.of("api-manifest.yaml"), StandardCharsets.UTF_8);
        assertThat(apiManifest).contains("- CON-20");
        assertThat(apiManifest).contains("- CON-93");
        assertThat(apiManifest).contains("- CON-94");

        String mvp4Manifest = Files.readString(Path.of("regression/MVP-4.manifest"), StandardCharsets.UTF_8);
        assertThat(mvp4Manifest).contains("CON-20 | features/backlog/con_20.feature");
        assertThat(mvp4Manifest).contains("TenantBrandingStoreTest | PASS");
        assertThat(mvp4Manifest).contains("TenantIsolationAndBrandingAcceptanceTest | PASS");
        assertThat(mvp4Manifest).contains("PostgresTenantBrandingRepositoryTest | PASS");

        String redArtifact = Files.readString(Path.of("artifacts/red-con_20.txt"), StandardCharsets.UTF_8);
        assertThat(redArtifact)
                .doesNotContain("/" + "home/")
                .doesNotContain("/" + "Users/");
        String greenArtifact = Files.readString(Path.of("artifacts/green-con_20.txt"), StandardCharsets.UTF_8);
        assertThat(greenArtifact)
                .doesNotContain("/" + "home/")
                .doesNotContain("/" + "Users/");
    }
}
