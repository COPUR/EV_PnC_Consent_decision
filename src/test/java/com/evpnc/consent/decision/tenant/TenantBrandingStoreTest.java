package com.evpnc.consent.decision.tenant;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import com.evpnc.consent.decision.api.DecisionApiException;
import com.evpnc.consent.decision.auth.LocalOidcIssuerService;
import java.time.Instant;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc;
import org.springframework.http.MediaType;
import org.springframework.test.web.servlet.MockMvc;

/**
 * Unit and edge-case tests for {@link TenantBrandingStore}, {@link TenantBranding},
 * and tenant portal/API error branches.
 */
@SpringBootTest
@AutoConfigureMockMvc
class TenantBrandingStoreTest {

    @Autowired
    private MockMvc mockMvc;

    @Autowired
    private TenantBrandingStore brandingStore;

    @Autowired
    private LocalOidcIssuerService issuerService;

    @BeforeEach
    void setUp() {
        brandingStore.clear();
    }

    @Test
    void upsertIsIdempotentAndIncrementsVersionOnlyOnChange() {
        Instant t1 = Instant.parse("2026-12-30T10:00:00Z");
        Instant t2 = Instant.parse("2026-12-30T10:05:00Z");
        TenantBrandingRequest initial = new TenantBrandingRequest(
                "Alpha & Co", "#0a4d68", "#05bfdb",
                "https://cdn.alpha.example/logo.png", "ops@alpha.example", null);

        TenantBranding v1 = brandingStore.upsert("EMSP-ALPHA", initial, t1);
        assertThat(v1.tenantId()).isEqualTo("emsp-alpha");
        assertThat(v1.primaryColor()).isEqualTo("#0A4D68");
        assertThat(v1.version()).isEqualTo(1L);
        assertThat(brandingStore.count()).isEqualTo(1);

        // Identical upsert does not bump version or duplicate entry.
        TenantBranding same = brandingStore.upsert("emsp-alpha", initial, t2);
        assertThat(same).isEqualTo(v1);
        assertThat(brandingStore.count()).isEqualTo(1);

        // Updated attribute bumps version.
        TenantBrandingRequest updated = new TenantBrandingRequest(
                "Alpha Mobility", "#0A4D68", "#05BFDB",
                "https://cdn.alpha.example/logo.png", "ops@alpha.example",
                "https://alpha.example/privacy");
        TenantBranding v2 = brandingStore.upsert("emsp-alpha", updated, t2);
        assertThat(v2.version()).isEqualTo(2L);
        assertThat(v2.displayName()).isEqualTo("Alpha Mobility");
        assertThat(v2.legalNoticeUrl()).isEqualTo("https://alpha.example/privacy");
        assertThat(brandingStore.count()).isEqualTo(1);
    }

    @Test
    void rejectsInvalidInputsFailClosed() {
        Instant now = Instant.parse("2026-12-30T10:00:00Z");

        assertThatThrownBy(() -> brandingStore.upsert("", null, now))
                .isInstanceOf(DecisionApiException.class)
                .hasMessageContaining("blank");
        assertThatThrownBy(() -> brandingStore.upsert("BAD_TENANT!", null, now))
                .isInstanceOf(DecisionApiException.class)
                .hasMessageContaining("tenantId");
        assertThatThrownBy(() -> brandingStore.upsert("emsp-alpha", null, now))
                .isInstanceOf(DecisionApiException.class)
                .hasMessageContaining("payload");
        assertThatThrownBy(() -> brandingStore.upsert("emsp-alpha",
                new TenantBrandingRequest(" ", "#0A4D68", "#05BFDB",
                        "https://a.example/l.png", "a@a.example", null), now))
                .isInstanceOf(DecisionApiException.class);
        assertThatThrownBy(() -> brandingStore.upsert("emsp-alpha",
                new TenantBrandingRequest("a".repeat(121), "#0A4D68", "#05BFDB",
                        "https://a.example/l.png", "a@a.example", null), now))
                .isInstanceOf(DecisionApiException.class);
        assertThatThrownBy(() -> brandingStore.upsert("emsp-alpha",
                new TenantBrandingRequest("<script>alert(1)</script>", "#0A4D68", "#05BFDB",
                        "https://a.example/l.png", "a@a.example", null), now))
                .isInstanceOf(DecisionApiException.class);
        assertThatThrownBy(() -> brandingStore.upsert("emsp-alpha",
                new TenantBrandingRequest("Alpha", "#0A4D68", "#05BFDB",
                        "http://insecure.example/l.png", "a@a.example", null), now))
                .isInstanceOf(DecisionApiException.class);
        assertThatThrownBy(() -> brandingStore.upsert("emsp-alpha",
                new TenantBrandingRequest("Alpha", "#0A4D68", "#05BFDB",
                        "https://a.example/l.png", "not-an-email", null), now))
                .isInstanceOf(DecisionApiException.class);
        assertThatThrownBy(() -> brandingStore.upsert("emsp-alpha",
                new TenantBrandingRequest("Alpha", "#0A4D68", "#05BFDB",
                        "https://a.example/l.png", "a@a.example", "not a uri ://"), now))
                .isInstanceOf(DecisionApiException.class);
        assertThatThrownBy(() -> brandingStore.upsert("emsp-alpha",
                new TenantBrandingRequest("Alpha", "#0A4D68", "#05BFDB",
                        "https://user:pass@cdn.alpha.example/logo.png", "a@a.example", null), now))
                .isInstanceOf(DecisionApiException.class);
        assertThatThrownBy(() -> brandingStore.upsert("emsp-alpha",
                new TenantBrandingRequest("Alpha\r\nHeader", "#0A4D68", "#05BFDB",
                        "https://cdn.alpha.example/logo.png", "a@a.example", null), now))
                .isInstanceOf(DecisionApiException.class);
        assertThatThrownBy(() -> brandingStore.upsert("emsp-alpha",
                new TenantBrandingRequest("Alpha", "#0A4D68", "#05BFDB",
                        "https://cdn.alpha.example/" + "a".repeat(500), "a@a.example", null), now))
                .isInstanceOf(DecisionApiException.class);
        assertThatThrownBy(() -> brandingStore.upsert("emsp-alpha",
                new TenantBrandingRequest("Alpha", "#0A4D68", "#05BFDB",
                        "https://cdn.alpha.example/logo.png", "ops@..example.com", null), now))
                .isInstanceOf(DecisionApiException.class);

        // CON-94: reject loopback, link-local metadata, wildcard, single-label internal hosts, and malformed emails.
        for (String unsafeUrl : java.util.List.of(
                "https://localhost/logo.svg",
                "https://sub.localhost/logo.svg",
                "https://127.0.0.1/logo.svg",
                "https://[::1]/logo.svg",
                "https://0.0.0.0/logo.svg",
                "https://169.254.169.254/latest/meta-data",
                "https://postgres/logo.svg",
                "https://cdn.alpha.example/logo\\evil.svg")) {
            assertThatThrownBy(() -> brandingStore.upsert("emsp-alpha",
                    new TenantBrandingRequest("Alpha", "#0A4D68", "#05BFDB",
                            unsafeUrl, "a@a.example", null), now))
                    .as("Expected rejection for unsafe URL: %s", unsafeUrl)
                    .isInstanceOf(DecisionApiException.class);
        }
        for (String badEmail : java.util.List.of(
                ".ops@alpha.example",
                "ops.@alpha.example",
                "ops@-alpha.example",
                "ops@alpha-.example")) {
            assertThatThrownBy(() -> brandingStore.upsert("emsp-alpha",
                    new TenantBrandingRequest("Alpha", "#0A4D68", "#05BFDB",
                            "https://cdn.alpha.example/logo.png", badEmail, null), now))
                    .as("Expected rejection for malformed email: %s", badEmail)
                    .isInstanceOf(DecisionApiException.class);
        }

        assertThat(brandingStore.count()).isZero();
        assertThat(brandingStore.findByTenantId(" ")).isEmpty();
        assertThat(brandingStore.findByTenantId("BAD_TENANT!")).isEmpty();
    }

    @Test
    void postBrandingAndPortalNotFoundAndGetBrandingWork() throws Exception {
        String token = issuerService.authenticateAndIssue(
                        "operator", "local-dev-operator-pass", "emsp-delta", "http://localhost")
                .orElseThrow()
                .accessToken();

        // Unprovisioned portal fails closed with 404 even when browser sends Accept: text/html.
        mockMvc.perform(get("/portal/{tenantId}", "emsp-delta")
                        .header("Accept", "text/html"))
                .andExpect(status().isNotFound())
                .andExpect(jsonPath("$.code").value("TENANT_BRANDING_NOT_FOUND"));

        // Invalid portal tenantId fails closed with 400 INVALID_TENANT_ID.
        mockMvc.perform(get("/portal/{tenantId}", "BAD_TENANT!"))
                .andExpect(status().isBadRequest())
                .andExpect(jsonPath("$.code").value("INVALID_TENANT_ID"));

        String payload = """
                {
                  "displayName": "Delta & 'Volt' \\"EV\\"",
                  "primaryColor": "#112233",
                  "accentColor": "#445566",
                  "logoUrl": "https://cdn.delta.example/logo.svg",
                  "supportEmail": "help@delta.example"
                }
                """;
        mockMvc.perform(post("/v1/tenants/{tenantId}/branding", "emsp-delta")
                        .header("Authorization", "Bearer " + token)
                        .header("X-Tenant-Id", "emsp-delta")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(payload))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.tenantId").value("emsp-delta"));

        mockMvc.perform(get("/v1/tenants/{tenantId}/branding", "emsp-delta")
                        .header("Authorization", "Bearer " + token)
                        .header("X-Tenant-Id", "emsp-delta"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.primaryColor").value("#112233"));

        var portalRes = mockMvc.perform(get("/portal/{tenantId}", "emsp-delta"))
                .andExpect(status().isOk())
                .andReturn()
                .getResponse();
        assertThat(portalRes.getContentType()).contains("text/html").containsIgnoringCase("UTF-8");
        assertThat(portalRes.getHeader("Content-Security-Policy"))
                .contains("base-uri 'none'")
                .contains("form-action 'none'");
        String html = portalRes.getContentAsString();
        assertThat(html).contains("Delta &amp; &#39;Volt&#39; &quot;EV&quot;");
    }
}
