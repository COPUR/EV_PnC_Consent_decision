package com.evpnc.consent.decision.web;

import com.evpnc.consent.decision.api.DecisionApiException;
import com.evpnc.consent.decision.api.DecisionController;
import com.evpnc.consent.decision.api.TenantBrandingController;
import com.evpnc.consent.decision.tenant.TenantBranding;
import com.evpnc.consent.decision.tenant.TenantBrandingStore;
import io.micrometer.core.instrument.Counter;
import io.micrometer.core.instrument.MeterRegistry;
import io.micrometer.core.instrument.simple.SimpleMeterRegistry;
import java.nio.charset.StandardCharsets;
import java.util.Objects;
import org.springframework.beans.factory.ObjectProvider;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.http.CacheControl;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.stereotype.Controller;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.ResponseBody;

/**
 * Renders the tenant-scoped, per-eMSP branded consent portal view ({@code RC-TEN-002}).
 * Fails closed with 404 when a tenant has not been provisioned or 503 when disabled via feature flag,
 * never falling back to another tenant.
 */
@Controller
public class TenantPortalController {

    public static final String CODE_PORTAL_DISABLED = "TENANT_PORTAL_DISABLED";
    public static final String METRIC_PORTAL_RENDER = "evpnc.tenant.portal.render";
    private static final MediaType TEXT_HTML_UTF8 = new MediaType(MediaType.TEXT_HTML, StandardCharsets.UTF_8);
    private static final String CSP_POLICY = "default-src 'none'; style-src 'unsafe-inline'; img-src https:; "
            + "base-uri 'none'; form-action 'none'; frame-ancestors 'none'";

    private final TenantBrandingStore brandingStore;
    private final boolean portalEnabled;
    private final Counter renderCounter;

    @Autowired
    public TenantPortalController(
            TenantBrandingStore brandingStore,
            @Value("${evpnc.tenant.portal.enabled:true}") boolean portalEnabled,
            ObjectProvider<MeterRegistry> meterRegistryProvider) {
        this(
                brandingStore,
                portalEnabled,
                meterRegistryProvider != null
                        ? meterRegistryProvider.getIfAvailable(SimpleMeterRegistry::new)
                        : new SimpleMeterRegistry());
    }

    public TenantPortalController(
            TenantBrandingStore brandingStore,
            boolean portalEnabled,
            MeterRegistry meterRegistry) {
        this.brandingStore = Objects.requireNonNull(brandingStore, "brandingStore must not be null");
        this.portalEnabled = portalEnabled;
        MeterRegistry registry = meterRegistry != null ? meterRegistry : new SimpleMeterRegistry();
        this.renderCounter = Counter.builder(METRIC_PORTAL_RENDER)
                .description("Tenant-scoped branded consent portal renders")
                .register(registry);
    }

    @GetMapping("/portal/{tenantId}")
    @ResponseBody
    public ResponseEntity<String> renderTenantPortal(@PathVariable String tenantId) {
        if (!portalEnabled) {
            throw new DecisionApiException(
                    HttpStatus.SERVICE_UNAVAILABLE,
                    CODE_PORTAL_DISABLED,
                    "Tenant consent portal is disabled via configuration");
        }
        String normalizedTenant = TenantBrandingStore.normalizeAndValidateTenantId(tenantId);
        TenantBranding branding = brandingStore.findByTenantId(normalizedTenant)
                .orElseThrow(() -> new DecisionApiException(
                        HttpStatus.NOT_FOUND,
                        TenantBrandingController.CODE_TENANT_BRANDING_NOT_FOUND,
                        "Portal branding not configured for tenant: " + normalizedTenant));
        String html = buildPortalHtml(branding);
        renderCounter.increment();
        return ResponseEntity.ok()
                .cacheControl(CacheControl.noStore())
                .header("Content-Security-Policy", CSP_POLICY)
                .header("X-Content-Type-Options", "nosniff")
                .header("Referrer-Policy", "no-referrer")
                .header("X-Frame-Options", "DENY")
                .header(DecisionController.HEADER_TENANT_ID, normalizedTenant)
                .contentType(TEXT_HTML_UTF8)
                .body(html);
    }

    private static String buildPortalHtml(TenantBranding branding) {
        String displayName = escapeHtml(branding.displayName());
        String tenantId = escapeHtml(branding.tenantId());
        String primaryColor = escapeHtml(branding.primaryColor());
        String accentColor = escapeHtml(branding.accentColor());
        String logoUrl = escapeHtml(branding.logoUrl());
        String supportEmail = escapeHtml(branding.supportEmail());
        String legalLink = branding.legalNoticeUrl() == null
                ? ""
                : "<p><a href=\"" + escapeHtml(branding.legalNoticeUrl())
                        + "\" rel=\"noopener noreferrer\">Privacy &amp; KVKK Notice</a></p>";

        return "<!DOCTYPE html>\n"
                + "<html lang=\"en\">\n"
                + "<head>\n"
                + "  <meta charset=\"UTF-8\">\n"
                + "  <title>" + displayName + " — Consent Portal</title>\n"
                + "  <style>:root{--primary:" + primaryColor + ";--accent:" + accentColor
                + ";}body{font-family:sans-serif;margin:2rem;border-top:6px solid var(--primary);}</style>\n"
                + "</head>\n"
                + "<body data-tenant-id=\"" + tenantId + "\">\n"
                + "  <header>\n"
                + "    <img src=\"" + logoUrl + "\" alt=\"" + displayName + " logo\" height=\"40\">\n"
                + "    <h1>" + displayName + "</h1>\n"
                + "  </header>\n"
                + "  <main>\n"
                + "    <p>Isolated EV PnC Consent Portal for tenant <code>" + tenantId + "</code>.</p>\n"
                + "    <p>Support: <a href=\"mailto:" + supportEmail + "\">" + supportEmail + "</a></p>\n"
                + "    " + legalLink + "\n"
                + "  </main>\n"
                + "</body>\n"
                + "</html>\n";
    }

    public static String escapeHtml(String input) {
        if (input == null) {
            return "";
        }
        StringBuilder out = new StringBuilder(input.length());
        for (int i = 0; i < input.length(); i++) {
            char ch = input.charAt(i);
            switch (ch) {
                case '&' -> out.append("&amp;");
                case '<' -> out.append("&lt;");
                case '>' -> out.append("&gt;");
                case '"' -> out.append("&quot;");
                case '\'' -> out.append("&#39;");
                default -> out.append(ch);
            }
        }
        return out.toString();
    }
}
