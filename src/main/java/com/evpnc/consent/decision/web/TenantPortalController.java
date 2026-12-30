package com.evpnc.consent.decision.web;

import com.evpnc.consent.decision.api.DecisionApiException;
import com.evpnc.consent.decision.api.TenantBrandingController;
import com.evpnc.consent.decision.tenant.TenantBranding;
import com.evpnc.consent.decision.tenant.TenantBrandingStore;
import java.util.Objects;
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
 * Fails closed with 404 when a tenant has not been provisioned, never falling back to another tenant.
 */
@Controller
public class TenantPortalController {

    private static final String CSP_POLICY =
            "default-src 'none'; style-src 'unsafe-inline'; img-src https:; frame-ancestors 'none'";

    private final TenantBrandingStore brandingStore;

    public TenantPortalController(TenantBrandingStore brandingStore) {
        this.brandingStore = Objects.requireNonNull(brandingStore, "brandingStore must not be null");
    }

    @GetMapping(value = "/portal/{tenantId}", produces = MediaType.TEXT_HTML_VALUE)
    @ResponseBody
    public ResponseEntity<String> renderTenantPortal(@PathVariable String tenantId) {
        String normalizedTenant = TenantBrandingStore.normalizeAndValidateTenantId(tenantId);
        TenantBranding branding = brandingStore.findByTenantId(normalizedTenant)
                .orElseThrow(() -> new DecisionApiException(
                        HttpStatus.NOT_FOUND,
                        TenantBrandingController.CODE_TENANT_BRANDING_NOT_FOUND,
                        "Portal branding not configured for tenant: " + normalizedTenant));
        String html = buildPortalHtml(branding);
        return ResponseEntity.ok()
                .cacheControl(CacheControl.noStore())
                .header("Content-Security-Policy", CSP_POLICY)
                .contentType(MediaType.TEXT_HTML)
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

    private static String escapeHtml(String input) {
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
