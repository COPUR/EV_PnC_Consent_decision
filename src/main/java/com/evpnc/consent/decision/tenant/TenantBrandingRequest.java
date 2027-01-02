package com.evpnc.consent.decision.tenant;

/**
 * Inbound REST payload for provisioning or updating per-eMSP tenant branding ({@code RC-TEN-002}).
 */
public record TenantBrandingRequest(
        String displayName,
        String primaryColor,
        String accentColor,
        String logoUrl,
        String supportEmail,
        String legalNoticeUrl) {
}
