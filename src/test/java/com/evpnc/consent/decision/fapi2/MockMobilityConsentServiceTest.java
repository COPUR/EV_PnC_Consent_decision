package com.evpnc.consent.decision.fapi2;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.crypto.ECDSAVerifier;
import com.nimbusds.jose.jwk.ECKey;
import com.nimbusds.jose.jwk.JWKSet;
import com.nimbusds.jwt.JWTClaimsSet;
import com.nimbusds.jwt.SignedJWT;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.time.Clock;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.Base64;
import java.util.List;
import java.util.Map;
import java.util.Set;
import org.junit.jupiter.api.Test;

/**
 * Unit tests for {@link MockMobilityConsentService} covering FAPI 2.0 PAR, mTLS binding,
 * v0.2 roaming scopes, JWKS verification (T-NHS-08), SSF SET emission, fail-closed validation,
 * and idempotency.
 */
class MockMobilityConsentServiceTest {

    private static final String ISSUER = "https://national-consent.local";
    private static final String THUMBPRINT = "a1b2c3d4e5f6g7h8i9j0k1l2m3n4o5p6q7r8s9t0u1v";
    private static final String VERIFIER = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";

    @Test
    void parAndTokenFlowIssuesFapi2AssertionsVerifiableWithPublishedJwks() throws Exception {
        Clock clock = Clock.fixed(Instant.parse("2026-12-30T18:00:00Z"), ZoneOffset.UTC);
        MockMobilityConsentService service = new MockMobilityConsentService(
                true, "local", "http://localhost:18100", 90L, 300L, 100, 100, clock);

        String challenge = sha256Base64Url(VERIFIER);
        MockMobilityConsentService.ParResult par = service.createPushedAuthorizationRequest(
                new MockMobilityConsentService.ParCommand(
                        "emsp-client-01",
                        "https://emsp.example.test/callback",
                        "openid mobility:consent:v0.2 mobility:roaming:authorize",
                        challenge,
                        "S256",
                        "drv_pnc_001",
                        "hubject",
                        "state-123"),
                THUMBPRINT,
                "idem-par-01");

        assertThat(par.requestUri()).startsWith("urn:ietf:params:oauth:request_uri:");
        assertThat(par.expiresIn()).isEqualTo(90L);

        MockMobilityConsentService.TokenAssertionResult token = service.exchangeParForAssertion(
                new MockMobilityConsentService.TokenCommand(
                        "urn:ietf:params:oauth:grant-type:fapi2-par-assertion",
                        par.requestUri(),
                        "emsp-client-01",
                        VERIFIER),
                THUMBPRINT,
                ISSUER,
                "idem-tok-01");

        assertThat(token.tokenType()).isEqualTo("Bearer");
        assertThat(token.scope()).contains("mobility:consent:v0.2", "mobility:roaming:authorize");
        assertThat(token.cnfX5tS256()).isEqualTo(THUMBPRINT);

        JWKSet publishedJwks = JWKSet.parse(service.jwkSetJson());
        assertThat(publishedJwks.getKeys()).hasSize(1);
        ECKey publicEc = (ECKey) publishedJwks.getKeys().get(0);

        SignedJWT assertionJwt = SignedJWT.parse(token.consentAssertion());
        assertThat(assertionJwt.getHeader().getAlgorithm()).isEqualTo(JWSAlgorithm.ES256);
        assertThat(assertionJwt.getHeader().getKeyID()).isEqualTo(publicEc.getKeyID());
        assertThat(assertionJwt.verify(new ECDSAVerifier(publicEc))).isTrue();

        JWTClaimsSet claims = assertionJwt.getJWTClaimsSet();
        assertThat(claims.getIssuer()).isEqualTo(ISSUER);
        assertThat(claims.getSubject()).isEqualTo("drv_pnc_001");
        assertThat(claims.getStringClaim("consent_version")).isEqualTo("v0.2");
        assertThat(claims.getStringClaim("roaming_hub")).isEqualTo("hubject");
        @SuppressWarnings("unchecked")
        Map<String, Object> cnf = (Map<String, Object>) claims.getClaim("cnf");
        assertThat(cnf.get("x5t#S256")).isEqualTo(THUMBPRINT);

        assertThat(service.verifyAssertion(token.consentAssertion(), THUMBPRINT)).isTrue();
        assertThat(service.verifyAssertion(token.consentAssertion(), "wrong-thumbprint")).isFalse();
        assertThat(service.verifyAssertion(token.consentAssertion() + "tamper", THUMBPRINT)).isFalse();
    }

    @Test
    void ssfEventEmissionProducesSignedSetVerifiableWithJwksAndHonorsIdempotency() throws Exception {
        Clock clock = Clock.fixed(Instant.parse("2026-12-30T18:00:00Z"), ZoneOffset.UTC);
        MockMobilityConsentService service = new MockMobilityConsentService(
                true, "local", "http://localhost:18100", 90L, 300L, 100, 100, clock);

        MockMobilityConsentService.SsfEventCommand cmd = new MockMobilityConsentService.SsfEventCommand(
                MockMobilityConsentService.SSF_EVENT_CONSENT_REVOKED,
                "drv_pnc_002",
                "hubject",
                "consent-999",
                "driver_initiated");

        MockMobilityConsentService.SsfEventRecord first = service.emitSsfEvent(cmd, THUMBPRINT, ISSUER, "idem-ssf-1");
        MockMobilityConsentService.SsfEventRecord replay = service.emitSsfEvent(cmd, THUMBPRINT, ISSUER, "idem-ssf-1");

        assertThat(replay.eventId()).isEqualTo(first.eventId());
        assertThat(replay.setJwt()).isEqualTo(first.setJwt());
        assertThat(service.listSsfEvents("drv_pnc_002", null)).hasSize(1);

        JWKSet publishedJwks = JWKSet.parse(service.jwkSetJson());
        ECKey publicEc = (ECKey) publishedJwks.getKeys().get(0);
        SignedJWT setJwt = SignedJWT.parse(first.setJwt());
        assertThat(setJwt.getHeader().getType().toString()).isEqualTo("secevent+jwt");
        assertThat(setJwt.verify(new ECDSAVerifier(publicEc))).isTrue();
        assertThat(setJwt.getJWTClaimsSet().getJSONObjectClaim("events"))
                .containsKey(MockMobilityConsentService.SSF_EVENT_CONSENT_REVOKED);

        MockMobilityConsentService.SsfEventCommand conflict = new MockMobilityConsentService.SsfEventCommand(
                MockMobilityConsentService.SSF_EVENT_CONSENT_GRANTED,
                "drv_pnc_002",
                "hubject",
                "consent-999",
                "different_event");
        assertThatThrownBy(() -> service.emitSsfEvent(conflict, THUMBPRINT, ISSUER, "idem-ssf-1"))
                .isInstanceOf(MockMobilityConsentException.class)
                .extracting("code")
                .isEqualTo("IDEMPOTENCY_KEY_CONFLICT");
    }

    @Test
    void rejectsInvalidInputsMtlsMismatchPkceMismatchReplayAndProductionNonLoopback() {
        Clock clock = Clock.fixed(Instant.parse("2026-12-30T18:00:00Z"), ZoneOffset.UTC);

        assertThatThrownBy(() -> new MockMobilityConsentService(
                true, "production", "https://prod.example.com", 90L, 300L, 100, 100, clock))
                .isInstanceOf(IllegalStateException.class)
                .hasMessageContaining("forbidden");

        MockMobilityConsentService service = new MockMobilityConsentService(
                true, "local", "http://localhost:18100", 90L, 300L, 100, 100, clock);

        String challenge = sha256Base64Url(VERIFIER);
        MockMobilityConsentService.ParCommand validPar = new MockMobilityConsentService.ParCommand(
                "emsp-client-01",
                "https://emsp.example.test/callback",
                "mobility:consent:v0.2 mobility:roaming:authorize",
                challenge,
                "S256",
                "drv_pnc_003",
                "hubject",
                "st-1");

        assertThatThrownBy(() -> service.createPushedAuthorizationRequest(validPar, "", null))
                .isInstanceOf(MockMobilityConsentException.class)
                .extracting("code")
                .isEqualTo("MTLS_CERT_REQUIRED");

        MockMobilityConsentService.ParCommand badPkce = new MockMobilityConsentService.ParCommand(
                "emsp-client-01", "https://emsp.example.test/callback", "mobility:consent:v0.2",
                challenge, "plain", "drv_pnc_003", "hubject", "st-1");
        assertThatThrownBy(() -> service.createPushedAuthorizationRequest(badPkce, THUMBPRINT, null))
                .isInstanceOf(MockMobilityConsentException.class)
                .extracting("code")
                .isEqualTo("INVALID_PKCE_METHOD");

        MockMobilityConsentService.ParCommand badScope = new MockMobilityConsentService.ParCommand(
                "emsp-client-01", "https://emsp.example.test/callback", "unknown:scope",
                challenge, "S256", "drv_pnc_003", "hubject", "st-1");
        assertThatThrownBy(() -> service.createPushedAuthorizationRequest(badScope, THUMBPRINT, null))
                .isInstanceOf(MockMobilityConsentException.class)
                .extracting("code")
                .isEqualTo("INVALID_SCOPE");

        MockMobilityConsentService.ParResult par = service.createPushedAuthorizationRequest(
                validPar, THUMBPRINT, "idem-par-neg");

        MockMobilityConsentService.TokenCommand wrongVerifier = new MockMobilityConsentService.TokenCommand(
                "urn:ietf:params:oauth:grant-type:fapi2-par-assertion",
                par.requestUri(),
                "emsp-client-01",
                "wrong-verifier-value-that-does-not-match");
        assertThatThrownBy(() -> service.exchangeParForAssertion(wrongVerifier, THUMBPRINT, ISSUER, null))
                .isInstanceOf(MockMobilityConsentException.class)
                .extracting("code")
                .isEqualTo("INVALID_PKCE_VERIFIER");

        MockMobilityConsentService.TokenCommand validTok = new MockMobilityConsentService.TokenCommand(
                "urn:ietf:params:oauth:grant-type:fapi2-par-assertion",
                par.requestUri(),
                "emsp-client-01",
                VERIFIER);
        assertThatThrownBy(() -> service.exchangeParForAssertion(validTok, "other-thumbprint", ISSUER, null))
                .isInstanceOf(MockMobilityConsentException.class)
                .extracting("code")
                .isEqualTo("MTLS_BINDING_MISMATCH");

        service.exchangeParForAssertion(validTok, THUMBPRINT, ISSUER, null);
        assertThatThrownBy(() -> service.exchangeParForAssertion(validTok, THUMBPRINT, ISSUER, null))
                .isInstanceOf(MockMobilityConsentException.class)
                .extracting("code")
                .isEqualTo("REQUEST_URI_ALREADY_USED");
    }

    @Test
    void supportedScopesIncludeV02AndRoamingScopes() {
        Set<String> scopes = MockMobilityConsentService.SUPPORTED_SCOPES;
        assertThat(scopes).containsAll(List.of(
                "openid",
                "mobility:consent:v0.2",
                "mobility:roaming:authorize",
                "mobility:roaming:revoke",
                "mobility:roaming:read"));
    }

    private static String sha256Base64Url(String verifier) {
        try {
            byte[] digest = MessageDigest.getInstance("SHA-256")
                    .digest(verifier.getBytes(StandardCharsets.US_ASCII));
            return Base64.getUrlEncoder().withoutPadding().encodeToString(digest);
        } catch (Exception ex) {
            throw new IllegalStateException(ex);
        }
    }
}
