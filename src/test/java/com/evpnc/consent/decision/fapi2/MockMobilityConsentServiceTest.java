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
import java.util.concurrent.atomic.AtomicReference;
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

    @Test
    void boundedParStoreEvictsOnlyOldestEntryWithoutWipingActiveEntries() {
        Clock clock = Clock.fixed(Instant.parse("2026-12-30T18:00:00Z"), ZoneOffset.UTC);
        // min maxParEntries is 10
        MockMobilityConsentService service = new MockMobilityConsentService(
                true, "local", "http://localhost:18100", 90L, 300L, 10, 10, clock);
        String challenge = sha256Base64Url(VERIFIER);

        MockMobilityConsentService.ParResult first = null;
        MockMobilityConsentService.ParResult lastActive = null;
        for (int i = 0; i < 11; i++) {
            MockMobilityConsentService.ParResult created = service.createPushedAuthorizationRequest(
                    new MockMobilityConsentService.ParCommand(
                            "emsp-client-01",
                            "https://emsp.example.test/callback",
                            "mobility:consent:v0.2",
                            challenge,
                            "S256",
                            "drv_pnc_" + String.format("%03d", i),
                            "hubject",
                            "st-" + i),
                    THUMBPRINT,
                    null);
            if (i == 0) {
                first = created;
            }
            if (i == 9) {
                lastActive = created;
            }
        }

        // Oldest entry (index 0) was evicted on the 11th insert, while active entry (index 9) remains valid.
        String evictedUri = first.requestUri();
        assertThatThrownBy(() -> service.exchangeParForAssertion(
                new MockMobilityConsentService.TokenCommand(
                        MockMobilityConsentService.GRANT_TYPE_PAR_ASSERTION,
                        evictedUri, "emsp-client-01", VERIFIER),
                THUMBPRINT, ISSUER, null))
                .isInstanceOf(MockMobilityConsentException.class)
                .extracting("code")
                .isEqualTo("INVALID_GRANT");

        MockMobilityConsentService.TokenAssertionResult exchanged = service.exchangeParForAssertion(
                new MockMobilityConsentService.TokenCommand(
                        MockMobilityConsentService.GRANT_TYPE_PAR_ASSERTION,
                        lastActive.requestUri(), "emsp-client-01", VERIFIER),
                THUMBPRINT, ISSUER, null);
        assertThat(exchanged.consentVersion()).isEqualTo("v0.2");
    }

    @Test
    void lengthPrefixedIdempotencyPreventsDelimiterCollisionAndTracksStateAndBoundsCache() {
        AtomicReference<Instant> nowRef = new AtomicReference<>(Instant.parse("2026-12-30T18:00:00Z"));
        Clock mutableClock = new Clock() {
            @Override
            public ZoneOffset getZone() {
                return ZoneOffset.UTC;
            }

            @Override
            public Clock withZone(java.time.ZoneId zone) {
                return this;
            }

            @Override
            public Instant instant() {
                return nowRef.get();
            }
        };
        MockMobilityConsentService service = new MockMobilityConsentService(
                true, "local", "http://localhost:18100", 90L, 300L, 10, 10, mutableClock);
        String challenge = sha256Base64Url(VERIFIER);

        // Same PAR Idempotency-Key with a different state must fail closed with 409 IDEMPOTENCY_KEY_CONFLICT.
        service.createPushedAuthorizationRequest(
                new MockMobilityConsentService.ParCommand(
                        "emsp-client-01", "https://emsp.example.test/cb", "mobility:consent:v0.2",
                        challenge, "S256", "drv_pnc_state", "hubject", "state-A"),
                THUMBPRINT, "idem-state-1");
        assertThatThrownBy(() -> service.createPushedAuthorizationRequest(
                new MockMobilityConsentService.ParCommand(
                        "emsp-client-01", "https://emsp.example.test/cb", "mobility:consent:v0.2",
                        challenge, "S256", "drv_pnc_state", "hubject", "state-B"),
                THUMBPRINT, "idem-state-1"))
                .isInstanceOf(MockMobilityConsentException.class)
                .extracting("code")
                .isEqualTo("IDEMPOTENCY_KEY_CONFLICT");

        // Pipe-delimiter collision across hub_id / consent_id / reason must NOT collide on SSF idempotency.
        service.emitSsfEvent(
                new MockMobilityConsentService.SsfEventCommand(
                        MockMobilityConsentService.SSF_EVENT_CONSENT_REVOKED,
                        "drv_pnc_pipe", "hub|a", "c1", "r"),
                THUMBPRINT, ISSUER, "idem-ssf-pipe");
        assertThatThrownBy(() -> service.emitSsfEvent(
                new MockMobilityConsentService.SsfEventCommand(
                        MockMobilityConsentService.SSF_EVENT_CONSENT_REVOKED,
                        "drv_pnc_pipe", "hub", "a|c1", "r"),
                THUMBPRINT, ISSUER, "idem-ssf-pipe"))
                .isInstanceOf(MockMobilityConsentException.class)
                .extracting("code")
                .isEqualTo("IDEMPOTENCY_KEY_CONFLICT");

        // Idempotency cache evicts expired entries after TTL so stale keys do not leak memory forever.
        nowRef.set(nowRef.get().plusSeconds(1000L));
        MockMobilityConsentService.SsfEventRecord afterTtl = service.emitSsfEvent(
                new MockMobilityConsentService.SsfEventCommand(
                        MockMobilityConsentService.SSF_EVENT_CONSENT_GRANTED,
                        "drv_pnc_pipe", "hubject", "c-new", "renewed"),
                THUMBPRINT, ISSUER, "idem-ssf-pipe");
        assertThat(afterTtl.eventType()).isEqualTo(MockMobilityConsentService.SSF_EVENT_CONSENT_GRANTED);
    }

    @Test
    void enforcesStrictPkceMtlsRedirectUriKvkkPiiProdAliasExactExpiryAndJwksHygiene() {
        AtomicReference<Instant> nowRef = new AtomicReference<>(Instant.parse("2026-12-30T18:00:00Z"));
        Clock mutableClock = new Clock() {
            @Override
            public ZoneOffset getZone() {
                return ZoneOffset.UTC;
            }

            @Override
            public Clock withZone(java.time.ZoneId zone) {
                return this;
            }

            @Override
            public Instant instant() {
                return nowRef.get();
            }
        };

        // Production alias ("prod" and padded " production ") forbidden on non-loopback origin.
        assertThatThrownBy(() -> new MockMobilityConsentService(
                true, "prod", "https://prod.example.com", 90L, 300L, 100, 100, mutableClock))
                .isInstanceOf(IllegalStateException.class)
                .hasMessageContaining("forbidden");
        assertThatThrownBy(() -> new MockMobilityConsentService(
                true, " production ", "", 90L, 300L, 100, 100, mutableClock))
                .isInstanceOf(IllegalStateException.class)
                .hasMessageContaining("forbidden");

        MockMobilityConsentService service = new MockMobilityConsentService(
                true, "local", "http://localhost:18100", 90L, 300L, 100, 100, mutableClock);
        String challenge = sha256Base64Url(VERIFIER);

        // JWKS must never expose private EC coordinate "d".
        assertThat(service.jwkSetJson().toString()).doesNotContain("\"d\"");
        @SuppressWarnings("unchecked")
        List<Map<String, Object>> jwksKeys = (List<Map<String, Object>>) service.jwkSetJson().get("keys");
        assertThat(jwksKeys).hasSize(1);
        assertThat(jwksKeys.get(0)).doesNotContainKey("d");

        // Malformed mTLS thumbprint rejected fail-closed.
        MockMobilityConsentService.ParCommand validPar = new MockMobilityConsentService.ParCommand(
                "emsp-client-01", "https://emsp.example.test/cb", "mobility:consent:v0.2",
                challenge, "S256", "drv_pnc_010", "hubject", "st-1");
        assertThatThrownBy(() -> service.createPushedAuthorizationRequest(validPar, "bad thumb<script>", null))
                .isInstanceOf(MockMobilityConsentException.class)
                .extracting("code")
                .isEqualTo("INVALID_MTLS_THUMBPRINT");

        // Malformed PKCE code_challenge (not 43-char base64url SHA-256) rejected fail-closed.
        MockMobilityConsentService.ParCommand badChallenge = new MockMobilityConsentService.ParCommand(
                "emsp-client-01", "https://emsp.example.test/cb", "mobility:consent:v0.2",
                "short-challenge", "S256", "drv_pnc_010", "hubject", "st-1");
        assertThatThrownBy(() -> service.createPushedAuthorizationRequest(badChallenge, THUMBPRINT, null))
                .isInstanceOf(MockMobilityConsentException.class)
                .extracting("code")
                .isEqualTo("INVALID_PKCE");

        // Redirect URIs with fragment, userinfo, missing host, or non-loopback http rejected fail-closed.
        for (String badRedirect : List.of(
                "https://emsp.example.test/cb#frag",
                "https://user:pass@emsp.example.test/cb",
                "https:///no-host",
                "http://emsp.example.test/cb",
                "https://emsp.example.test/cb\\evil")) {
            MockMobilityConsentService.ParCommand badUriPar = new MockMobilityConsentService.ParCommand(
                    "emsp-client-01", badRedirect, "mobility:consent:v0.2",
                    challenge, "S256", "drv_pnc_010", "hubject", "st-1");
            assertThatThrownBy(() -> service.createPushedAuthorizationRequest(badUriPar, THUMBPRINT, null))
                    .isInstanceOf(MockMobilityConsentException.class)
                    .extracting("code")
                    .isEqualTo("INVALID_REDIRECT_URI");
        }

        // KVKK / ADR-0013 pseudonymous driver_ref guard rejects emails and 11-digit TCKN.
        for (String piiDriver : List.of("alice@example.com", "12345678901", "drv with spaces")) {
            MockMobilityConsentService.ParCommand piiPar = new MockMobilityConsentService.ParCommand(
                    "emsp-client-01", "https://emsp.example.test/cb", "mobility:consent:v0.2",
                    challenge, "S256", piiDriver, "hubject", "st-1");
            assertThatThrownBy(() -> service.createPushedAuthorizationRequest(piiPar, THUMBPRINT, null))
                    .isInstanceOf(MockMobilityConsentException.class)
                    .extracting("code")
                    .isEqualTo("INVALID_SUBJECT");
        }

        // Exact expiry instant (now == expiresAt) fails closed with REQUEST_URI_EXPIRED.
        MockMobilityConsentService.ParResult par = service.createPushedAuthorizationRequest(
                validPar, THUMBPRINT, null);
        nowRef.set(nowRef.get().plusSeconds(90L));
        assertThatThrownBy(() -> service.exchangeParForAssertion(
                new MockMobilityConsentService.TokenCommand(
                        MockMobilityConsentService.GRANT_TYPE_PAR_ASSERTION,
                        par.requestUri(), "emsp-client-01", VERIFIER),
                THUMBPRINT, ISSUER, null))
                .isInstanceOf(MockMobilityConsentException.class)
                .extracting("code")
                .isEqualTo("REQUEST_URI_EXPIRED");

        // Disabled service rejects PAR, token, and SSF operations with MOCK_SERVICE_DISABLED.
        MockMobilityConsentService disabled = new MockMobilityConsentService(
                false, "production", "https://prod.example.com", 90L, 300L, 100, 100, mutableClock);
        assertThat(disabled.isEnabled()).isFalse();
        assertThatThrownBy(() -> disabled.createPushedAuthorizationRequest(validPar, THUMBPRINT, null))
                .isInstanceOf(MockMobilityConsentException.class)
                .extracting("code")
                .isEqualTo("MOCK_SERVICE_DISABLED");

        // Verify SSF SET verification, assertion/SET typ isolation, token idempotency conflict, and null payloads.
        MockMobilityConsentService.SsfEventRecord setRec = service.emitSsfEvent(
                new MockMobilityConsentService.SsfEventCommand(
                        MockMobilityConsentService.SSF_EVENT_ROAMING_SCOPE_UPDATED,
                        "drv_pnc_011", "hubject", "c-011", ""),
                THUMBPRINT, ISSUER, "idem-ssf-verify");
        assertThat(service.verifySsfEvent(setRec.setJwt(), THUMBPRINT)).isTrue();
        assertThat(service.verifySsfEvent(setRec.setJwt(), null)).isTrue();
        assertThat(service.verifySsfEvent(setRec.setJwt(), "wrong-thumbprint-value")).isFalse();
        assertThat(service.verifySsfEvent(setRec.setJwt() + "x", THUMBPRINT)).isFalse();
        assertThat(service.verifySsfEvent("", THUMBPRINT)).isFalse();
        assertThat(service.verifyAssertion(setRec.setJwt(), THUMBPRINT)).isFalse();
        assertThat(service.verifyAssertion("", THUMBPRINT)).isFalse();

        // Loopback HTTP redirect_uri allowed; null commands and unsupported grant/event fail closed.
        MockMobilityConsentService.ParResult loopbackPar = service.createPushedAuthorizationRequest(
                new MockMobilityConsentService.ParCommand(
                        "emsp-client-01", "http://localhost:18100/cb", "openid mobility:consent:v0.2",
                        challenge, "S256", "drv_pnc_012", "hubject", null),
                THUMBPRINT, null);
        MockMobilityConsentService.TokenCommand authCodeTok = new MockMobilityConsentService.TokenCommand(
                MockMobilityConsentService.GRANT_TYPE_AUTH_CODE,
                loopbackPar.requestUri(), "emsp-client-01", VERIFIER);
        MockMobilityConsentService.TokenAssertionResult tok = service.exchangeParForAssertion(
                authCodeTok, THUMBPRINT, ISSUER, "idem-tok-check");
        assertThat(service.verifySsfEvent(tok.consentAssertion(), THUMBPRINT)).isFalse();
        assertThat(service.verifyAssertion(tok.accessToken(), THUMBPRINT)).isTrue();
        assertThat(service.exchangeParForAssertion(authCodeTok, THUMBPRINT, ISSUER, "idem-tok-check")
                .consentAssertion()).isEqualTo(tok.consentAssertion());
        assertThatThrownBy(() -> service.exchangeParForAssertion(
                new MockMobilityConsentService.TokenCommand(
                        MockMobilityConsentService.GRANT_TYPE_PAR_ASSERTION,
                        loopbackPar.requestUri(), "emsp-client-01", VERIFIER),
                THUMBPRINT, ISSUER, "idem-tok-check"))
                .isInstanceOf(MockMobilityConsentException.class)
                .extracting("code")
                .isEqualTo("IDEMPOTENCY_KEY_CONFLICT");

        // Expired assertion fails verification after clock skew window.
        nowRef.set(nowRef.get().plusSeconds(400L));
        assertThat(service.verifyAssertion(tok.consentAssertion(), THUMBPRINT)).isFalse();

        assertThatThrownBy(() -> service.createPushedAuthorizationRequest(null, THUMBPRINT, null))
                .isInstanceOf(MockMobilityConsentException.class)
                .extracting("code")
                .isEqualTo("INVALID_REQUEST");
        assertThatThrownBy(() -> service.exchangeParForAssertion(null, THUMBPRINT, ISSUER, null))
                .isInstanceOf(MockMobilityConsentException.class)
                .extracting("code")
                .isEqualTo("INVALID_REQUEST");
        assertThatThrownBy(() -> service.exchangeParForAssertion(
                new MockMobilityConsentService.TokenCommand("client_credentials", "u", "c", VERIFIER),
                THUMBPRINT, ISSUER, null))
                .isInstanceOf(MockMobilityConsentException.class)
                .extracting("code")
                .isEqualTo("UNSUPPORTED_GRANT_TYPE");
        assertThatThrownBy(() -> service.emitSsfEvent(null, THUMBPRINT, ISSUER, null))
                .isInstanceOf(MockMobilityConsentException.class)
                .extracting("code")
                .isEqualTo("INVALID_SSF_EVENT");
        assertThatThrownBy(() -> service.emitSsfEvent(
                new MockMobilityConsentService.SsfEventCommand("https://bad.example/ev", "drv_pnc_012", "h", "c", ""),
                THUMBPRINT, ISSUER, null))
                .isInstanceOf(MockMobilityConsentException.class)
                .extracting("code")
                .isEqualTo("UNSUPPORTED_SSF_EVENT");
        assertThatThrownBy(() -> service.createPushedAuthorizationRequest(
                new MockMobilityConsentService.ParCommand(
                        "emsp-client-01", "https://emsp.example.test/cb", "openid",
                        challenge, "S256", "drv_pnc_012", "hubject", null),
                THUMBPRINT, null))
                .isInstanceOf(MockMobilityConsentException.class)
                .extracting("code")
                .isEqualTo("INVALID_SCOPE");
    }

    @Test
    void parAndTokenIdempotencyExpireAtActualObjectTtlAndBindIssuer() {
        AtomicReference<Instant> nowRef = new AtomicReference<>(Instant.parse("2026-12-30T18:00:00Z"));
        Clock mutableClock = new Clock() {
            @Override
            public ZoneOffset getZone() {
                return ZoneOffset.UTC;
            }

            @Override
            public Clock withZone(java.time.ZoneId zone) {
                return this;
            }

            @Override
            public Instant instant() {
                return nowRef.get();
            }
        };

        // PAR TTL (90s) < assertion TTL (300s): replaying PAR after 90s must NOT return an expired request_uri.
        MockMobilityConsentService parTtlSvc = new MockMobilityConsentService(
                true, "local", "http://localhost:18100", 90L, 300L, 10, 10, mutableClock);
        String challenge = sha256Base64Url(VERIFIER);
        MockMobilityConsentService.ParCommand parCmd = new MockMobilityConsentService.ParCommand(
                "emsp-client-01", "https://emsp.example.test/cb", "mobility:consent:v0.2",
                challenge, "S256", "drv_pnc_ttl1", "hubject", "st-ttl");

        MockMobilityConsentService.ParResult firstPar = parTtlSvc.createPushedAuthorizationRequest(
                parCmd, THUMBPRINT, "idem-par-ttl");
        nowRef.set(nowRef.get().plusSeconds(90L));
        MockMobilityConsentService.ParResult refreshedPar = parTtlSvc.createPushedAuthorizationRequest(
                parCmd, THUMBPRINT, "idem-par-ttl");
        assertThat(refreshedPar.requestUri()).isNotEqualTo(firstPar.requestUri());

        // Token issuer is validated before idempotency replay and included in fingerprint.
        MockMobilityConsentService.TokenCommand tokCmd = new MockMobilityConsentService.TokenCommand(
                MockMobilityConsentService.GRANT_TYPE_PAR_ASSERTION,
                refreshedPar.requestUri(), "emsp-client-01", VERIFIER);
        MockMobilityConsentService.TokenAssertionResult tok = parTtlSvc.exchangeParForAssertion(
                tokCmd, THUMBPRINT, ISSUER, "idem-tok-iss");
        assertThat(tok.consentVersion()).isEqualTo("v0.2");
        assertThatThrownBy(() -> parTtlSvc.exchangeParForAssertion(tokCmd, THUMBPRINT, " ", "idem-tok-iss"))
                .isInstanceOf(MockMobilityConsentException.class)
                .extracting("code")
                .isEqualTo("INVALID_ISSUER");
        assertThatThrownBy(() -> parTtlSvc.exchangeParForAssertion(
                tokCmd, THUMBPRINT, "https://other-issuer.local", "idem-tok-iss"))
                .isInstanceOf(MockMobilityConsentException.class)
                .extracting("code")
                .isEqualTo("IDEMPOTENCY_KEY_CONFLICT");

        // Token TTL (60s) < PAR TTL (300s): replaying token after 60s must NOT return an expired JWT.
        MockMobilityConsentService tokTtlSvc = new MockMobilityConsentService(
                true, "local", "http://localhost:18100", 300L, 60L, 10, 10, mutableClock);
        MockMobilityConsentService.ParResult longPar = tokTtlSvc.createPushedAuthorizationRequest(
                parCmd, THUMBPRINT, null);
        MockMobilityConsentService.TokenCommand longParTok = new MockMobilityConsentService.TokenCommand(
                MockMobilityConsentService.GRANT_TYPE_PAR_ASSERTION,
                longPar.requestUri(), "emsp-client-01", VERIFIER);
        tokTtlSvc.exchangeParForAssertion(longParTok, THUMBPRINT, ISSUER, "idem-tok-ttl");
        nowRef.set(nowRef.get().plusSeconds(60L));
        assertThatThrownBy(() -> tokTtlSvc.exchangeParForAssertion(
                longParTok, THUMBPRINT, ISSUER, "idem-tok-ttl"))
                .isInstanceOf(MockMobilityConsentException.class)
                .extracting("code")
                .isEqualTo("REQUEST_URI_ALREADY_USED");

        // SSF issuer is validated before idempotency replay and included in fingerprint.
        MockMobilityConsentService.SsfEventCommand ssfCmd = new MockMobilityConsentService.SsfEventCommand(
                MockMobilityConsentService.SSF_EVENT_CONSENT_GRANTED,
                "drv_pnc_ttl1", "hubject", "c-ttl-1", "ok");
        parTtlSvc.emitSsfEvent(ssfCmd, THUMBPRINT, ISSUER, "idem-ssf-iss");
        assertThatThrownBy(() -> parTtlSvc.emitSsfEvent(ssfCmd, THUMBPRINT, "", "idem-ssf-iss"))
                .isInstanceOf(MockMobilityConsentException.class)
                .extracting("code")
                .isEqualTo("INVALID_ISSUER");
        assertThatThrownBy(() -> parTtlSvc.emitSsfEvent(
                ssfCmd, THUMBPRINT, "https://other-issuer.local", "idem-ssf-iss"))
                .isInstanceOf(MockMobilityConsentException.class)
                .extracting("code")
                .isEqualTo("IDEMPOTENCY_KEY_CONFLICT");
    }

    @Test
    void enforcesInputBoundsControlCharGuardsPortRangeSsfRingBufferAndStrictVerification() {
        AtomicReference<Instant> nowRef = new AtomicReference<>(Instant.parse("2026-12-30T18:00:00Z"));
        Clock mutableClock = new Clock() {
            @Override
            public ZoneOffset getZone() {
                return ZoneOffset.UTC;
            }

            @Override
            public Clock withZone(java.time.ZoneId zone) {
                return this;
            }

            @Override
            public Instant instant() {
                return nowRef.get();
            }
        };
        MockMobilityConsentService service = new MockMobilityConsentService(
                true, "local", "http://localhost:18100", 90L, 300L, 10, 10, mutableClock);
        String challenge = sha256Base64Url(VERIFIER);

        // Oversized or control-character fields fail closed.
        String over128 = "a".repeat(129);
        assertThatThrownBy(() -> service.createPushedAuthorizationRequest(
                new MockMobilityConsentService.ParCommand(
                        over128, "https://emsp.example.test/cb", "mobility:consent:v0.2",
                        challenge, "S256", "drv_pnc_b1", "hubject", "st"),
                THUMBPRINT, null))
                .isInstanceOf(MockMobilityConsentException.class)
                .extracting("code")
                .isEqualTo("INVALID_CLIENT");

        assertThatThrownBy(() -> service.createPushedAuthorizationRequest(
                new MockMobilityConsentService.ParCommand(
                        "emsp-01\r\nInjected", "https://emsp.example.test/cb", "mobility:consent:v0.2",
                        challenge, "S256", "drv_pnc_b1", "hubject", "st"),
                THUMBPRINT, null))
                .isInstanceOf(MockMobilityConsentException.class)
                .extracting("code")
                .isEqualTo("INVALID_CLIENT");

        assertThatThrownBy(() -> service.createPushedAuthorizationRequest(
                new MockMobilityConsentService.ParCommand(
                        "emsp-01", "https://emsp.example.test/cb", "mobility:consent:v0.2",
                        challenge, "S256", "drv_pnc_b1", "hubject", "s".repeat(257)),
                THUMBPRINT, null))
                .isInstanceOf(MockMobilityConsentException.class)
                .extracting("code")
                .isEqualTo("INVALID_REQUEST");

        assertThatThrownBy(() -> service.createPushedAuthorizationRequest(
                new MockMobilityConsentService.ParCommand(
                        "emsp-01", "https://emsp.example.test/cb", "mobility:consent:v0.2",
                        challenge, "S256", "drv_pnc_b1", "hubject", "st"),
                THUMBPRINT, "k".repeat(129)))
                .isInstanceOf(MockMobilityConsentException.class)
                .extracting("code")
                .isEqualTo("INVALID_IDEMPOTENCY_KEY");

        assertThatThrownBy(() -> service.createPushedAuthorizationRequest(
                new MockMobilityConsentService.ParCommand(
                        "emsp-01", "https://emsp.example.test:70000/cb", "mobility:consent:v0.2",
                        challenge, "S256", "drv_pnc_b1", "hubject", "st"),
                THUMBPRINT, null))
                .isInstanceOf(MockMobilityConsentException.class)
                .extracting("code")
                .isEqualTo("INVALID_REDIRECT_URI");

        assertThatThrownBy(() -> service.emitSsfEvent(
                new MockMobilityConsentService.SsfEventCommand(
                        MockMobilityConsentService.SSF_EVENT_CONSENT_REVOKED,
                        "drv_pnc_b1", "hubject", "c-1", "r".repeat(513)),
                THUMBPRINT, ISSUER, null))
                .isInstanceOf(MockMobilityConsentException.class)
                .extracting("code")
                .isEqualTo("INVALID_SSF_EVENT");

        // Client mismatch fails closed with CLIENT_MISMATCH; padded thumbprint trims cleanly in verification.
        MockMobilityConsentService.ParResult par = service.createPushedAuthorizationRequest(
                new MockMobilityConsentService.ParCommand(
                        "emsp-01", "https://emsp.example.test/cb", "mobility:consent:v0.2",
                        challenge, "S256", "drv_pnc_b2", "hubject", "st"),
                THUMBPRINT, null);
        assertThatThrownBy(() -> service.exchangeParForAssertion(
                new MockMobilityConsentService.TokenCommand(
                        MockMobilityConsentService.GRANT_TYPE_PAR_ASSERTION,
                        par.requestUri(), "other-client", VERIFIER),
                THUMBPRINT, ISSUER, null))
                .isInstanceOf(MockMobilityConsentException.class)
                .extracting("code")
                .isEqualTo("CLIENT_MISMATCH");

        MockMobilityConsentService.TokenAssertionResult tok = service.exchangeParForAssertion(
                new MockMobilityConsentService.TokenCommand(
                        MockMobilityConsentService.GRANT_TYPE_PAR_ASSERTION,
                        par.requestUri(), "emsp-01", VERIFIER),
                THUMBPRINT, ISSUER, null);
        assertThat(service.verifyAssertion(tok.consentAssertion(), " " + THUMBPRINT + " ")).isTrue();

        // Future SSF SET iat beyond clock skew fails verifySsfEvent; ring buffer bounds at maxSsfEvents.
        MockMobilityConsentService.SsfEventRecord latest = null;
        for (int i = 0; i < 12; i++) {
            latest = service.emitSsfEvent(
                    new MockMobilityConsentService.SsfEventCommand(
                            MockMobilityConsentService.SSF_EVENT_CONSENT_GRANTED,
                            "drv_pnc_ring", "hubject", "c-ring-" + i, "ok"),
                    THUMBPRINT, ISSUER, "idem-ring-" + i);
        }
        assertThat(service.listSsfEvents("drv_pnc_ring", MockMobilityConsentService.SSF_EVENT_CONSENT_GRANTED))
                .hasSize(10);
        assertThat(service.verifySsfEvent(latest.setJwt(), " " + THUMBPRINT + " ")).isTrue();
        nowRef.set(nowRef.get().minusSeconds(120L));
        assertThat(service.verifySsfEvent(latest.setJwt(), THUMBPRINT)).isFalse();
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
