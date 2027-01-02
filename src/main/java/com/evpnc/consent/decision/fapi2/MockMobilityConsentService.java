package com.evpnc.consent.decision.fapi2;

import com.evpnc.consent.decision.web.PublicOriginResolver;
import com.nimbusds.jose.JOSEException;
import com.nimbusds.jose.JOSEObjectType;
import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.JWSHeader;
import com.nimbusds.jose.crypto.ECDSASigner;
import com.nimbusds.jose.crypto.ECDSAVerifier;
import com.nimbusds.jose.jwk.Curve;
import com.nimbusds.jose.jwk.ECKey;
import com.nimbusds.jose.jwk.JWKSet;
import com.nimbusds.jose.jwk.KeyUse;
import com.nimbusds.jose.jwk.gen.ECKeyGenerator;
import com.nimbusds.jwt.JWTClaimsSet;
import com.nimbusds.jwt.SignedJWT;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.text.ParseException;
import java.time.Clock;
import java.time.Instant;
import java.util.ArrayDeque;
import java.util.Arrays;
import java.util.Base64;
import java.util.Date;
import java.util.Deque;
import java.util.Iterator;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Objects;
import java.util.Set;
import java.util.UUID;
import java.util.regex.Pattern;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.http.HttpStatus;
import org.springframework.stereotype.Service;

/**
 * Mock Mobility Consent Service (National Enabler, CON-21 / N-03) implementing FAPI 2.0
 * Pushed Authorization Requests (PAR), mTLS certificate thumbprint binding ({@code cnf.x5t#S256}),
 * PKCE S256 verification, v0.2 and roaming scopes, JWKS-verifiable consent assertions (T-NHS-08),
 * and Shared Signals Framework (SSF) RFC 8417 Security Event Tokens (SET).
 */
@Service
public class MockMobilityConsentService {

    public static final String CONSENT_VERSION = "v0.2";
    public static final String GRANT_TYPE_PAR_ASSERTION =
            "urn:ietf:params:oauth:grant-type:fapi2-par-assertion";
    public static final String GRANT_TYPE_AUTH_CODE = "authorization_code";

    public static final String SSF_EVENT_CONSENT_GRANTED =
            "https://schemas.evpnc.org/ssf/event-type/consent-granted";
    public static final String SSF_EVENT_CONSENT_REVOKED =
            "https://schemas.evpnc.org/ssf/event-type/consent-revoked";
    public static final String SSF_EVENT_ROAMING_SCOPE_UPDATED =
            "https://schemas.evpnc.org/ssf/event-type/roaming-scope-updated";

    public static final Set<String> SUPPORTED_SCOPES = Set.of(
            "openid",
            "mobility:consent:v0.2",
            "mobility:roaming:authorize",
            "mobility:roaming:revoke",
            "mobility:roaming:read");

    public static final Set<String> SUPPORTED_SSF_EVENTS = Set.of(
            SSF_EVENT_CONSENT_GRANTED,
            SSF_EVENT_CONSENT_REVOKED,
            SSF_EVENT_ROAMING_SCOPE_UPDATED);

    private static final String REQUEST_URI_PREFIX = "urn:ietf:params:oauth:request_uri:";
    private static final long MAX_CLOCK_SKEW_SECONDS = 30L;
    private static final int MAX_ID_LENGTH = 128;
    private static final int MAX_STATE_LENGTH = 256;
    private static final int MAX_REASON_LENGTH = 512;
    private static final int MAX_REDIRECT_URI_LENGTH = 2048;
    private static final int MAX_TCP_PORT = 65535;
    private static final Pattern MTLS_THUMBPRINT_PATTERN = Pattern.compile("^[A-Za-z0-9_-]{16,128}$");
    private static final Pattern PKCE_CHALLENGE_PATTERN = Pattern.compile("^[A-Za-z0-9_-]{43}$");
    private static final Pattern PKCE_VERIFIER_PATTERN = Pattern.compile("^[A-Za-z0-9._~-]{43,128}$");
    private static final Pattern DRIVER_REF_PATTERN = Pattern.compile("^[A-Za-z0-9._:-]{3,128}$");
    private static final Pattern TCKN_PATTERN = Pattern.compile("^[1-9][0-9]{10}$");
    private static final Set<String> ASSERTION_MEDIA_TYPES = Set.of("consent-assertion+jwt", "at+jwt");

    private final boolean enabled;
    private final long parTtlSeconds;
    private final long assertionTtlSeconds;
    private final long idempotencyTtlSeconds;
    private final int maxParEntries;
    private final int maxSsfEvents;
    private final Clock clock;
    private final ECKey signingKey;

    private final Map<String, ParEntry> parStore;
    private final Map<String, IdempotentEntry<ParResult>> parIdempotency;
    private final Map<String, IdempotentEntry<TokenAssertionResult>> tokenIdempotency;
    private final Map<String, IdempotentEntry<SsfEventRecord>> ssfIdempotency;
    private final Deque<SsfEventRecord> ssfEvents = new ArrayDeque<>();

    public MockMobilityConsentService(
            @Value("${evpnc.fapi2.mock.enabled:true}") boolean enabled,
            @Value("${evpnc.app.env-profile:local}") String envProfile,
            @Value("${evpnc.app.public-base-url:}") String publicBaseUrl,
            @Value("${evpnc.fapi2.mock.par-ttl-seconds:90}") long parTtlSeconds,
            @Value("${evpnc.fapi2.mock.assertion-ttl-seconds:300}") long assertionTtlSeconds,
            @Value("${evpnc.fapi2.mock.max-par-entries:1000}") int maxParEntries,
            @Value("${evpnc.fapi2.mock.max-ssf-events:1000}") int maxSsfEvents,
            Clock decisionClock) {
        this.enabled = enabled;
        this.parTtlSeconds = Math.max(30L, Math.min(300L, parTtlSeconds));
        this.assertionTtlSeconds = Math.max(60L, Math.min(900L, assertionTtlSeconds));
        this.idempotencyTtlSeconds = Math.max(this.parTtlSeconds, this.assertionTtlSeconds);
        this.maxParEntries = Math.max(10, maxParEntries);
        this.maxSsfEvents = Math.max(10, maxSsfEvents);
        this.clock = Objects.requireNonNull(decisionClock, "decisionClock must not be null");

        String normalizedEnv = envProfile == null ? "" : envProfile.trim();
        if (this.enabled
                && ("production".equalsIgnoreCase(normalizedEnv)
                        || "prod".equalsIgnoreCase(normalizedEnv))
                && !PublicOriginResolver.isLoopbackOrigin(publicBaseUrl)) {
            throw new IllegalStateException(
                    "FAPI 2.0 mock mobility consent service is forbidden when ENV_PROFILE=production "
                            + "on a non-loopback origin");
        }
        this.parStore = new LinkedHashMap<>(Math.min(256, this.maxParEntries), 0.75f, false);
        this.parIdempotency = new LinkedHashMap<>(Math.min(256, this.maxParEntries), 0.75f, false);
        this.tokenIdempotency = new LinkedHashMap<>(Math.min(256, this.maxParEntries), 0.75f, false);
        this.ssfIdempotency = new LinkedHashMap<>(Math.min(256, this.maxSsfEvents), 0.75f, false);
        this.signingKey = generateEcSigningKey();
    }

    public boolean isEnabled() {
        return enabled;
    }

    public Map<String, Object> jwkSetJson() {
        return new JWKSet(signingKey.toPublicJWK()).toJSONObject();
    }

    public synchronized ParResult createPushedAuthorizationRequest(
            ParCommand cmd,
            String clientCertThumbprint,
            String idempotencyKey) {
        requireEnabled();
        String thumbprint = requireThumbprint(clientCertThumbprint);
        if (cmd == null) {
            throw new MockMobilityConsentException(
                    HttpStatus.BAD_REQUEST, "INVALID_REQUEST", "PAR payload is required");
        }
        String clientId = requireBoundedNoControl(
                cmd.clientId(), MAX_ID_LENGTH, "INVALID_CLIENT", "client_id is required");
        String redirectUri = validateRedirectUri(cmd.redirectUri());
        Set<String> scopes = validateScopes(cmd.scope());
        String codeChallenge = validateCodeChallenge(cmd.codeChallenge());
        if (!"S256".equals(cmd.codeChallengeMethod())) {
            throw new MockMobilityConsentException(
                    HttpStatus.BAD_REQUEST,
                    "INVALID_PKCE_METHOD",
                    "FAPI 2.0 requires code_challenge_method=S256");
        }
        String driverRef = validateDriverRef(cmd.driverRef());
        String hubId = requireBoundedNoControl(
                cmd.hubId(), MAX_ID_LENGTH, "INVALID_HUB", "hub_id is required");
        String normalizedState = normalizeOptionalBounded(
                cmd.state(), MAX_STATE_LENGTH, "INVALID_REQUEST", "state exceeds max length or has control chars");
        String normalizedScope = String.join(" ", scopes);
        String fp = fingerprint(
                clientId, redirectUri, normalizedScope, codeChallenge,
                driverRef, hubId, normalizedState, thumbprint);

        Instant now = clock.instant();
        String normalizedIdem = normalizeKey(idempotencyKey);
        ParResult replayed = lookupIdempotent(
                parIdempotency, normalizedIdem, fp, now,
                "Idempotency-Key was already used with a different PAR payload");
        if (replayed != null) {
            return replayed;
        }

        evictOverflowParEntries(now);
        Instant expiresAt = now.plusSeconds(parTtlSeconds);
        String requestUri = REQUEST_URI_PREFIX + UUID.randomUUID();

        ParEntry entry = new ParEntry(
                requestUri,
                clientId,
                redirectUri,
                normalizedScope,
                codeChallenge,
                driverRef,
                hubId,
                thumbprint,
                expiresAt,
                false);
        parStore.put(requestUri, entry);

        ParResult result = new ParResult(requestUri, parTtlSeconds);
        storeIdempotent(
                parIdempotency, maxParEntries, normalizedIdem, fp, result,
                expiresAt, now);
        return result;
    }

    public synchronized TokenAssertionResult exchangeParForAssertion(
            TokenCommand cmd,
            String clientCertThumbprint,
            String issuerUrl,
            String idempotencyKey) {
        requireEnabled();
        String thumbprint = requireThumbprint(clientCertThumbprint);
        if (cmd == null) {
            throw new MockMobilityConsentException(
                    HttpStatus.BAD_REQUEST, "INVALID_REQUEST", "Token payload is required");
        }
        if (!GRANT_TYPE_PAR_ASSERTION.equals(cmd.grantType())
                && !GRANT_TYPE_AUTH_CODE.equals(cmd.grantType())) {
            throw new MockMobilityConsentException(
                    HttpStatus.BAD_REQUEST, "UNSUPPORTED_GRANT_TYPE", "Unsupported FAPI 2.0 grant_type");
        }
        String requestUri = requireBoundedNoControl(
                cmd.requestUri(), MAX_STATE_LENGTH, "INVALID_GRANT", "request_uri is required");
        String clientId = requireBoundedNoControl(
                cmd.clientId(), MAX_ID_LENGTH, "INVALID_CLIENT", "client_id is required");
        String codeVerifier = validateCodeVerifier(cmd.codeVerifier());
        String issuer = requireBoundedNoControl(
                issuerUrl, MAX_REDIRECT_URI_LENGTH, "INVALID_ISSUER", "issuerUrl is required");

        String fp = fingerprint(cmd.grantType(), requestUri, clientId, codeVerifier, thumbprint, issuer);
        Instant now = clock.instant();
        String normalizedIdem = normalizeKey(idempotencyKey);
        TokenAssertionResult replayed = lookupIdempotent(
                tokenIdempotency, normalizedIdem, fp, now,
                "Idempotency-Key was already used with a different token request");
        if (replayed != null) {
            return replayed;
        }

        ParEntry entry = parStore.get(requestUri);
        if (entry == null) {
            throw new MockMobilityConsentException(
                    HttpStatus.BAD_REQUEST, "INVALID_GRANT", "Unknown PAR request_uri");
        }
        if (entry.consumed()) {
            throw new MockMobilityConsentException(
                    HttpStatus.BAD_REQUEST, "REQUEST_URI_ALREADY_USED", "PAR request_uri was already consumed");
        }
        if (!entry.expiresAt().isAfter(now)) {
            throw new MockMobilityConsentException(
                    HttpStatus.BAD_REQUEST, "REQUEST_URI_EXPIRED", "PAR request_uri has expired");
        }
        if (!entry.clientId().equals(clientId)) {
            throw new MockMobilityConsentException(
                    HttpStatus.UNAUTHORIZED, "CLIENT_MISMATCH", "client_id does not match PAR");
        }
        if (!constantTimeEquals(entry.thumbprint(), thumbprint)) {
            throw new MockMobilityConsentException(
                    HttpStatus.UNAUTHORIZED,
                    "MTLS_BINDING_MISMATCH",
                    "mTLS client certificate thumbprint does not match PAR binding");
        }
        String computedChallenge = sha256Base64Url(codeVerifier);
        if (!constantTimeEquals(entry.codeChallenge(), computedChallenge)) {
            throw new MockMobilityConsentException(
                    HttpStatus.BAD_REQUEST,
                    "INVALID_PKCE_VERIFIER",
                    "PKCE code_verifier does not match S256 code_challenge");
        }

        parStore.put(requestUri, entry.markConsumed());
        Instant exp = now.plusSeconds(assertionTtlSeconds);

        String accessToken = signFapi2Jwt("at+jwt", issuer, entry, now, exp);
        String consentAssertion = signFapi2Jwt("consent-assertion+jwt", issuer, entry, now, exp);
        TokenAssertionResult result = new TokenAssertionResult(
                accessToken,
                consentAssertion,
                "Bearer",
                assertionTtlSeconds,
                entry.scope(),
                CONSENT_VERSION,
                entry.thumbprint());

        storeIdempotent(
                tokenIdempotency, maxParEntries, normalizedIdem, fp, result,
                exp, now);
        return result;
    }

    public boolean verifyAssertion(String compactJws, String expectedThumbprint) {
        if (compactJws == null || compactJws.isBlank()) {
            return false;
        }
        try {
            SignedJWT jwt = SignedJWT.parse(compactJws);
            if (!JWSAlgorithm.ES256.equals(jwt.getHeader().getAlgorithm())) {
                return false;
            }
            if (!signingKey.getKeyID().equals(jwt.getHeader().getKeyID())) {
                return false;
            }
            JOSEObjectType typ = jwt.getHeader().getType();
            if (typ == null || !ASSERTION_MEDIA_TYPES.contains(typ.toString())) {
                return false;
            }
            if (!jwt.verify(new ECDSAVerifier(signingKey.toPublicJWK()))) {
                return false;
            }
            JWTClaimsSet claims = jwt.getJWTClaimsSet();
            if (claims.getIssuer() == null || claims.getIssuer().isBlank()
                    || claims.getSubject() == null || claims.getSubject().isBlank()
                    || claims.getJWTID() == null || claims.getJWTID().isBlank()
                    || !CONSENT_VERSION.equals(claims.getStringClaim("consent_version"))) {
                return false;
            }
            Instant now = clock.instant();
            Date exp = claims.getExpirationTime();
            if (exp == null || exp.toInstant().plusSeconds(MAX_CLOCK_SKEW_SECONDS).isBefore(now)) {
                return false;
            }
            Date nbf = claims.getNotBeforeTime();
            if (nbf != null && nbf.toInstant().minusSeconds(MAX_CLOCK_SKEW_SECONDS).isAfter(now)) {
                return false;
            }
            return matchesCnfThumbprint(claims, expectedThumbprint);
        } catch (ParseException | JOSEException ex) {
            return false;
        }
    }

    public boolean verifySsfEvent(String compactSetJwt, String expectedThumbprint) {
        if (compactSetJwt == null || compactSetJwt.isBlank()) {
            return false;
        }
        try {
            SignedJWT jwt = SignedJWT.parse(compactSetJwt);
            if (!JWSAlgorithm.ES256.equals(jwt.getHeader().getAlgorithm())) {
                return false;
            }
            if (!signingKey.getKeyID().equals(jwt.getHeader().getKeyID())) {
                return false;
            }
            JOSEObjectType typ = jwt.getHeader().getType();
            if (typ == null || !"secevent+jwt".equals(typ.toString())) {
                return false;
            }
            if (!jwt.verify(new ECDSAVerifier(signingKey.toPublicJWK()))) {
                return false;
            }
            JWTClaimsSet claims = jwt.getJWTClaimsSet();
            Date iat = claims.getIssueTime();
            if (claims.getIssuer() == null || claims.getJWTID() == null || iat == null
                    || claims.getExpirationTime() != null) {
                return false;
            }
            Instant now = clock.instant();
            if (iat.toInstant().minusSeconds(MAX_CLOCK_SKEW_SECONDS).isAfter(now)) {
                return false;
            }
            Object eventsClaim = claims.getClaim("events");
            if (!(eventsClaim instanceof Map<?, ?> eventsMap) || eventsMap.isEmpty()) {
                return false;
            }
            for (Object key : eventsMap.keySet()) {
                if (!(key instanceof String eventType) || !SUPPORTED_SSF_EVENTS.contains(eventType)) {
                    return false;
                }
            }
            return matchesCnfThumbprint(claims, expectedThumbprint);
        } catch (ParseException | JOSEException ex) {
            return false;
        }
    }

    public synchronized SsfEventRecord emitSsfEvent(
            SsfEventCommand cmd,
            String clientCertThumbprint,
            String issuerUrl,
            String idempotencyKey) {
        requireEnabled();
        String thumbprint = requireThumbprint(clientCertThumbprint);
        if (cmd == null) {
            throw new MockMobilityConsentException(
                    HttpStatus.BAD_REQUEST, "INVALID_SSF_EVENT", "SSF event payload is required");
        }
        String eventType = requireNonBlank(cmd.eventType(), "INVALID_SSF_EVENT", "event_type is required");
        if (!SUPPORTED_SSF_EVENTS.contains(eventType)) {
            throw new MockMobilityConsentException(
                    HttpStatus.BAD_REQUEST, "UNSUPPORTED_SSF_EVENT", "Unsupported SSF event_type");
        }
        String driverRef = validateDriverRef(cmd.driverRef());
        String hubId = requireBoundedNoControl(
                cmd.hubId(), MAX_ID_LENGTH, "INVALID_HUB", "hub_id is required");
        String consentId = requireBoundedNoControl(
                cmd.consentId(), MAX_ID_LENGTH, "INVALID_CONSENT_ID", "consent_id is required");
        String reason = normalizeOptionalBounded(
                cmd.reason(), MAX_REASON_LENGTH, "INVALID_SSF_EVENT",
                "reason exceeds max length or contains control characters");
        String issuer = requireBoundedNoControl(
                issuerUrl, MAX_REDIRECT_URI_LENGTH, "INVALID_ISSUER", "issuerUrl is required");

        String fp = fingerprint(eventType, driverRef, hubId, consentId, reason, thumbprint, issuer);
        Instant now = clock.instant();
        String normalizedIdem = normalizeKey(idempotencyKey);
        SsfEventRecord replayed = lookupIdempotent(
                ssfIdempotency, normalizedIdem, fp, now,
                "Idempotency-Key was already used with a different SSF event payload");
        if (replayed != null) {
            return replayed;
        }

        String eventId = UUID.randomUUID().toString();

        Map<String, Object> eventDetails = new LinkedHashMap<>();
        eventDetails.put("subject", Map.of("format", "opaque", "id", driverRef));
        eventDetails.put("roaming_hub", hubId);
        eventDetails.put("consent_id", consentId);
        eventDetails.put("consent_version", CONSENT_VERSION);
        eventDetails.put("event_timestamp", now.getEpochSecond());
        if (!reason.isEmpty()) {
            eventDetails.put("reason", reason);
        }

        JWTClaimsSet claims = new JWTClaimsSet.Builder()
                .issuer(issuer)
                .jwtID(eventId)
                .issueTime(Date.from(now))
                .claim("events", Map.of(eventType, eventDetails))
                .claim("cnf", Map.of("x5t#S256", thumbprint))
                .build();

        String setJwt;
        try {
            SignedJWT signed = new SignedJWT(
                    new JWSHeader.Builder(JWSAlgorithm.ES256)
                            .keyID(signingKey.getKeyID())
                            .type(new JOSEObjectType("secevent+jwt"))
                            .build(),
                    claims);
            signed.sign(new ECDSASigner(signingKey));
            setJwt = signed.serialize();
        } catch (JOSEException ex) {
            throw new IllegalStateException("Failed signing SSF SET JWT", ex);
        }

        SsfEventRecord record = new SsfEventRecord(
                eventId, eventType, driverRef, hubId, consentId, now, setJwt);
        while (ssfEvents.size() >= maxSsfEvents) {
            ssfEvents.pollFirst();
        }
        ssfEvents.addLast(record);

        storeIdempotent(
                ssfIdempotency, maxSsfEvents, normalizedIdem, fp, record,
                now.plusSeconds(idempotencyTtlSeconds), now);
        return record;
    }

    public synchronized List<SsfEventRecord> listSsfEvents(String driverRef, String eventType) {
        return ssfEvents.stream()
                .filter(e -> driverRef == null || driverRef.isBlank() || e.driverRef().equals(driverRef.trim()))
                .filter(e -> eventType == null || eventType.isBlank() || e.eventType().equals(eventType.trim()))
                .toList();
    }

    public synchronized void clear() {
        parStore.clear();
        parIdempotency.clear();
        tokenIdempotency.clear();
        ssfIdempotency.clear();
        ssfEvents.clear();
    }

    private String signFapi2Jwt(
            String mediaType,
            String issuer,
            ParEntry entry,
            Instant now,
            Instant exp) {
        JWTClaimsSet claims = new JWTClaimsSet.Builder()
                .issuer(issuer)
                .subject(entry.driverRef())
                .audience(entry.clientId())
                .issueTime(Date.from(now))
                .notBeforeTime(Date.from(now.minusSeconds(5)))
                .expirationTime(Date.from(exp))
                .jwtID(UUID.randomUUID().toString())
                .claim("client_id", entry.clientId())
                .claim("scope", entry.scope())
                .claim("consent_version", CONSENT_VERSION)
                .claim("roaming_hub", entry.hubId())
                .claim("cnf", Map.of("x5t#S256", entry.thumbprint()))
                .build();
        try {
            SignedJWT jwt = new SignedJWT(
                    new JWSHeader.Builder(JWSAlgorithm.ES256)
                            .keyID(signingKey.getKeyID())
                            .type(new JOSEObjectType(mediaType))
                            .build(),
                    claims);
            jwt.sign(new ECDSASigner(signingKey));
            return jwt.serialize();
        } catch (JOSEException ex) {
            throw new IllegalStateException("Failed signing FAPI 2.0 ES256 assertion", ex);
        }
    }

    private void requireEnabled() {
        if (!enabled) {
            throw new MockMobilityConsentException(
                    HttpStatus.NOT_FOUND, "MOCK_SERVICE_DISABLED", "Mock Mobility Consent Service is disabled");
        }
    }

    private static boolean matchesCnfThumbprint(JWTClaimsSet claims, String expectedThumbprint) {
        Object cnfObj = claims.getClaim("cnf");
        if (!(cnfObj instanceof Map<?, ?> cnfMap)) {
            return false;
        }
        Object x5t = cnfMap.get("x5t#S256");
        if (!(x5t instanceof String actual) || actual.isBlank()) {
            return false;
        }
        if (expectedThumbprint == null || expectedThumbprint.isBlank()) {
            return true;
        }
        return constantTimeEquals(expectedThumbprint.trim(), actual);
    }

    private static String requireThumbprint(String thumbprint) {
        if (thumbprint == null || thumbprint.isBlank()) {
            throw new MockMobilityConsentException(
                    HttpStatus.UNAUTHORIZED,
                    "MTLS_CERT_REQUIRED",
                    "mTLS client certificate SHA-256 thumbprint header is required");
        }
        String trimmed = thumbprint.trim();
        if (!MTLS_THUMBPRINT_PATTERN.matcher(trimmed).matches()) {
            throw new MockMobilityConsentException(
                    HttpStatus.UNAUTHORIZED,
                    "INVALID_MTLS_THUMBPRINT",
                    "mTLS client certificate thumbprint must be a valid base64url token");
        }
        return trimmed;
    }

    private static String validateCodeChallenge(String codeChallenge) {
        String trimmed = requireNonBlank(codeChallenge, "INVALID_PKCE", "code_challenge is required");
        if (!PKCE_CHALLENGE_PATTERN.matcher(trimmed).matches()) {
            throw new MockMobilityConsentException(
                    HttpStatus.BAD_REQUEST,
                    "INVALID_PKCE",
                    "FAPI 2.0 S256 code_challenge must be a 43-character base64url SHA-256 digest");
        }
        return trimmed;
    }

    private static String validateCodeVerifier(String codeVerifier) {
        String trimmed = requireNonBlank(codeVerifier, "INVALID_PKCE_VERIFIER", "code_verifier is required");
        if (!PKCE_VERIFIER_PATTERN.matcher(trimmed).matches()) {
            throw new MockMobilityConsentException(
                    HttpStatus.BAD_REQUEST,
                    "INVALID_PKCE_VERIFIER",
                    "PKCE code_verifier must be 43 to 128 RFC 7636 unreserved characters");
        }
        return trimmed;
    }

    private static String validateDriverRef(String driverRef) {
        String trimmed = requireNonBlank(driverRef, "INVALID_SUBJECT", "driver_ref is required");
        if (trimmed.contains("@")
                || TCKN_PATTERN.matcher(trimmed).matches()
                || !DRIVER_REF_PATTERN.matcher(trimmed).matches()) {
            throw new MockMobilityConsentException(
                    HttpStatus.BAD_REQUEST,
                    "INVALID_SUBJECT",
                    "driver_ref must be a pseudonymous identifier without PII");
        }
        return trimmed;
    }

    private static String requireNonBlank(String value, String code, String message) {
        if (value == null || value.isBlank()) {
            throw new MockMobilityConsentException(HttpStatus.BAD_REQUEST, code, message);
        }
        return value.trim();
    }

    private static String requireBoundedNoControl(String value, int maxLength, String code, String message) {
        String trimmed = requireNonBlank(value, code, message);
        if (trimmed.length() > maxLength || hasControlChars(trimmed)) {
            throw new MockMobilityConsentException(
                    HttpStatus.BAD_REQUEST, code, message + " (bounded ASCII without control characters)");
        }
        return trimmed;
    }

    private static String normalizeOptionalBounded(String value, int maxLength, String code, String message) {
        if (value == null) {
            return "";
        }
        String trimmed = value.trim();
        if (trimmed.length() > maxLength || hasControlChars(trimmed)) {
            throw new MockMobilityConsentException(HttpStatus.BAD_REQUEST, code, message);
        }
        return trimmed;
    }

    private static boolean hasControlChars(String value) {
        for (int i = 0; i < value.length(); i++) {
            char ch = value.charAt(i);
            if (ch < 0x20 || ch == 0x7F) {
                return true;
            }
        }
        return false;
    }

    private static String validateRedirectUri(String redirectUri) {
        String trimmed = requireBoundedNoControl(
                redirectUri, MAX_REDIRECT_URI_LENGTH, "INVALID_REDIRECT_URI", "redirect_uri is required");
        if (trimmed.contains("\\")) {
            throw new MockMobilityConsentException(
                    HttpStatus.BAD_REQUEST, "INVALID_REDIRECT_URI", "Malformed redirect_uri");
        }
        try {
            URI parsed = URI.create(trimmed);
            String scheme = parsed.getScheme() == null ? "" : parsed.getScheme().toLowerCase(Locale.ROOT);
            String host = parsed.getHost();
            if (host == null || host.isBlank()
                    || parsed.getPort() > MAX_TCP_PORT
                    || parsed.getRawFragment() != null
                    || parsed.getRawUserInfo() != null) {
                throw new MockMobilityConsentException(
                        HttpStatus.BAD_REQUEST,
                        "INVALID_REDIRECT_URI",
                        "FAPI 2.0 redirect_uri must include a host, valid port, and omit fragments or userinfo");
            }
            if ("https".equals(scheme) || ("http".equals(scheme) && PublicOriginResolver.isLoopbackOrigin(trimmed))) {
                return trimmed;
            }
        } catch (IllegalArgumentException ex) {
            throw new MockMobilityConsentException(
                    HttpStatus.BAD_REQUEST, "INVALID_REDIRECT_URI", "Malformed redirect_uri");
        }
        throw new MockMobilityConsentException(
                HttpStatus.BAD_REQUEST,
                "INVALID_REDIRECT_URI",
                "FAPI 2.0 redirect_uri must use https or loopback http");
    }

    private static Set<String> validateScopes(String scopeString) {
        String trimmed = requireNonBlank(scopeString, "INVALID_SCOPE", "scope is required");
        Set<String> requested = new LinkedHashSet<>(Arrays.stream(trimmed.split("\\s+"))
                .map(String::trim)
                .filter(s -> !s.isEmpty())
                .toList());
        if (requested.isEmpty()) {
            throw new MockMobilityConsentException(
                    HttpStatus.BAD_REQUEST, "INVALID_SCOPE", "At least one scope is required");
        }
        for (String scope : requested) {
            if (!SUPPORTED_SCOPES.contains(scope)) {
                throw new MockMobilityConsentException(
                        HttpStatus.BAD_REQUEST, "INVALID_SCOPE", "Unsupported mobility consent scope");
            }
        }
        boolean hasMobilityScope = requested.stream().anyMatch(s -> s.startsWith("mobility:"));
        if (!hasMobilityScope) {
            throw new MockMobilityConsentException(
                    HttpStatus.BAD_REQUEST,
                    "INVALID_SCOPE",
                    "At least one v0.2 or roaming mobility scope is required");
        }
        return requested;
    }

    private void evictOverflowParEntries(Instant now) {
        parStore.entrySet().removeIf(e -> !e.getValue().expiresAt().isAfter(now));
        Iterator<Map.Entry<String, ParEntry>> it = parStore.entrySet().iterator();
        while (parStore.size() >= maxParEntries && it.hasNext()) {
            it.next();
            it.remove();
        }
    }

    private static <T> T lookupIdempotent(
            Map<String, IdempotentEntry<T>> store,
            String key,
            String incomingFingerprint,
            Instant now,
            String conflictMessage) {
        if (key == null) {
            return null;
        }
        store.entrySet().removeIf(e -> !e.getValue().expiresAt().isAfter(now));
        IdempotentEntry<T> existing = store.get(key);
        if (existing == null) {
            return null;
        }
        if (!constantTimeEquals(existing.fingerprint(), incomingFingerprint)) {
            throw new MockMobilityConsentException(
                    HttpStatus.CONFLICT, "IDEMPOTENCY_KEY_CONFLICT", conflictMessage);
        }
        return existing.value();
    }

    private static <T> void storeIdempotent(
            Map<String, IdempotentEntry<T>> store,
            int maxEntries,
            String key,
            String fp,
            T value,
            Instant expiresAt,
            Instant now) {
        if (key == null) {
            return;
        }
        store.entrySet().removeIf(e -> !e.getValue().expiresAt().isAfter(now));
        Iterator<Map.Entry<String, IdempotentEntry<T>>> it = store.entrySet().iterator();
        while (store.size() >= maxEntries && it.hasNext()) {
            it.next();
            it.remove();
        }
        store.put(key, new IdempotentEntry<>(fp, value, expiresAt));
    }

    private static boolean constantTimeEquals(String a, String b) {
        return MessageDigest.isEqual(
                a.getBytes(StandardCharsets.UTF_8),
                b.getBytes(StandardCharsets.UTF_8));
    }

    private static String fingerprint(String... fields) {
        StringBuilder sb = new StringBuilder();
        for (String field : fields) {
            String safe = field == null ? "" : field;
            sb.append(safe.length()).append(':').append(safe).append(';');
        }
        return sha256Base64Url(sb.toString());
    }

    private static String normalizeKey(String key) {
        if (key == null || key.isBlank()) {
            return null;
        }
        String trimmed = key.trim();
        if (trimmed.length() > MAX_ID_LENGTH || hasControlChars(trimmed)) {
            throw new MockMobilityConsentException(
                    HttpStatus.BAD_REQUEST,
                    "INVALID_IDEMPOTENCY_KEY",
                    "Idempotency-Key must be at most 128 characters without control characters");
        }
        return trimmed;
    }

    private static String sha256Base64Url(String input) {
        try {
            byte[] digest = MessageDigest.getInstance("SHA-256")
                    .digest(input.getBytes(StandardCharsets.UTF_8));
            return Base64.getUrlEncoder().withoutPadding().encodeToString(digest);
        } catch (NoSuchAlgorithmException ex) {
            throw new IllegalStateException("SHA-256 unavailable", ex);
        }
    }

    private static ECKey generateEcSigningKey() {
        try {
            return new ECKeyGenerator(Curve.P_256)
                    .keyID("fapi2-national-" + UUID.randomUUID().toString().substring(0, 8))
                    .keyUse(KeyUse.SIGNATURE)
                    .algorithm(JWSAlgorithm.ES256)
                    .generate();
        } catch (JOSEException ex) {
            throw new IllegalStateException("Failed generating FAPI 2.0 ES256 signing key", ex);
        }
    }

    private record ParEntry(
            String requestUri,
            String clientId,
            String redirectUri,
            String scope,
            String codeChallenge,
            String driverRef,
            String hubId,
            String thumbprint,
            Instant expiresAt,
            boolean consumed) {

        ParEntry markConsumed() {
            return new ParEntry(
                    requestUri, clientId, redirectUri, scope, codeChallenge,
                    driverRef, hubId, thumbprint, expiresAt, true);
        }
    }

    private record IdempotentEntry<T>(String fingerprint, T value, Instant expiresAt) {
    }

    /**
     * Pushed Authorization Request command.
     */
    public record ParCommand(
            String clientId,
            String redirectUri,
            String scope,
            String codeChallenge,
            String codeChallengeMethod,
            String driverRef,
            String hubId,
            String state) {
    }

    /**
     * Pushed Authorization Request response.
     */
    public record ParResult(String requestUri, long expiresIn) {
    }

    /**
     * FAPI 2.0 token / consent assertion exchange command.
     */
    public record TokenCommand(
            String grantType,
            String requestUri,
            String clientId,
            String codeVerifier) {
    }

    /**
     * FAPI 2.0 token and JWKS-verifiable consent assertion response.
     */
    public record TokenAssertionResult(
            String accessToken,
            String consentAssertion,
            String tokenType,
            long expiresIn,
            String scope,
            String consentVersion,
            String cnfX5tS256) {
    }

    /**
     * SSF event emission command.
     */
    public record SsfEventCommand(
            String eventType,
            String driverRef,
            String hubId,
            String consentId,
            String reason) {
    }

    /**
     * Recorded SSF Security Event Token (SET).
     */
    public record SsfEventRecord(
            String eventId,
            String eventType,
            String driverRef,
            String hubId,
            String consentId,
            Instant issuedAt,
            String setJwt) {
    }
}
