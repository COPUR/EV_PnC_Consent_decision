package com.evpnc.consent.decision.auth;

import com.nimbusds.jose.JOSEException;
import com.nimbusds.jose.JOSEObjectType;
import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.JWSHeader;
import com.nimbusds.jose.crypto.ECDSASigner;
import com.nimbusds.jose.crypto.ECDSAVerifier;
import com.nimbusds.jose.crypto.RSASSASigner;
import com.nimbusds.jose.jwk.Curve;
import com.nimbusds.jose.jwk.ECKey;
import com.nimbusds.jose.jwk.JWKSet;
import com.nimbusds.jose.jwk.KeyUse;
import com.nimbusds.jose.jwk.RSAKey;
import com.nimbusds.jose.jwk.gen.ECKeyGenerator;
import com.nimbusds.jose.jwk.gen.RSAKeyGenerator;
import com.nimbusds.jwt.JWTClaimsSet;
import com.nimbusds.jwt.SignedJWT;
import com.evpnc.consent.decision.web.PublicOriginResolver;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.GeneralSecurityException;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.text.ParseException;
import java.time.Clock;
import java.time.Instant;
import java.util.Date;
import java.util.HexFormat;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.Set;
import java.util.UUID;
import javax.crypto.SecretKeyFactory;
import javax.crypto.spec.PBEKeySpec;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Service;

/**
 * Built-in local RS256 OIDC issuer and ISO/IEC TS 27560 ES256 receipt signer.
 * Refuses to enable local-issuer mode when {@code ENV_PROFILE=production} and {@code PUBLIC_BASE_URL}
 * is non-loopback.
 */
@Service
public class LocalOidcIssuerService {

    public static final List<String> DEFAULT_SCOPES = List.of(
            "consent:decisions:evaluate",
            "consent:grants:write",
            "consent:receipts:read",
            "consent:projections:write",
            "consent:tenants:read",
            "consent:tenants:write",
            "payments:read",
            "payments:write",
            "invoices:read",
            "invoices:write");

    private static final String PBKDF2_ALGORITHM = "PBKDF2WithHmacSHA256";
    private static final String PBKDF2_PREFIX = "pbkdf2";
    private static final int PBKDF2_ITERATIONS = 120_000;
    private static final int PBKDF2_MIN_ITERATIONS = 100_000;
    private static final int PBKDF2_KEY_BITS = 256;
    private static final SecureRandom SECURE_RANDOM = new SecureRandom();

    private final String authMode;
    private final String audience;
    private final String operatorUsername;
    private final String operatorPasswordHash;
    private final long tokenTtlSeconds;
    private final Clock clock;
    private final RSAKey rsaSigningKey;
    private final ECKey receiptSigningKey;

    public LocalOidcIssuerService(
            @Value("${evpnc.auth.mode:local-issuer}") String authMode,
            @Value("${evpnc.app.env-profile:local}") String envProfile,
            @Value("${evpnc.app.public-base-url:}") String publicBaseUrl,
            @Value("${evpnc.auth.audience:evpnc-consent-decision}") String audience,
            @Value("${evpnc.auth.operator.username:operator}") String operatorUsername,
            @Value("${evpnc.auth.operator.password-hash:}") String operatorPasswordHash,
            @Value("${evpnc.auth.local-issuer.key-dir:}") String keyDir,
            @Value("${evpnc.auth.local-issuer.token-ttl-seconds:600}") long tokenTtlSeconds,
            Clock decisionClock) {
        this.authMode = Objects.requireNonNull(authMode, "authMode must not be null").trim();
        this.audience = Objects.requireNonNull(audience, "audience must not be null").trim();
        this.operatorUsername = Objects.requireNonNull(operatorUsername, "operatorUsername must not be null").trim();
        this.operatorPasswordHash = operatorPasswordHash == null ? "" : operatorPasswordHash.trim().toLowerCase(
                Locale.ROOT);
        this.tokenTtlSeconds = Math.max(60L, Math.min(900L, tokenTtlSeconds));
        this.clock = Objects.requireNonNull(decisionClock, "decisionClock must not be null");

        if ("local-issuer".equalsIgnoreCase(this.authMode)
                && "production".equalsIgnoreCase(envProfile)
                && !PublicOriginResolver.isLoopbackOrigin(publicBaseUrl)) {
            throw new IllegalStateException(
                    "local-issuer AUTH_MODE is forbidden when ENV_PROFILE=production on a non-loopback origin");
        }

        this.rsaSigningKey = loadOrGenerateRsaKey(keyDir);
        this.receiptSigningKey = loadOrGenerateEcKey(keyDir);
    }

    public boolean isLocalIssuerEnabled() {
        return "local-issuer".equalsIgnoreCase(authMode);
    }

    public Optional<TokenResponse> authenticateAndIssue(
            String username,
            String password,
            String tenantId,
            String issuerUrl) {
        if (!isLocalIssuerEnabled() || operatorPasswordHash.isBlank()) {
            return Optional.empty();
        }
        if (username == null || password == null || !operatorUsername.equals(username.trim())) {
            return Optional.empty();
        }
        if (!verifyPassword(password, operatorPasswordHash)) {
            return Optional.empty();
        }
        String normalizedTenant = (tenantId == null || tenantId.isBlank())
                ? "tr-evpnc-emsp-01"
                : tenantId.trim().toLowerCase(Locale.ROOT);
        String scopeString = String.join(" ", DEFAULT_SCOPES);
        Instant now = clock.instant();
        Instant expiresAt = now.plusSeconds(tokenTtlSeconds);

        JWTClaimsSet claims = new JWTClaimsSet.Builder()
                .issuer(issuerUrl)
                .subject(operatorUsername)
                .audience(audience)
                .issueTime(Date.from(now))
                .notBeforeTime(Date.from(now.minusSeconds(5)))
                .expirationTime(Date.from(expiresAt))
                .jwtID(UUID.randomUUID().toString())
                .claim("tenant_id", normalizedTenant)
                .claim("scope", scopeString)
                .build();

        try {
            SignedJWT jwt = new SignedJWT(
                    new JWSHeader.Builder(JWSAlgorithm.RS256)
                            .keyID(rsaSigningKey.getKeyID())
                            .type(JOSEObjectType.JWT)
                            .build(),
                    claims);
            jwt.sign(new RSASSASigner(rsaSigningKey));
            return Optional.of(new TokenResponse(
                    jwt.serialize(),
                    "Bearer",
                    tokenTtlSeconds,
                    scopeString,
                    issuerUrl));
        } catch (JOSEException ex) {
            throw new IllegalStateException("Failed signing local OIDC RS256 token", ex);
        }
    }

    public String signEs256Receipt(
            UUID grantId,
            String mandateId,
            String tenantId,
            String driverRef,
            String hubId,
            String purposeCode,
            Set<String> dataCategories,
            Instant grantedAt) {
        JWTClaimsSet claims = new JWTClaimsSet.Builder()
                .jwtID(grantId.toString())
                .issueTime(Date.from(grantedAt))
                .claim("receiptVersion", "ISO/IEC TS 27560")
                .claim("grantId", grantId.toString())
                .claim("mandateId", mandateId)
                .claim("tenantId", tenantId)
                .claim("driverRef", driverRef)
                .claim("hubId", hubId)
                .claim("purposeCode", purposeCode)
                .claim("dataCategories", List.copyOf(dataCategories))
                .build();
        try {
            SignedJWT jws = new SignedJWT(
                    new JWSHeader.Builder(JWSAlgorithm.ES256)
                            .keyID(receiptSigningKey.getKeyID())
                            .type(JOSEObjectType.JWT)
                            .build(),
                    claims);
            jws.sign(new ECDSASigner(receiptSigningKey));
            return jws.serialize();
        } catch (JOSEException ex) {
            throw new IllegalStateException("Failed signing ES256 ISO/IEC TS 27560 receipt", ex);
        }
    }

    public boolean verifyEs256Receipt(String serializedJws) {
        if (serializedJws == null || serializedJws.isBlank()) {
            return false;
        }
        try {
            SignedJWT jws = SignedJWT.parse(serializedJws);
            return JWSAlgorithm.ES256.equals(jws.getHeader().getAlgorithm())
                    && jws.verify(new ECDSAVerifier(receiptSigningKey.toPublicJWK()));
        } catch (ParseException | JOSEException ex) {
            return false;
        }
    }

    public Map<String, Object> jwkSetJson() {
        return new JWKSet(rsaSigningKey.toPublicJWK()).toJSONObject();
    }

    public RSAKey publicRsaKey() {
        return rsaSigningKey.toPublicJWK();
    }

    public static String hashPasswordPbkdf2(String rawPassword) {
        Objects.requireNonNull(rawPassword, "rawPassword must not be null");
        byte[] salt = new byte[16];
        SECURE_RANDOM.nextBytes(salt);
        byte[] derived = pbkdf2(rawPassword, salt, PBKDF2_ITERATIONS);
        return PBKDF2_PREFIX + ":" + PBKDF2_ITERATIONS + ":"
                + HexFormat.of().formatHex(salt) + ":" + HexFormat.of().formatHex(derived);
    }

    public static boolean verifyPassword(String rawPassword, String encodedHash) {
        if (rawPassword == null || encodedHash == null || encodedHash.isBlank()) {
            return false;
        }
        String[] parts = encodedHash.trim().split(":");
        if (parts.length != 4 || !PBKDF2_PREFIX.equalsIgnoreCase(parts[0])) {
            return false;
        }
        try {
            int iterations = Integer.parseInt(parts[1]);
            if (iterations < PBKDF2_MIN_ITERATIONS || iterations > 2_000_000) {
                return false;
            }
            byte[] salt = HexFormat.of().parseHex(parts[2]);
            byte[] expected = HexFormat.of().parseHex(parts[3]);
            if (salt.length < 16 || expected.length != PBKDF2_KEY_BITS / 8) {
                return false;
            }
            byte[] actual = pbkdf2(rawPassword, salt, iterations);
            return MessageDigest.isEqual(actual, expected);
        } catch (IllegalArgumentException ex) {
            return false;
        }
    }

    private static byte[] pbkdf2(String rawPassword, byte[] salt, int iterations) {
        PBEKeySpec spec = new PBEKeySpec(rawPassword.toCharArray(), salt, iterations, PBKDF2_KEY_BITS);
        try {
            SecretKeyFactory factory = SecretKeyFactory.getInstance(PBKDF2_ALGORITHM);
            return factory.generateSecret(spec).getEncoded();
        } catch (GeneralSecurityException ex) {
            throw new IllegalStateException("PBKDF2WithHmacSHA256 unavailable", ex);
        } finally {
            spec.clearPassword();
        }
    }

    private static RSAKey loadOrGenerateRsaKey(String keyDir) {
        if (keyDir != null && !keyDir.isBlank()) {
            Path path = Path.of(keyDir.trim(), "oidc-rsa.jwk.json");
            try {
                if (Files.isRegularFile(path)) {
                    return RSAKey.parse(Files.readString(path, StandardCharsets.UTF_8));
                }
                RSAKey generated = new RSAKeyGenerator(2048)
                        .keyID("con-local-" + UUID.randomUUID().toString().substring(0, 8))
                        .keyUse(KeyUse.SIGNATURE)
                        .algorithm(JWSAlgorithm.RS256)
                        .generate();
                Files.createDirectories(path.getParent());
                Files.writeString(path, generated.toJSONString(), StandardCharsets.UTF_8);
                return generated;
            } catch (IOException | ParseException | JOSEException ex) {
                throw new IllegalStateException("Failed loading or persisting RSA JWK in " + keyDir, ex);
            }
        }
        try {
            return new RSAKeyGenerator(2048)
                    .keyID("con-local-" + UUID.randomUUID().toString().substring(0, 8))
                    .keyUse(KeyUse.SIGNATURE)
                    .algorithm(JWSAlgorithm.RS256)
                    .generate();
        } catch (JOSEException ex) {
            throw new IllegalStateException("Failed generating ephemeral RSA key", ex);
        }
    }

    private static ECKey loadOrGenerateEcKey(String keyDir) {
        if (keyDir != null && !keyDir.isBlank()) {
            Path path = Path.of(keyDir.trim(), "receipt-es256.jwk.json");
            try {
                if (Files.isRegularFile(path)) {
                    return ECKey.parse(Files.readString(path, StandardCharsets.UTF_8));
                }
                ECKey generated = new ECKeyGenerator(Curve.P_256)
                        .keyID("con-receipt-" + UUID.randomUUID().toString().substring(0, 8))
                        .generate();
                Files.createDirectories(path.getParent());
                Files.writeString(path, generated.toJSONString(), StandardCharsets.UTF_8);
                return generated;
            } catch (IOException | ParseException | JOSEException ex) {
                throw new IllegalStateException("Failed loading or persisting ES256 JWK in " + keyDir, ex);
            }
        }
        try {
            return new ECKeyGenerator(Curve.P_256)
                    .keyID("con-receipt-" + UUID.randomUUID().toString().substring(0, 8))
                    .generate();
        } catch (JOSEException ex) {
            throw new IllegalStateException("Failed generating ephemeral EC P-256 key", ex);
        }
    }

    /**
     * Standard OAuth2 token response payload.
     */
    public record TokenResponse(
            String accessToken,
            String tokenType,
            long expiresIn,
            String scope,
            String issuer) {
    }
}
