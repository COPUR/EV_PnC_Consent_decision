package com.evpnc.consent.decision.journey;

import static org.assertj.core.api.Assertions.assertThat;

import com.evpnc.consent.decision.auth.BearerJwtAuthFilter;
import com.evpnc.consent.decision.auth.LocalOidcIssuerService;
import com.evpnc.consent.decision.web.PublicOriginResolver;
import com.nimbusds.jose.JOSEObjectType;
import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.JWSHeader;
import com.nimbusds.jose.crypto.RSASSASigner;
import com.nimbusds.jose.jwk.JWKSet;
import com.nimbusds.jose.jwk.KeyUse;
import com.nimbusds.jose.jwk.RSAKey;
import com.nimbusds.jose.jwk.gen.RSAKeyGenerator;
import com.nimbusds.jwt.JWTClaimsSet;
import com.nimbusds.jwt.SignedJWT;
import com.sun.net.httpserver.HttpServer;
import java.io.IOException;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Clock;
import java.time.Instant;
import java.util.Date;
import java.util.List;
import java.util.Locale;
import java.util.UUID;
import java.util.regex.Pattern;
import java.util.stream.Stream;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.springframework.mock.web.MockFilterChain;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.mock.web.MockHttpServletResponse;
import tools.jackson.databind.ObjectMapper;

/**
 * Locked acceptance test for CON Golden Principles Additions
 * (RULE-DB-14, RULE-DB-07 addendum, RULE-SEC-10, RULE-SEC-11).
 */
class GoldenPrinciplesAdditionsLockedTest {

    private static final Pattern SESSION_STATE_BAN = Pattern.compile(
            "(?i)\\b(SET\\s+LOCAL\\s+app\\.|LISTEN\\s+[a-z_]|NOTIFY\\s+[a-z_]|pg_advisory_lock\\s*\\()");

    @Test
    void ruleSec11FailClosedTenantResolutionRejectsAbsentAndMalformedTenants(@TempDir Path keyDir)
            throws Exception {
        RSAKey key = new RSAKeyGenerator(2048)
                .keyID("locked-con-k1")
                .keyUse(KeyUse.SIGNATURE)
                .generate();
        byte[] jwksBytes = new JWKSet(key.toPublicJWK()).toString().getBytes(StandardCharsets.UTF_8);
        HttpServer jwksServer = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        jwksServer.createContext("/jwks.json", ex -> {
            ex.getResponseHeaders().add("Content-Type", "application/json");
            ex.sendResponseHeaders(200, jwksBytes.length);
            ex.getResponseBody().write(jwksBytes);
            ex.close();
        });
        jwksServer.start();
        try {
            String jwksUrl = "http://127.0.0.1:" + jwksServer.getAddress().getPort() + "/jwks.json";
            PublicOriginResolver resolver = new PublicOriginResolver("http://127.0.0.1:18100");
            LocalOidcIssuerService issuer = new LocalOidcIssuerService(
                    "local-issuer", "local", "http://127.0.0.1:18100",
                    "evpnc-consent-decision", "operator", "", keyDir.toString(),
                    600L, Clock.systemUTC());
            BearerJwtAuthFilter filter = new BearerJwtAuthFilter(
                    issuer, resolver, new ObjectMapper(), Clock.systemUTC(),
                    "evpnc-consent-decision", "https://issuer.local", jwksUrl);

            Instant now = Instant.now();
            String tokenWithoutTenant = signJwt(key, now, null);
            MockHttpServletRequest missingTenantReq = new MockHttpServletRequest(
                    "POST", "/v1/decisions/evaluate");
            missingTenantReq.addHeader("Authorization", "Bearer " + tokenWithoutTenant);
            MockHttpServletResponse missingTenantRes = new MockHttpServletResponse();
            filter.doFilter(missingTenantReq, missingTenantRes, new MockFilterChain());
            assertThat(missingTenantRes.getStatus())
                    .as("RULE-SEC-11: request with absent tenant_id claim and absent X-Tenant-Id must fail closed 403")
                    .isEqualTo(403);

            String malformedToken = signJwt(key, now, "not-a-valid-uuid!!!");
            MockHttpServletRequest malformedReq = new MockHttpServletRequest(
                    "POST", "/v1/decisions/evaluate");
            malformedReq.addHeader("Authorization", "Bearer " + malformedToken);
            malformedReq.addHeader("X-Tenant-Id", "not-a-valid-uuid!!!");
            MockHttpServletResponse malformedRes = new MockHttpServletResponse();
            filter.doFilter(malformedReq, malformedRes, new MockFilterChain());
            assertThat(malformedRes.getStatus())
                    .as("RULE-SEC-11: malformed tenant id must be rejected with 403")
                    .isEqualTo(403);
        } finally {
            jwksServer.stop(0);
        }
    }

    @Test
    void ruleDb14RlsCompositeSchemaAndParameterizedSetConfigAreEnforced() throws IOException {
        Path root = Path.of("").toAbsolutePath();
        String allMigrations = concatMatching(root.resolve("src/main/resources/db/migration"), ".sql");
        assertThat(allMigrations)
                .as("RULE-DB-14: SQL migrations under src/main/resources/db/migration must exist")
                .isNotBlank();
        assertThat(allMigrations.toUpperCase(Locale.ROOT))
                .contains("NOSUPERUSER")
                .contains("NOBYPASSRLS")
                .contains("ENABLE ROW LEVEL SECURITY")
                .contains("FORCE ROW LEVEL SECURITY");
        assertThat(allMigrations)
                .contains("NULLIF(current_setting('app.current_tenant', true), '')::uuid");
        assertThat(allMigrations.toLowerCase(Locale.ROOT))
                .as("RULE-DB-14: composite (tenant_id, ...) primary keys must be declared")
                .contains("primary key (tenant_id,");

        String javaSrc = concatMatching(root.resolve("src/main/java"), ".java");
        assertThat(javaSrc)
                .as("RULE-DB-14: runtime persistence must call parameterized set_config('app.current_tenant', ...)")
                .contains("set_config('app.current_tenant'");
        assertThat(SESSION_STATE_BAN.matcher(javaSrc).find())
                .as("RULE-DB-14/DB-07: string-built SET LOCAL, LISTEN/NOTIFY, or session advisory lock forbidden")
                .isFalse();
    }

    @Test
    void ruleDb07AddendumAndRuleSec10PoolingTlsAndAuditAreConfigured() throws IOException {
        Path root = Path.of("").toAbsolutePath();
        String configAndInfra = concatFiles(List.of(
                root.resolve("src/main/resources/application.properties"),
                root.resolve("compose.yml"),
                root.resolve(".env.example")));
        String deployFiles = concatMatching(root.resolve("deploy"), ".ini")
                + "\n" + concatMatching(root.resolve("deploy"), ".yml")
                + "\n" + concatMatching(root.resolve("deploy"), ".yaml");
        String combinedConfig = configAndInfra + "\n" + deployFiles;

        assertThat(combinedConfig)
                .as("RULE-DB-07 addendum: PostgreSQL TLS verify-full must be enforced")
                .contains("verify-full");
        assertThat(combinedConfig)
                .as("RULE-DB-07 addendum: PgBouncer transaction pooling must be configured")
                .contains("pool_mode");
        boolean preparedCompat = combinedConfig.contains("prepareThreshold=0")
                || combinedConfig.contains("max_prepared_statements");
        assertThat(preparedCompat)
                .as("RULE-DB-07 addendum: prepareThreshold=0 or max_prepared_statements required")
                .isTrue();

        String migrationsAndJava = concatMatching(root.resolve("src/main/resources/db/migration"), ".sql")
                + "\n" + concatMatching(root.resolve("src/main/java"), ".java");
        boolean auditTrailConfigured = migrationsAndJava.toLowerCase(Locale.ROOT).contains("pgaudit")
                || (migrationsAndJava.contains("REQUIRES_NEW")
                        && migrationsAndJava.toLowerCase(Locale.ROOT).contains("audit"));
        assertThat(auditTrailConfigured)
                .as("RULE-SEC-10/RULE-DB-12: pgAudit extension or REQUIRES_NEW compliance audit hook required")
                .isTrue();
    }

    private static String signJwt(RSAKey key, Instant now, String tenantClaim) throws Exception {
        JWTClaimsSet.Builder claims = new JWTClaimsSet.Builder()
                .issuer("https://issuer.local")
                .subject("subject-" + UUID.randomUUID())
                .audience("evpnc-consent-decision")
                .notBeforeTime(Date.from(now.minusSeconds(10)))
                .expirationTime(Date.from(now.plusSeconds(300)))
                .claim("scope", "consent:decisions:evaluate");
        if (tenantClaim != null) {
            claims.claim("tenant_id", tenantClaim);
        }
        SignedJWT jwt = new SignedJWT(
                new JWSHeader.Builder(JWSAlgorithm.RS256)
                        .keyID(key.getKeyID())
                        .type(JOSEObjectType.JWT)
                        .build(),
                claims.build());
        jwt.sign(new RSASSASigner(key));
        return jwt.serialize();
    }

    private static String concatMatching(Path dir, String suffix) throws IOException {
        if (!Files.isDirectory(dir)) {
            return "";
        }
        StringBuilder sb = new StringBuilder();
        try (Stream<Path> walk = Files.walk(dir)) {
            List<Path> paths = walk.filter(Files::isRegularFile)
                    .filter(p -> p.getFileName().toString().endsWith(suffix))
                    .sorted()
                    .toList();
            for (Path p : paths) {
                sb.append(Files.readString(p, StandardCharsets.UTF_8)).append('\n');
            }
        }
        return sb.toString();
    }

    private static String concatFiles(List<Path> paths) throws IOException {
        StringBuilder sb = new StringBuilder();
        for (Path p : paths) {
            if (Files.isRegularFile(p)) {
                sb.append(Files.readString(p, StandardCharsets.UTF_8)).append('\n');
            }
        }
        return sb.toString();
    }
}
