package com.evpnc.consent.decision.tenant;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import com.evpnc.consent.decision.api.DecisionApiException;
import com.evpnc.consent.decision.api.TenantBrandingController;
import com.evpnc.consent.decision.config.DecisionConfiguration;
import com.evpnc.consent.decision.web.TenantPortalController;
import io.micrometer.core.instrument.simple.SimpleMeterRegistry;
import java.lang.reflect.Proxy;
import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Statement;
import java.sql.Timestamp;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicInteger;
import org.junit.jupiter.api.Test;
import org.springframework.http.HttpStatus;

/**
 * Unit tests for {@link PostgresTenantBrandingRepository}, {@link InMemoryTenantBrandingRepository},
 * {@link DecisionConfiguration} multi-tenant durability wiring, and {@link TenantPortalController}
 * rollback kill-switch ({@code CON-20}, {@code CON-93}).
 */
class PostgresTenantBrandingRepositoryTest {

    @Test
    void postgresRepositoryInitializesSchemaUpsertsFindsCountsAndForbidsClear() {
        List<String> executedSql = new ArrayList<>();
        Instant t1 = Instant.parse("2027-01-02T09:00:00Z");
        TenantBranding expected = new TenantBranding(
                "emsp-alpha",
                "Alpha Charge",
                "#0A4D68",
                "#05BFDB",
                "https://cdn.alpha.example/logo.svg",
                "privacy@alpha.example",
                "https://alpha.example/kvkk",
                1L,
                t1);

        Connection conn = stubConnection(executedSql, expected, true, 1, false, false);
        PostgresTenantBrandingRepository repo = new PostgresTenantBrandingRepository(() -> conn);

        repo.initializeSchema();
        assertThat(executedSql).hasSize(2);
        assertThat(executedSql.get(0)).contains("pg_advisory_xact_lock");
        assertThat(executedSql.get(1))
                .contains("CREATE TABLE IF NOT EXISTS public.tenant_branding")
                .contains("CHECK (char_length(tenant_id) >= 2)")
                .contains("CHECK (primary_color ~ '^#[0-9A-F]{6}$')")
                .contains("CHECK (accent_color ~ '^#[0-9A-F]{6}$')");

        TenantBranding stored = repo.upsert(expected);
        assertThat(stored).isEqualTo(expected);
        assertThat(executedSql.getLast()).contains("ON CONFLICT (tenant_id) DO UPDATE");
        assertThat(executedSql.getLast()).contains("IS NOT DISTINCT FROM");

        // Nullable legalNoticeUrl path.
        TenantBranding withoutLegal = new TenantBranding(
                "emsp-alpha", "Alpha Charge", "#0A4D68", "#05BFDB",
                "https://cdn.alpha.example/logo.svg", "privacy@alpha.example", null, 1L, t1);
        assertThat(repo.upsert(withoutLegal)).isEqualTo(expected);

        assertThat(repo.findByTenantId("emsp-alpha")).contains(expected);
        assertThat(repo.findByTenantId(" ")).isEmpty();
        assertThat(repo.count()).isEqualTo(1);

        assertThatThrownBy(repo::clear).isInstanceOf(UnsupportedOperationException.class);
        repo.close();

        // Empty result-set paths fail closed on upsert and return empty/0 on reads.
        Connection emptyConn = stubConnection(new ArrayList<>(), expected, false, 0, false, false);
        PostgresTenantBrandingRepository emptyRepo = new PostgresTenantBrandingRepository(() -> emptyConn);
        assertThat(emptyRepo.findByTenantId("emsp-missing")).isEmpty();
        assertThat(emptyRepo.count()).isZero();
        assertThatThrownBy(() -> emptyRepo.upsert(expected))
                .isInstanceOf(IllegalStateException.class)
                .hasMessageContaining("returned no row");
    }

    @Test
    void postgresRepositoryHandlesDdlRollbackAndSqlErrorsFailClosed() {
        List<String> sql = new ArrayList<>();
        Instant now = Instant.parse("2027-01-02T09:00:00Z");
        TenantBranding sample = new TenantBranding(
                "emsp-alpha", "Alpha", "#0A4D68", "#05BFDB",
                "https://cdn.alpha.example/logo.svg", "privacy@alpha.example", null, 1L, now);

        Connection failingDdlConn = stubConnection(sql, sample, false, 0, true, true);
        PostgresTenantBrandingRepository failingDdlRepo =
                new PostgresTenantBrandingRepository(() -> failingDdlConn);
        assertThatThrownBy(failingDdlRepo::initializeSchema)
                .isInstanceOf(IllegalStateException.class)
                .hasMessageContaining("schema");

        PostgresTenantBrandingRepository broken = new PostgresTenantBrandingRepository(() -> {
            throw new SQLException("db unavailable");
        });
        assertThatThrownBy(broken::initializeSchema).isInstanceOf(IllegalStateException.class);
        assertThatThrownBy(() -> broken.upsert(sample)).isInstanceOf(IllegalStateException.class);
        assertThatThrownBy(() -> broken.findByTenantId("emsp-alpha")).isInstanceOf(IllegalStateException.class);
        assertThatThrownBy(broken::count).isInstanceOf(IllegalStateException.class);

        assertThatThrownBy(() -> new PostgresTenantBrandingRepository(" ", "user", "pass"))
                .isInstanceOf(IllegalStateException.class)
                .hasMessageContaining("DATABASE_URL");
        assertThatThrownBy(() -> new PostgresTenantBrandingRepository("jdbc:mysql://db-host:3306/evpnc", "u", "p"))
                .isInstanceOf(IllegalArgumentException.class)
                .hasMessageContaining("jdbc:postgresql:");

        com.zaxxer.hikari.HikariConfig cfg = PostgresTenantBrandingRepository.buildHikariConfig(
                "jdbc:postgresql://db-host:5432/evpnc_consent", "evpnc", "secret");
        assertThat(cfg.getJdbcUrl()).isEqualTo("jdbc:postgresql://db-host:5432/evpnc_consent");
        assertThat(cfg.getUsername()).isEqualTo("evpnc");
        assertThat(cfg.getPoolName()).isEqualTo("con-decision-tenant-branding-hikari");
        assertThat(cfg.getMaximumPoolSize()).isEqualTo(6);
        assertThat(cfg.getDataSourceProperties().getProperty("prepareThreshold")).isEqualTo("0");

        com.zaxxer.hikari.HikariConfig nullCredsCfg = PostgresTenantBrandingRepository.buildHikariConfig(
                "jdbc:postgresql://db-host:5432/evpnc_consent", null, null);
        assertThat(nullCredsCfg.getUsername()).isEmpty();
        assertThat(nullCredsCfg.getPassword()).isEmpty();
    }

    @Test
    void inMemoryRepositoryEnforcesBoundedCapacityAndDecisionConfigurationFailsClosed() {
        Instant t1 = Instant.parse("2027-01-02T09:00:00Z");
        Instant t2 = Instant.parse("2027-01-02T09:05:00Z");
        InMemoryTenantBrandingRepository bounded = new InMemoryTenantBrandingRepository(1);
        TenantBranding alpha = new TenantBranding(
                "emsp-alpha", "Alpha", "#0A4D68", "#05BFDB",
                "https://cdn.alpha.example/logo.svg", "ops@alpha.example", null, 1L, t1);
        TenantBranding alphaUpdated = new TenantBranding(
                "emsp-alpha", "Alpha Two", "#0A4D68", "#05BFDB",
                "https://cdn.alpha.example/logo.svg", "ops@alpha.example", null, 1L, t2);
        TenantBranding beta = new TenantBranding(
                "emsp-beta", "Beta", "#112233", "#445566",
                "https://cdn.beta.example/logo.svg", "ops@beta.example", null, 1L, t1);

        assertThat(bounded.upsert(alpha).version()).isEqualTo(1L);
        assertThat(bounded.upsert(alphaUpdated).version()).isEqualTo(2L);
        assertThat(bounded.findByTenantId(" ")).isEmpty();
        assertThatThrownBy(() -> bounded.upsert(beta))
                .isInstanceOf(DecisionApiException.class)
                .hasMessageContaining("capacity");
        bounded.close();

        TenantBrandingStore defaultStore = new TenantBrandingStore();
        assertThat(defaultStore.count()).isZero();
        assertThatThrownBy(() -> new TenantBranding(
                "emsp-alpha", "Alpha", "#0A4D68", "#05BFDB",
                "https://cdn.alpha.example/logo.svg", "ops@alpha.example", null, 0L, t1))
                .isInstanceOf(IllegalArgumentException.class);

        // DecisionConfiguration fail-closed and Postgres factory wiring checks.
        List<String> ddlSql = new ArrayList<>();
        Connection ddlConn = stubConnection(ddlSql, alpha, true, 0, false, false);
        AtomicBoolean factoryCalled = new AtomicBoolean(false);
        DecisionConfiguration config = new DecisionConfiguration() {
            @Override
            protected PostgresTenantBrandingRepository createPostgresTenantBrandingRepository(
                    String url, String user, String pass) {
                factoryCalled.set(true);
                return new PostgresTenantBrandingRepository(() -> ddlConn);
            }
        };

        assertThat(config.tenantBrandingRepository("", "", "", false, "local", 100))
                .isInstanceOf(InMemoryTenantBrandingRepository.class);
        assertThatThrownBy(() -> config.tenantBrandingRepository("", "", "", true, "local", 100))
                .isInstanceOf(IllegalStateException.class)
                .hasMessageContaining("DATABASE_URL");
        assertThatThrownBy(() -> config.tenantBrandingRepository("", "", "", false, "production", 100))
                .isInstanceOf(IllegalStateException.class)
                .hasMessageContaining("DATABASE_URL");
        assertThatThrownBy(() -> config.tenantBrandingRepository("", "", "", false, "prod", 100))
                .isInstanceOf(IllegalStateException.class)
                .hasMessageContaining("DATABASE_URL");

        TenantBrandingRepository pgRepo = config.tenantBrandingRepository(
                "jdbc:postgresql://db-host:5432/evpnc", "evpnc", "pass", true, "production", 100);
        assertThat(factoryCalled).isTrue();
        assertThat(pgRepo).isInstanceOf(PostgresTenantBrandingRepository.class);
        assertThat(ddlSql).hasSize(2);
    }

    @Test
    void portalKillSwitchFailsClosedAndFingerprintAvoidsDelimiterCollision() {
        TenantBrandingStore store = new TenantBrandingStore();
        SimpleMeterRegistry metrics = new SimpleMeterRegistry();
        TenantPortalController disabledPortal = new TenantPortalController(store, false, metrics);

        assertThatThrownBy(() -> disabledPortal.renderTenantPortal("emsp-alpha"))
                .isInstanceOf(DecisionApiException.class)
                .satisfies(ex -> {
                    DecisionApiException apiEx = (DecisionApiException) ex;
                    assertThat(apiEx.status()).isEqualTo(HttpStatus.SERVICE_UNAVAILABLE);
                    assertThat(apiEx.code()).isEqualTo(TenantPortalController.CODE_PORTAL_DISABLED);
                });

        TenantBrandingRequest r1 = new TenantBrandingRequest(
                "Alpha|Beta", "#0A4D68", "#05BFDB",
                "https://cdn.alpha.example/logo.svg", "ops@alpha.example", null);
        TenantBrandingRequest r2 = new TenantBrandingRequest(
                "Alpha", "Beta|#0A4D68", "#05BFDB",
                "https://cdn.alpha.example/logo.svg", "ops@alpha.example", null);
        assertThat(TenantBrandingController.buildFingerprint("emsp-alpha", r1))
                .isNotEqualTo(TenantBrandingController.buildFingerprint("emsp-alpha", r2));
        assertThat(TenantBrandingController.buildFingerprint("emsp-alpha", null))
                .contains("null;");

        // Direct controller boundary & Micrometer counter defense-in-depth checks.
        SimpleMeterRegistry ctrlMetrics = new SimpleMeterRegistry();
        com.evpnc.consent.decision.projection.ConsentReadModelStore readModel =
                new com.evpnc.consent.decision.projection.ConsentReadModelStore(
                        new com.evpnc.consent.decision.cache.BoundedDecisionCache(
                                10, java.time.Clock.systemUTC()));
        com.evpnc.consent.decision.persistence.PostgresRedisConsentStore consentStore =
                new com.evpnc.consent.decision.persistence.PostgresRedisConsentStore(
                        readModel, "", "", "", false, "");
        com.evpnc.consent.decision.shared.CommandIdempotencyCache idem =
                new com.evpnc.consent.decision.shared.CommandIdempotencyCache(
                        true, 10, 60L, java.time.Clock.systemUTC(), ctrlMetrics);
        TenantBrandingController controller = new TenantBrandingController(
                store, consentStore, idem, java.time.Clock.systemUTC(), null);
        assertThatThrownBy(() -> controller.getBranding("emsp-beta", "emsp-alpha"))
                .isInstanceOf(DecisionApiException.class)
                .satisfies(ex -> assertThat(((DecisionApiException) ex).status()).isEqualTo(HttpStatus.FORBIDDEN));
        assertThatThrownBy(() -> controller.getBranding("emsp-alpha", " "))
                .isInstanceOf(DecisionApiException.class)
                .satisfies(ex -> assertThat(((DecisionApiException) ex).status()).isEqualTo(HttpStatus.BAD_REQUEST));

        assertThat(TenantPortalController.escapeHtml("<script>&\"'</script>"))
                .isEqualTo("&lt;script&gt;&amp;&quot;&#39;&lt;/script&gt;");
        assertThat(TenantPortalController.escapeHtml(null)).isEmpty();

        // Cover RFC 9457 DecisionExceptionHandler edge handlers (IllegalArgumentException, unexpected error).
        com.evpnc.consent.decision.api.DecisionExceptionHandler handler =
                new com.evpnc.consent.decision.api.DecisionExceptionHandler(java.time.Clock.systemUTC());
        org.springframework.mock.web.MockHttpServletRequest req =
                new org.springframework.mock.web.MockHttpServletRequest("GET", "/v1/tenants/emsp-alpha/branding");
        assertThat(handler.handleIllegalArgument(new IllegalArgumentException("bad arg"), req)
                .getStatusCode()).isEqualTo(HttpStatus.BAD_REQUEST);
        assertThat(handler.handleIllegalArgument(new IllegalArgumentException(" "), req)
                .getStatusCode()).isEqualTo(HttpStatus.BAD_REQUEST);
        assertThat(handler.handleUnexpected(new RuntimeException("boom"), req)
                .getStatusCode()).isEqualTo(HttpStatus.INTERNAL_SERVER_ERROR);
    }

    private static Connection stubConnection(
            List<String> executedSql,
            TenantBranding row,
            boolean hasRow,
            int countValue,
            boolean failDdl,
            boolean failRollbackAndAutoCommit) {
        PreparedStatement ps = (PreparedStatement) Proxy.newProxyInstance(
                PostgresTenantBrandingRepositoryTest.class.getClassLoader(),
                new Class<?>[] {PreparedStatement.class},
                (proxy, method, args) -> switch (method.getName()) {
                    case "executeQuery" -> stubResultSet(row, hasRow, countValue);
                    case "close" -> null;
                    default -> defaultReturn(method.getReturnType());
                });

        Statement st = (Statement) Proxy.newProxyInstance(
                PostgresTenantBrandingRepositoryTest.class.getClassLoader(),
                new Class<?>[] {Statement.class},
                (proxy, method, args) -> switch (method.getName()) {
                    case "execute" -> {
                        executedSql.add(String.valueOf(args[0]));
                        if (failDdl) {
                            throw new SQLException("ddl syntax failure");
                        }
                        yield true;
                    }
                    case "executeQuery" -> {
                        executedSql.add(String.valueOf(args[0]));
                        yield stubResultSet(row, hasRow, countValue);
                    }
                    case "close" -> null;
                    default -> defaultReturn(method.getReturnType());
                });

        return (Connection) Proxy.newProxyInstance(
                PostgresTenantBrandingRepositoryTest.class.getClassLoader(),
                new Class<?>[] {Connection.class},
                (proxy, method, args) -> switch (method.getName()) {
                    case "getAutoCommit" -> true;
                    case "setAutoCommit" -> {
                        if (failRollbackAndAutoCommit && Boolean.TRUE.equals(args[0])) {
                            throw new SQLException("restore autocommit failed");
                        }
                        yield null;
                    }
                    case "rollback" -> {
                        if (failRollbackAndAutoCommit) {
                            throw new SQLException("rollback failed");
                        }
                        yield null;
                    }
                    case "commit", "close" -> null;
                    case "createStatement" -> st;
                    case "prepareStatement" -> {
                        executedSql.add(String.valueOf(args[0]));
                        yield ps;
                    }
                    default -> defaultReturn(method.getReturnType());
                });
    }

    private static ResultSet stubResultSet(TenantBranding row, boolean hasRow, int countValue) {
        AtomicInteger idx = new AtomicInteger(0);
        return (ResultSet) Proxy.newProxyInstance(
                PostgresTenantBrandingRepositoryTest.class.getClassLoader(),
                new Class<?>[] {ResultSet.class},
                (proxy, method, args) -> switch (method.getName()) {
                    case "next" -> hasRow && idx.getAndIncrement() == 0;
                    case "getString" -> switch (String.valueOf(args[0])) {
                        case "tenant_id" -> row.tenantId();
                        case "display_name" -> row.displayName();
                        case "primary_color" -> row.primaryColor();
                        case "accent_color" -> row.accentColor();
                        case "logo_url" -> row.logoUrl();
                        case "support_email" -> row.supportEmail();
                        case "legal_notice_url" -> row.legalNoticeUrl();
                        default -> null;
                    };
                    case "getLong" -> row.version();
                    case "getInt" -> countValue;
                    case "getTimestamp" -> Timestamp.from(row.updatedAt());
                    case "close" -> null;
                    default -> defaultReturn(method.getReturnType());
                });
    }

    private static Object defaultReturn(Class<?> returnType) {
        if (returnType == boolean.class) {
            return false;
        }
        if (returnType == int.class || returnType == long.class) {
            return 0;
        }
        return null;
    }
}
