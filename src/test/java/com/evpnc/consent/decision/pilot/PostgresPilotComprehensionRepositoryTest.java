package com.evpnc.consent.decision.pilot;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import com.evpnc.consent.decision.config.DecisionConfiguration;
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
import java.util.Optional;
import java.util.UUID;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicInteger;
import org.junit.jupiter.api.Test;

/**
 * Unit tests for durable append-only {@link PostgresPilotComprehensionRepository},
 * {@link InMemoryPilotComprehensionRepository}, and fail-closed {@link DecisionConfiguration} wiring (T-RC-16).
 */
class PostgresPilotComprehensionRepositoryTest {

    private static final Instant NOW = Instant.parse("2026-12-30T18:00:00Z");

    @Test
    void rc16InitializesAppendOnlySchemaSavesFindsListsAndWrapsSqlErrors() {
        List<String> sqls = new ArrayList<>();
        UUID runId = UUID.randomUUID();
        AtomicInteger rowMode = new AtomicInteger(1);
        AtomicBoolean failExecute = new AtomicBoolean(false);
        AtomicBoolean rollbackCalled = new AtomicBoolean(false);
        PostgresPilotComprehensionRepository repo = new PostgresPilotComprehensionRepository(
                () -> stubConn(sqls, rowMode, failExecute, rollbackCalled, runId, NOW));

        repo.initializeSchema();
        assertThat(sqls).hasSize(5);
        assertThat(sqls.get(0)).contains("pg_advisory_xact_lock");
        assertThat(sqls.get(1)).contains("CREATE TABLE IF NOT EXISTS public.pilot_comprehension_runs");
        assertThat(sqls.get(2)).contains("idx_pilot_comprehension_tenant_recorded");
        assertThat(sqls.get(3)).contains("forbid_pilot_comprehension_mutation");
        assertThat(sqls.get(4)).contains("BEFORE UPDATE OR DELETE", "BEFORE TRUNCATE");

        ComprehensionTestResult sample = sampleResult(runId, "tr-evpnc-emsp-01", "cohort-pg-01");
        assertThat(repo.save(sample)).isEqualTo(sample);
        assertThat(sqls.getLast()).contains("INSERT INTO public.pilot_comprehension_runs")
                .doesNotContain("DO UPDATE");

        Optional<ComprehensionTestResult> found = repo.findById(runId);
        assertThat(found).contains(sample);

        rowMode.set(0);
        assertThat(repo.findById(UUID.randomUUID())).isEmpty();

        rowMode.set(1);
        List<ComprehensionTestResult> listed = repo.findByTenant("TR-EVPNC-EMSP-01", 50);
        assertThat(listed).containsExactly(sample);
        assertThat(sqls.getLast()).contains("WHERE tenant_id = ?").contains("LIMIT ?");

        repo.close();

        // DDL failure triggers rollback and fails closed with IllegalStateException
        failExecute.set(true);
        assertThatThrownBy(repo::initializeSchema)
                .isInstanceOf(IllegalStateException.class)
                .hasMessageContaining("Failed initializing PostgreSQL pilot comprehension schema");
        assertThat(rollbackCalled).isTrue();

        // Rollback and restoreAutoCommit SQL failures are logged without masking original DDL failure
        PostgresPilotComprehensionRepository brokenRollback = new PostgresPilotComprehensionRepository(
                () -> failingCleanupConn());
        assertThatThrownBy(brokenRollback::initializeSchema)
                .isInstanceOf(IllegalStateException.class)
                .hasMessageContaining("Failed initializing PostgreSQL pilot comprehension schema");

        assertThatThrownBy(() -> new PostgresPilotComprehensionRepository("", "", ""))
                .isInstanceOf(IllegalStateException.class)
                .hasMessageContaining("DATABASE_URL");
        assertThatThrownBy(() -> new PostgresPilotComprehensionRepository(null, "", ""))
                .isInstanceOf(IllegalStateException.class);

        PostgresPilotComprehensionRepository failing = new PostgresPilotComprehensionRepository(() -> {
            throw new SQLException("postgres unreachable");
        });
        assertThatThrownBy(failing::initializeSchema).isInstanceOf(IllegalStateException.class);
        assertThatThrownBy(() -> failing.save(sample)).isInstanceOf(IllegalStateException.class);
        assertThatThrownBy(() -> failing.findById(runId)).isInstanceOf(IllegalStateException.class);
        assertThatThrownBy(() -> failing.findByTenant("tr-evpnc-emsp-01", 10))
                .isInstanceOf(IllegalStateException.class);
    }

    @Test
    void rc16InMemoryRepositoryIsAppendOnlyBoundedAndTenantIsolated() {
        assertThatThrownBy(() -> new InMemoryPilotComprehensionRepository(0))
                .isInstanceOf(IllegalArgumentException.class);

        InMemoryPilotComprehensionRepository repo = new InMemoryPilotComprehensionRepository(2);
        UUID id1 = UUID.randomUUID();
        UUID id2 = UUID.randomUUID();
        UUID id3 = UUID.randomUUID();
        ComprehensionTestResult r1 = sampleResult(id1, "tenant-a", "c1");
        ComprehensionTestResult r2 = sampleResult(id2, "tenant-b", "c2");
        ComprehensionTestResult r3 = sampleResult(id3, "tenant-a", "c3");

        assertThat(repo.save(r1)).isEqualTo(r1);
        assertThatThrownBy(() -> repo.save(r1))
                .isInstanceOf(IllegalStateException.class)
                .hasMessageContaining("append-only");

        repo.save(r2);
        assertThat(repo.findById(id1)).contains(r1);
        assertThat(repo.findByTenant("TENANT-A", 10)).containsExactly(r1);
        assertThat(repo.findByTenant("tenant-b", 10)).containsExactly(r2);

        repo.save(r3);
        assertThat(repo.findById(id1)).isEmpty();
        assertThat(repo.findByTenant("tenant-a", 10)).containsExactly(r3);

        repo.clear();
        assertThat(repo.findByTenant("tenant-a", 10)).isEmpty();
        repo.close();
    }

    @Test
    void rc16DecisionConfigurationFailsClosedWhenDatabaseRequiredOrProductionProfileWithoutUrl() {
        DecisionConfiguration cfg = new DecisionConfiguration();
        PilotComprehensionConfig pilotCfg = new PilotComprehensionConfig(20, 80.0, 100);

        assertThatThrownBy(() -> cfg.pilotComprehensionRepository(pilotCfg, "", "", "", true, "local"))
                .isInstanceOf(IllegalStateException.class)
                .hasMessageContaining("DATABASE_URL");
        assertThatThrownBy(() -> cfg.pilotComprehensionRepository(pilotCfg, " ", "", "", false, "production"))
                .isInstanceOf(IllegalStateException.class)
                .hasMessageContaining("DATABASE_URL");
        assertThatThrownBy(() -> cfg.pilotComprehensionRepository(pilotCfg, null, "", "", false, "prod"))
                .isInstanceOf(IllegalStateException.class)
                .hasMessageContaining("DATABASE_URL");

        PilotComprehensionRepository localRepo = cfg.pilotComprehensionRepository(
                pilotCfg, "", "", "", false, "local");
        assertThat(localRepo).isInstanceOf(InMemoryPilotComprehensionRepository.class);
        localRepo.close();

        assertThatThrownBy(() -> cfg.pilotComprehensionRepository(
                pilotCfg, "jdbc:invalid://unreachable/test", "user", "pass", true, "production"))
                .isInstanceOf(RuntimeException.class);
    }

    @Test
    void rc16DecisionConfigurationInitializesAndReturnsPostgresRepositoryWhenDatabaseUrlProvided() {
        List<String> sqls = new ArrayList<>();
        UUID runId = UUID.randomUUID();
        AtomicInteger rowMode = new AtomicInteger(1);
        AtomicBoolean failExecute = new AtomicBoolean(false);
        AtomicBoolean rollbackCalled = new AtomicBoolean(false);
        DecisionConfiguration cfg = new DecisionConfiguration() {
            @Override
            protected PostgresPilotComprehensionRepository createPostgresPilotComprehensionRepository(
                    String url, String user, String pass) {
                assertThat(url).isEqualTo("jdbc:postgresql://postgres:5432/evpnc_consent");
                assertThat(user).isEqualTo("evpnc");
                return new PostgresPilotComprehensionRepository(
                        () -> stubConn(sqls, rowMode, failExecute, rollbackCalled, runId, NOW));
            }
        };

        PilotComprehensionConfig pilotCfg = new PilotComprehensionConfig(20, 80.0, 100);
        PilotComprehensionRepository repo = cfg.pilotComprehensionRepository(
                pilotCfg, "jdbc:postgresql://postgres:5432/evpnc_consent", "evpnc", "test-pass", true, "production");
        try {
            assertThat(repo).isInstanceOf(PostgresPilotComprehensionRepository.class);
            assertThat(sqls).hasSize(5);
            assertThat(sqls.get(0)).contains("pg_advisory_xact_lock");
            assertThat(sqls.get(4)).contains("BEFORE UPDATE OR DELETE", "BEFORE TRUNCATE");
        } finally {
            repo.close();
        }
    }

    private static Connection failingCleanupConn() {
        ClassLoader cl = PostgresPilotComprehensionRepositoryTest.class.getClassLoader();
        Statement failingStmt = (Statement) Proxy.newProxyInstance(
                cl, new Class<?>[] {Statement.class}, (p, m, a) -> {
                    if ("execute".equals(m.getName())) {
                        throw new SQLException("DDL execute error");
                    }
                    return defaultVal(m.getReturnType());
                });
        AtomicBoolean setAutoCommitFirst = new AtomicBoolean(true);
        return (Connection) Proxy.newProxyInstance(
                cl, new Class<?>[] {Connection.class}, (p, m, a) -> switch (m.getName()) {
                    case "createStatement" -> failingStmt;
                    case "getAutoCommit" -> true;
                    case "rollback" -> throw new SQLException("rollback error");
                    case "setAutoCommit" -> {
                        if (!setAutoCommitFirst.getAndSet(false)) {
                            throw new SQLException("restore autocommit error");
                        }
                        yield null;
                    }
                    default -> defaultVal(m.getReturnType());
                });
    }

    private static ComprehensionTestResult sampleResult(UUID runId, String tenantId, String cohortId) {
        return new ComprehensionTestResult(
                runId,
                tenantId,
                cohortId,
                "v1.0",
                PilotComprehensionService.EVIDENCE_CODE,
                PilotComprehensionService.WORKFLOW_ID,
                20,
                100,
                85,
                85.0,
                90.0,
                80.0,
                80.0,
                20,
                ComprehensionGateStatus.PASSED,
                NOW);
    }

    private static Connection stubConn(
            List<String> sqls,
            AtomicInteger rowMode,
            AtomicBoolean failExecute,
            AtomicBoolean rollbackCalled,
            UUID runId,
            Instant now) {
        ClassLoader cl = PostgresPilotComprehensionRepositoryTest.class.getClassLoader();
        AtomicInteger rows = new AtomicInteger(0);
        ResultSet rs = (ResultSet) Proxy.newProxyInstance(cl, new Class<?>[] {ResultSet.class}, (p, m, a) -> switch (
                m.getName()) {
            case "next" -> rowMode.get() > 0 && rows.getAndIncrement() == 0;
            case "getObject" -> "run_id".equals(String.valueOf(a[0])) ? runId : null;
            case "getString" -> switch (String.valueOf(a[0])) {
                case "tenant_id" -> "tr-evpnc-emsp-01";
                case "cohort_id" -> "cohort-pg-01";
                case "notice_version" -> "v1.0";
                case "evidence_code" -> PilotComprehensionService.EVIDENCE_CODE;
                case "workflow_id" -> PilotComprehensionService.WORKFLOW_ID;
                case "gate_status" -> ComprehensionGateStatus.PASSED.name();
                default -> "";
            };
            case "getInt" -> switch (String.valueOf(a[0])) {
                case "driver_count", "required_min_drivers" -> 20;
                case "total_questions" -> 100;
                case "correct_answers" -> 85;
                default -> 0;
            };
            case "getDouble" -> switch (String.valueOf(a[0])) {
                case "accuracy_percent" -> 85.0;
                case "data_shared_accuracy_percent" -> 90.0;
                case "recipient_party_accuracy_percent", "required_threshold_percent" -> 80.0;
                default -> 0.0;
            };
            case "getTimestamp" -> Timestamp.from(now);
            default -> defaultVal(m.getReturnType());
        });
        PreparedStatement ps = (PreparedStatement) Proxy.newProxyInstance(
                cl, new Class<?>[] {PreparedStatement.class}, (p, m, a) -> switch (m.getName()) {
                    case "executeUpdate" -> 1;
                    case "executeQuery" -> {
                        rows.set(0);
                        yield rs;
                    }
                    default -> defaultVal(m.getReturnType());
                });
        Statement st = (Statement) Proxy.newProxyInstance(
                cl, new Class<?>[] {Statement.class}, (p, m, a) -> {
                    if ("execute".equals(m.getName())) {
                        if (failExecute.get()) {
                            throw new SQLException("DDL failed");
                        }
                        sqls.add(String.valueOf(a[0]));
                        return true;
                    }
                    return defaultVal(m.getReturnType());
                });
        return (Connection) Proxy.newProxyInstance(
                cl, new Class<?>[] {Connection.class}, (p, m, a) -> switch (m.getName()) {
                    case "createStatement" -> st;
                    case "prepareStatement" -> {
                        sqls.add(String.valueOf(a[0]));
                        yield ps;
                    }
                    case "getAutoCommit" -> true;
                    case "rollback" -> {
                        rollbackCalled.set(true);
                        yield null;
                    }
                    default -> defaultVal(m.getReturnType());
                });
    }

    private static Object defaultVal(Class<?> type) {
        return type == boolean.class ? false : (type.isPrimitive() ? 0 : null);
    }
}
