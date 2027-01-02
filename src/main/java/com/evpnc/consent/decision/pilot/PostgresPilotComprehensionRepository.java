package com.evpnc.consent.decision.pilot;

import com.zaxxer.hikari.HikariConfig;
import com.zaxxer.hikari.HikariDataSource;
import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Statement;
import java.sql.Timestamp;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.Objects;
import java.util.Optional;
import java.util.UUID;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

/**
 * Durable, append-only PostgreSQL {@link PilotComprehensionRepository} storing {@code T-RC-16}
 * compliance evidence using advisory-locked DDL and immutability triggers forbidding updates,
 * deletes, and truncates.
 */
public class PostgresPilotComprehensionRepository implements PilotComprehensionRepository {

    /**
     * Supplies JDBC connections for PostgreSQL comprehension persistence.
     */
    @FunctionalInterface
    public interface ConnectionSupplier {
        Connection get() throws SQLException;
    }

    private static final Logger LOG = LoggerFactory.getLogger(PostgresPilotComprehensionRepository.class);
    private static final int MAX_QUERY_LIMIT = 1000;
    private static final String SELECT_COLS = "run_id, tenant_id, cohort_id, notice_version, "
            + "evidence_code, workflow_id, driver_count, total_questions, correct_answers, "
            + "accuracy_percent, data_shared_accuracy_percent, recipient_party_accuracy_percent, "
            + "required_threshold_percent, required_min_drivers, gate_status, recorded_at";

    private static final String[] DDL = {
        "SELECT pg_advisory_xact_lock(748291045)",
        "CREATE TABLE IF NOT EXISTS public.pilot_comprehension_runs ("
                + "run_id UUID PRIMARY KEY, "
                + "tenant_id VARCHAR(64) NOT NULL, "
                + "cohort_id VARCHAR(128) NOT NULL, "
                + "notice_version VARCHAR(64) NOT NULL, "
                + "evidence_code VARCHAR(32) NOT NULL CHECK (evidence_code = 'T-RC-16'), "
                + "workflow_id VARCHAR(256) NOT NULL, "
                + "driver_count INTEGER NOT NULL CHECK (driver_count >= 1), "
                + "total_questions INTEGER NOT NULL CHECK (total_questions >= 1), "
                + "correct_answers INTEGER NOT NULL CHECK (correct_answers >= 0 "
                + "AND correct_answers <= total_questions), "
                + "accuracy_percent DOUBLE PRECISION NOT NULL "
                + "CHECK (accuracy_percent >= 0.0 AND accuracy_percent <= 100.0), "
                + "data_shared_accuracy_percent DOUBLE PRECISION NOT NULL "
                + "CHECK (data_shared_accuracy_percent >= 0.0 AND data_shared_accuracy_percent <= 100.0), "
                + "recipient_party_accuracy_percent DOUBLE PRECISION NOT NULL "
                + "CHECK (recipient_party_accuracy_percent >= 0.0 AND recipient_party_accuracy_percent <= 100.0), "
                + "required_threshold_percent DOUBLE PRECISION NOT NULL "
                + "CHECK (required_threshold_percent > 0.0 AND required_threshold_percent <= 100.0), "
                + "required_min_drivers INTEGER NOT NULL CHECK (required_min_drivers >= 1), "
                + "gate_status VARCHAR(16) NOT NULL CHECK (gate_status IN ('PASSED', 'FAILED')), "
                + "recorded_at TIMESTAMPTZ NOT NULL, "
                + "created_at TIMESTAMPTZ NOT NULL DEFAULT NOW())",
        "CREATE INDEX IF NOT EXISTS idx_pilot_comprehension_tenant_recorded "
                + "ON public.pilot_comprehension_runs (tenant_id, recorded_at ASC, run_id ASC)",
        "CREATE OR REPLACE FUNCTION public.forbid_pilot_comprehension_mutation() RETURNS trigger AS $$ "
                + "BEGIN RAISE EXCEPTION 'pilot_comprehension_runs is strictly append-only'; END; "
                + "$$ LANGUAGE plpgsql",
        "DO $$ BEGIN "
                + "IF NOT EXISTS (SELECT 1 FROM pg_trigger "
                + "WHERE tgname = 'trg_forbid_pilot_comprehension_mutation') THEN "
                + "CREATE TRIGGER trg_forbid_pilot_comprehension_mutation "
                + "BEFORE UPDATE OR DELETE ON public.pilot_comprehension_runs "
                + "FOR EACH ROW EXECUTE FUNCTION public.forbid_pilot_comprehension_mutation(); "
                + "END IF; "
                + "IF NOT EXISTS (SELECT 1 FROM pg_trigger "
                + "WHERE tgname = 'trg_forbid_pilot_comprehension_truncate') THEN "
                + "CREATE TRIGGER trg_forbid_pilot_comprehension_truncate "
                + "BEFORE TRUNCATE ON public.pilot_comprehension_runs "
                + "FOR EACH STATEMENT EXECUTE FUNCTION public.forbid_pilot_comprehension_mutation(); "
                + "END IF; END $$"
    };

    private static final String INSERT_SQL = "INSERT INTO public.pilot_comprehension_runs ("
            + SELECT_COLS
            + ") VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)";

    private static final String FIND_BY_ID_SQL = "SELECT " + SELECT_COLS
            + " FROM public.pilot_comprehension_runs WHERE run_id = ?";

    private static final String FIND_BY_TENANT_SQL = "SELECT " + SELECT_COLS
            + " FROM public.pilot_comprehension_runs "
            + "WHERE tenant_id = ? ORDER BY recorded_at ASC, run_id ASC LIMIT ?";

    private final HikariDataSource managedDataSource;
    private final ConnectionSupplier connectionSupplier;

    public PostgresPilotComprehensionRepository(String url, String user, String pass) {
        if (url == null || url.isBlank()) {
            throw new IllegalStateException("DATABASE_URL required");
        }
        HikariConfig cfg = new HikariConfig();
        cfg.setJdbcUrl(url.trim());
        cfg.setUsername(user == null ? "" : user.trim());
        cfg.setPassword(pass == null ? "" : pass);
        cfg.setMaximumPoolSize(4);
        cfg.setMinimumIdle(1);
        cfg.setConnectionTimeout(5000L);
        cfg.setPoolName("con-decision-pilot-comprehension-hikari");
        this.managedDataSource = new HikariDataSource(cfg);
        this.connectionSupplier = this.managedDataSource::getConnection;
    }

    PostgresPilotComprehensionRepository(ConnectionSupplier connectionSupplier) {
        this.managedDataSource = null;
        this.connectionSupplier = Objects.requireNonNull(
                connectionSupplier, "connectionSupplier must not be null");
    }

    public void initializeSchema() {
        try (Connection conn = connectionSupplier.get()) {
            boolean origAutoCommit = conn.getAutoCommit();
            conn.setAutoCommit(false);
            try (Statement st = conn.createStatement()) {
                for (String stmt : DDL) {
                    st.execute(stmt);
                }
                conn.commit();
            } catch (SQLException ex) {
                rollbackQuietly(conn);
                throw ex;
            } finally {
                restoreAutoCommit(conn, origAutoCommit);
            }
        } catch (SQLException ex) {
            throw new IllegalStateException(
                    "Failed initializing PostgreSQL pilot comprehension schema", ex);
        }
    }

    @Override
    public ComprehensionTestResult save(ComprehensionTestResult result) {
        Objects.requireNonNull(result, "result must not be null");
        String normalizedTenant = result.tenantId().trim().toLowerCase(Locale.ROOT);
        try (Connection conn = connectionSupplier.get();
                PreparedStatement ps = conn.prepareStatement(INSERT_SQL)) {
            ps.setObject(1, result.runId());
            ps.setString(2, normalizedTenant);
            ps.setString(3, result.cohortId());
            ps.setString(4, result.noticeVersion());
            ps.setString(5, result.evidenceCode());
            ps.setString(6, result.workflowId());
            ps.setInt(7, result.driverCount());
            ps.setInt(8, result.totalQuestions());
            ps.setInt(9, result.correctAnswers());
            ps.setDouble(10, result.accuracyPercent());
            ps.setDouble(11, result.dataSharedAccuracyPercent());
            ps.setDouble(12, result.recipientPartyAccuracyPercent());
            ps.setDouble(13, result.requiredThresholdPercent());
            ps.setInt(14, result.requiredMinDrivers());
            ps.setString(15, result.gateStatus().name());
            ps.setTimestamp(16, Timestamp.from(result.recordedAt()));
            ps.executeUpdate();
            return result;
        } catch (SQLException ex) {
            throw new IllegalStateException(
                    "Failed persisting pilot comprehension test run in PostgreSQL", ex);
        }
    }

    @Override
    public Optional<ComprehensionTestResult> findById(UUID runId) {
        Objects.requireNonNull(runId, "runId must not be null");
        try (Connection conn = connectionSupplier.get();
                PreparedStatement ps = conn.prepareStatement(FIND_BY_ID_SQL)) {
            ps.setObject(1, runId);
            try (ResultSet rs = ps.executeQuery()) {
                return rs.next() ? Optional.of(mapRow(rs)) : Optional.empty();
            }
        } catch (SQLException ex) {
            throw new IllegalStateException(
                    "Failed loading pilot comprehension test run from PostgreSQL", ex);
        }
    }

    @Override
    public List<ComprehensionTestResult> findByTenant(String tenantId, int limit) {
        Objects.requireNonNull(tenantId, "tenantId must not be null");
        String normalizedTenant = tenantId.trim().toLowerCase(Locale.ROOT);
        int effectiveLimit = Math.max(1, Math.min(limit, MAX_QUERY_LIMIT));
        try (Connection conn = connectionSupplier.get();
                PreparedStatement ps = conn.prepareStatement(FIND_BY_TENANT_SQL)) {
            ps.setString(1, normalizedTenant);
            ps.setInt(2, effectiveLimit);
            List<ComprehensionTestResult> rows = new ArrayList<>();
            try (ResultSet rs = ps.executeQuery()) {
                while (rs.next()) {
                    rows.add(mapRow(rs));
                }
            }
            return List.copyOf(rows);
        } catch (SQLException ex) {
            throw new IllegalStateException(
                    "Failed listing pilot comprehension test runs from PostgreSQL", ex);
        }
    }

    @Override
    public void close() {
        if (managedDataSource != null) {
            managedDataSource.close();
        }
    }

    private static ComprehensionTestResult mapRow(ResultSet rs) throws SQLException {
        return new ComprehensionTestResult(
                rs.getObject("run_id", UUID.class),
                rs.getString("tenant_id"),
                rs.getString("cohort_id"),
                rs.getString("notice_version"),
                rs.getString("evidence_code"),
                rs.getString("workflow_id"),
                rs.getInt("driver_count"),
                rs.getInt("total_questions"),
                rs.getInt("correct_answers"),
                rs.getDouble("accuracy_percent"),
                rs.getDouble("data_shared_accuracy_percent"),
                rs.getDouble("recipient_party_accuracy_percent"),
                rs.getDouble("required_threshold_percent"),
                rs.getInt("required_min_drivers"),
                ComprehensionGateStatus.valueOf(rs.getString("gate_status")),
                rs.getTimestamp("recorded_at").toInstant());
    }

    private static void rollbackQuietly(Connection conn) {
        try {
            conn.rollback();
        } catch (SQLException rollbackEx) {
            LOG.warn("Rollback pilot comprehension DDL failed", rollbackEx);
        }
    }

    private static void restoreAutoCommit(Connection conn, boolean origAutoCommit) {
        try {
            conn.setAutoCommit(origAutoCommit);
        } catch (SQLException restoreEx) {
            LOG.warn("Restore autoCommit after pilot comprehension DDL failed", restoreEx);
        }
    }
}
