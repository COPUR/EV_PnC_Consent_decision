package com.evpnc.consent.decision.audit;

import com.zaxxer.hikari.HikariConfig;
import com.zaxxer.hikari.HikariDataSource;
import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Statement;
import java.sql.Timestamp;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.ArrayList;
import java.util.List;
import java.util.Objects;
import java.util.UUID;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

/**
 * Dedicated PostgreSQL append-only revocation audit store using its own Hikari pool,
 * tenant-scoped advisory transaction locking for multi-pod hash-chain serialization,
 * and a database-level immutability trigger forbidding UPDATE and DELETE mutations.
 */
public class PostgresRevocationAuditStore implements RevocationAuditStore {

    /**
     * Supplies JDBC connections for PostgreSQL revocation audit persistence.
     */
    @FunctionalInterface
    public interface ConnectionSupplier {
        Connection get() throws SQLException;
    }

    private static final Logger LOG = LoggerFactory.getLogger(PostgresRevocationAuditStore.class);
    private static final String SELECT_COLS = "entry_id, sequence_no, grant_id, tenant_id, driver_ref, "
            + "hub_id, idempotency_key, reason, revoked_at, previous_hash, entry_hash";

    private static final String[] DDL = {
        "SELECT pg_advisory_xact_lock(748291044)",
        "CREATE TABLE IF NOT EXISTS public.revocation_audit_ledger ("
                + "entry_id UUID PRIMARY KEY, "
                + "tenant_id VARCHAR(64) NOT NULL, "
                + "sequence_no BIGINT NOT NULL CHECK (sequence_no >= 1), "
                + "grant_id UUID NOT NULL, "
                + "driver_ref VARCHAR(128) NOT NULL, "
                + "hub_id VARCHAR(64) NOT NULL, "
                + "idempotency_key VARCHAR(256) NOT NULL, "
                + "reason VARCHAR(512) NOT NULL, "
                + "revoked_at TIMESTAMPTZ NOT NULL, "
                + "previous_hash VARCHAR(64) NOT NULL, "
                + "entry_hash VARCHAR(64) NOT NULL, "
                + "created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(), "
                + "CONSTRAINT uq_revocation_audit_tenant_seq UNIQUE (tenant_id, sequence_no), "
                + "CONSTRAINT uq_revocation_audit_tenant_prev UNIQUE (tenant_id, previous_hash), "
                + "CONSTRAINT uq_revocation_audit_entry_hash UNIQUE (entry_hash))",
        "CREATE INDEX IF NOT EXISTS idx_revocation_audit_tenant_grant "
                + "ON public.revocation_audit_ledger (tenant_id, grant_id, sequence_no ASC)",
        "CREATE OR REPLACE FUNCTION public.forbid_revocation_audit_mutation() RETURNS trigger AS $$ "
                + "BEGIN RAISE EXCEPTION 'revocation_audit_ledger is strictly append-only'; END; "
                + "$$ LANGUAGE plpgsql",
        "DO $$ BEGIN "
                + "IF NOT EXISTS (SELECT 1 FROM pg_trigger "
                + "WHERE tgname = 'trg_forbid_revocation_audit_mutation') THEN "
                + "CREATE TRIGGER trg_forbid_revocation_audit_mutation "
                + "BEFORE UPDATE OR DELETE ON public.revocation_audit_ledger "
                + "FOR EACH ROW EXECUTE FUNCTION public.forbid_revocation_audit_mutation(); "
                + "END IF; "
                + "IF NOT EXISTS (SELECT 1 FROM pg_trigger "
                + "WHERE tgname = 'trg_forbid_revocation_audit_truncate') THEN "
                + "CREATE TRIGGER trg_forbid_revocation_audit_truncate "
                + "BEFORE TRUNCATE ON public.revocation_audit_ledger "
                + "FOR EACH STATEMENT EXECUTE FUNCTION public.forbid_revocation_audit_mutation(); "
                + "END IF; END $$"
    };

    private final HikariDataSource managedDataSource;
    private final ConnectionSupplier connectionSupplier;

    public PostgresRevocationAuditStore(String url, String user, String pass) {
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
        cfg.setPoolName("con-decision-revocation-audit-hikari");
        this.managedDataSource = new HikariDataSource(cfg);
        this.connectionSupplier = this.managedDataSource::getConnection;
    }

    PostgresRevocationAuditStore(ConnectionSupplier connectionSupplier) {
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
            throw new IllegalStateException("Failed initializing PostgreSQL revocation audit ledger", ex);
        }
    }

    @Override
    public RevocationAuditEntry append(
            UUID grantId,
            String tenantId,
            String driverRef,
            String hubId,
            String idempotencyKey,
            String reason,
            Instant revokedAt) {
        Objects.requireNonNull(grantId, "grantId must not be null");
        String normalizedTenant = ImmutableRevocationAuditLedger.normalizeTenant(tenantId);
        Objects.requireNonNull(driverRef, "driverRef must not be null");
        Objects.requireNonNull(hubId, "hubId must not be null");
        Objects.requireNonNull(reason, "reason must not be null");
        Instant effectiveRevokedAt = Objects.requireNonNull(revokedAt, "revokedAt must not be null")
                .truncatedTo(ChronoUnit.MILLIS);
        String normalizedKey = idempotencyKey == null ? "" : idempotencyKey.trim();

        try (Connection conn = connectionSupplier.get()) {
            boolean origAutoCommit = conn.getAutoCommit();
            conn.setAutoCommit(false);
            try {
                try (PreparedStatement lockPs = conn.prepareStatement(
                        "SELECT pg_advisory_xact_lock(hashtextextended(?, 0))")) {
                    lockPs.setString(1, "revocation_audit:" + normalizedTenant);
                    lockPs.execute();
                }

                long nextSequence = 1L;
                String previousHash = ImmutableRevocationAuditLedger.GENESIS_HASH;
                try (PreparedStatement tipPs = conn.prepareStatement(
                        "SELECT sequence_no, entry_hash FROM public.revocation_audit_ledger "
                                + "WHERE tenant_id = ? ORDER BY sequence_no DESC LIMIT 1")) {
                    tipPs.setString(1, normalizedTenant);
                    try (ResultSet rs = tipPs.executeQuery()) {
                        if (rs != null && rs.next()) {
                            nextSequence = rs.getLong("sequence_no") + 1L;
                            previousHash = rs.getString("entry_hash");
                        }
                    }
                }

                UUID entryId = UUID.randomUUID();
                String entryHash = ImmutableRevocationAuditLedger.computeHash(
                        entryId, nextSequence, grantId, normalizedTenant, driverRef, hubId,
                        normalizedKey, reason, effectiveRevokedAt, previousHash);

                String insertSql = "INSERT INTO public.revocation_audit_ledger ("
                        + "entry_id, sequence_no, grant_id, tenant_id, driver_ref, hub_id, "
                        + "idempotency_key, reason, revoked_at, previous_hash, entry_hash) "
                        + "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)";
                try (PreparedStatement insPs = conn.prepareStatement(insertSql)) {
                    insPs.setObject(1, entryId);
                    insPs.setLong(2, nextSequence);
                    insPs.setObject(3, grantId);
                    insPs.setString(4, normalizedTenant);
                    insPs.setString(5, driverRef);
                    insPs.setString(6, hubId);
                    insPs.setString(7, normalizedKey);
                    insPs.setString(8, reason);
                    insPs.setTimestamp(9, Timestamp.from(effectiveRevokedAt));
                    insPs.setString(10, previousHash);
                    insPs.setString(11, entryHash);
                    insPs.executeUpdate();
                }
                conn.commit();
                return new RevocationAuditEntry(
                        entryId, nextSequence, grantId, normalizedTenant, driverRef, hubId,
                        normalizedKey, reason, effectiveRevokedAt, previousHash, entryHash);
            } catch (SQLException ex) {
                rollbackQuietly(conn);
                throw ex;
            } finally {
                restoreAutoCommit(conn, origAutoCommit);
            }
        } catch (SQLException ex) {
            throw new IllegalStateException("Failed appending revocation audit entry in PostgreSQL", ex);
        }
    }

    @Override
    public List<RevocationAuditEntry> findByTenant(String tenantId) {
        String normalizedTenant = ImmutableRevocationAuditLedger.normalizeTenant(tenantId);
        String sql = "SELECT " + SELECT_COLS + " FROM public.revocation_audit_ledger "
                + "WHERE tenant_id = ? ORDER BY sequence_no ASC";
        try (Connection conn = connectionSupplier.get(); PreparedStatement ps = conn.prepareStatement(sql)) {
            ps.setString(1, normalizedTenant);
            return readRows(ps);
        } catch (SQLException ex) {
            throw new IllegalStateException("Failed querying tenant revocation audit ledger", ex);
        }
    }

    @Override
    public List<RevocationAuditEntry> findByTenantAndGrant(String tenantId, UUID grantId) {
        String normalizedTenant = ImmutableRevocationAuditLedger.normalizeTenant(tenantId);
        Objects.requireNonNull(grantId, "grantId must not be null");
        String sql = "SELECT " + SELECT_COLS + " FROM public.revocation_audit_ledger "
                + "WHERE tenant_id = ? AND grant_id = ? ORDER BY sequence_no ASC";
        try (Connection conn = connectionSupplier.get(); PreparedStatement ps = conn.prepareStatement(sql)) {
            ps.setString(1, normalizedTenant);
            ps.setObject(2, grantId);
            return readRows(ps);
        } catch (SQLException ex) {
            throw new IllegalStateException("Failed querying grant revocation audit ledger", ex);
        }
    }

    @Override
    public void close() {
        if (managedDataSource != null) {
            managedDataSource.close();
        }
    }

    private static List<RevocationAuditEntry> readRows(PreparedStatement ps) throws SQLException {
        List<RevocationAuditEntry> rows = new ArrayList<>();
        try (ResultSet rs = ps.executeQuery()) {
            while (rs != null && rs.next()) {
                Timestamp ts = rs.getTimestamp("revoked_at");
                rows.add(new RevocationAuditEntry(
                        rs.getObject("entry_id", UUID.class),
                        rs.getLong("sequence_no"),
                        rs.getObject("grant_id", UUID.class),
                        rs.getString("tenant_id"),
                        rs.getString("driver_ref"),
                        rs.getString("hub_id"),
                        rs.getString("idempotency_key"),
                        rs.getString("reason"),
                        ts == null ? Instant.EPOCH : ts.toInstant(),
                        rs.getString("previous_hash"),
                        rs.getString("entry_hash")));
            }
        }
        return List.copyOf(rows);
    }

    private static void rollbackQuietly(Connection conn) {
        try {
            conn.rollback();
        } catch (SQLException ex) {
            LOG.warn("Failed rolling back PostgreSQL revocation audit transaction", ex);
        }
    }

    private static void restoreAutoCommit(Connection conn, boolean origAutoCommit) {
        try {
            conn.setAutoCommit(origAutoCommit);
        } catch (SQLException ex) {
            LOG.warn("Failed restoring autoCommit on revocation audit connection", ex);
        }
    }
}
