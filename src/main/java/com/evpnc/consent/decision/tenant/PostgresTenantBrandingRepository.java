package com.evpnc.consent.decision.tenant;

import com.zaxxer.hikari.HikariConfig;
import com.zaxxer.hikari.HikariDataSource;
import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Statement;
import java.sql.Timestamp;
import java.sql.Types;
import java.util.Objects;
import java.util.Optional;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

/**
 * Durable PostgreSQL {@link TenantBrandingRepository} using a dedicated Hikari pool,
 * advisory-locked DDL, and atomic idempotent {@code ON CONFLICT} upserts for multi-instance
 * consistency ({@code CON-20}, {@code CON-93}, {@code RC-TEN-002}).
 */
public class PostgresTenantBrandingRepository implements TenantBrandingRepository {

    /**
     * Supplies JDBC connections for PostgreSQL tenant branding operations.
     */
    @FunctionalInterface
    public interface ConnectionSupplier {
        Connection get() throws SQLException;
    }

    private static final Logger LOG = LoggerFactory.getLogger(PostgresTenantBrandingRepository.class);

    private static final String SELECT_COLS = "tenant_id, display_name, primary_color, accent_color, "
            + "logo_url, support_email, legal_notice_url, version, updated_at";

    private static final String[] DDL = {
        "SELECT pg_advisory_xact_lock(748291046)",
        "CREATE TABLE IF NOT EXISTS public.tenant_branding ("
                + "tenant_id VARCHAR(64) PRIMARY KEY CHECK (char_length(tenant_id) >= 2), "
                + "display_name VARCHAR(120) NOT NULL, "
                + "primary_color CHAR(7) NOT NULL CHECK (primary_color ~ '^#[0-9A-F]{6}$'), "
                + "accent_color CHAR(7) NOT NULL CHECK (accent_color ~ '^#[0-9A-F]{6}$'), "
                + "logo_url VARCHAR(512) NOT NULL, "
                + "support_email VARCHAR(254) NOT NULL, "
                + "legal_notice_url VARCHAR(512), "
                + "version BIGINT NOT NULL CHECK (version >= 1), "
                + "updated_at TIMESTAMPTZ NOT NULL, "
                + "created_at TIMESTAMPTZ NOT NULL DEFAULT NOW())"
    };

    private static final String SAME_ATTRS_PREDICATE =
            "public.tenant_branding.display_name = EXCLUDED.display_name "
                    + "AND public.tenant_branding.primary_color = EXCLUDED.primary_color "
                    + "AND public.tenant_branding.accent_color = EXCLUDED.accent_color "
                    + "AND public.tenant_branding.logo_url = EXCLUDED.logo_url "
                    + "AND public.tenant_branding.support_email = EXCLUDED.support_email "
                    + "AND public.tenant_branding.legal_notice_url IS NOT DISTINCT FROM EXCLUDED.legal_notice_url";

    private static final String UPSERT_SQL = "INSERT INTO public.tenant_branding ("
            + SELECT_COLS + ") VALUES (?, ?, ?, ?, ?, ?, ?, 1, ?) "
            + "ON CONFLICT (tenant_id) DO UPDATE SET "
            + "display_name = EXCLUDED.display_name, "
            + "primary_color = EXCLUDED.primary_color, "
            + "accent_color = EXCLUDED.accent_color, "
            + "logo_url = EXCLUDED.logo_url, "
            + "support_email = EXCLUDED.support_email, "
            + "legal_notice_url = EXCLUDED.legal_notice_url, "
            + "version = CASE WHEN " + SAME_ATTRS_PREDICATE + " "
            + "THEN public.tenant_branding.version ELSE public.tenant_branding.version + 1 END, "
            + "updated_at = CASE WHEN " + SAME_ATTRS_PREDICATE + " "
            + "THEN public.tenant_branding.updated_at ELSE EXCLUDED.updated_at END "
            + "RETURNING " + SELECT_COLS;

    private static final String FIND_BY_TENANT_SQL =
            "SELECT " + SELECT_COLS + " FROM public.tenant_branding WHERE tenant_id = ?";

    private static final String COUNT_SQL = "SELECT COUNT(*) AS cnt FROM public.tenant_branding";

    private final HikariDataSource managedDataSource;
    private final ConnectionSupplier connectionSupplier;

    public PostgresTenantBrandingRepository(String url, String user, String pass) {
        this.managedDataSource = new HikariDataSource(buildHikariConfig(url, user, pass));
        this.connectionSupplier = this.managedDataSource::getConnection;
    }

    static HikariConfig buildHikariConfig(String url, String user, String pass) {
        if (url == null || url.isBlank()) {
            throw new IllegalStateException("DATABASE_URL is required for PostgreSQL tenant branding");
        }
        String trimmedUrl = url.trim();
        if (!trimmedUrl.startsWith("jdbc:postgresql:")) {
            throw new IllegalArgumentException("DATABASE_URL must use jdbc:postgresql: scheme");
        }
        HikariConfig cfg = new HikariConfig();
        cfg.setJdbcUrl(trimmedUrl);
        cfg.setUsername(user == null ? "" : user.trim());
        cfg.setPassword(pass == null ? "" : pass);
        cfg.setMaximumPoolSize(6);
        cfg.setMinimumIdle(1);
        cfg.setConnectionTimeout(5000L);
        cfg.setPoolName("con-decision-tenant-branding-hikari");
        cfg.addDataSourceProperty("prepareThreshold", "0");
        return cfg;
    }

    PostgresTenantBrandingRepository(ConnectionSupplier connectionSupplier) {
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
            throw new IllegalStateException("Failed initializing PostgreSQL tenant branding schema", ex);
        }
    }

    @Override
    public TenantBranding upsert(TenantBranding candidate) {
        Objects.requireNonNull(candidate, "candidate must not be null");
        try (Connection conn = connectionSupplier.get();
                PreparedStatement ps = conn.prepareStatement(UPSERT_SQL)) {
            ps.setString(1, candidate.tenantId());
            ps.setString(2, candidate.displayName());
            ps.setString(3, candidate.primaryColor());
            ps.setString(4, candidate.accentColor());
            ps.setString(5, candidate.logoUrl());
            ps.setString(6, candidate.supportEmail());
            if (candidate.legalNoticeUrl() == null) {
                ps.setNull(7, Types.VARCHAR);
            } else {
                ps.setString(7, candidate.legalNoticeUrl());
            }
            ps.setTimestamp(8, Timestamp.from(candidate.updatedAt()));
            try (ResultSet rs = ps.executeQuery()) {
                if (rs.next()) {
                    return mapRow(rs);
                }
            }
            throw new IllegalStateException(
                    "Tenant branding upsert returned no row for tenant: " + candidate.tenantId());
        } catch (SQLException ex) {
            throw new IllegalStateException("Failed persisting tenant branding in PostgreSQL", ex);
        }
    }

    @Override
    public Optional<TenantBranding> findByTenantId(String normalizedTenantId) {
        if (normalizedTenantId == null || normalizedTenantId.isBlank()) {
            return Optional.empty();
        }
        try (Connection conn = connectionSupplier.get();
                PreparedStatement ps = conn.prepareStatement(FIND_BY_TENANT_SQL)) {
            ps.setString(1, normalizedTenantId);
            try (ResultSet rs = ps.executeQuery()) {
                return rs.next() ? Optional.of(mapRow(rs)) : Optional.empty();
            }
        } catch (SQLException ex) {
            throw new IllegalStateException("Failed loading tenant branding from PostgreSQL", ex);
        }
    }

    @Override
    public int count() {
        try (Connection conn = connectionSupplier.get();
                Statement st = conn.createStatement();
                ResultSet rs = st.executeQuery(COUNT_SQL)) {
            return rs.next() ? rs.getInt("cnt") : 0;
        } catch (SQLException ex) {
            throw new IllegalStateException("Failed counting tenant branding records in PostgreSQL", ex);
        }
    }

    @Override
    public void clear() {
        throw new UnsupportedOperationException(
                "PostgreSQL tenant branding repository does not support bulk clear");
    }

    @Override
    public void close() {
        if (managedDataSource != null) {
            managedDataSource.close();
        }
    }

    private static TenantBranding mapRow(ResultSet rs) throws SQLException {
        return new TenantBranding(
                rs.getString("tenant_id"),
                rs.getString("display_name"),
                rs.getString("primary_color"),
                rs.getString("accent_color"),
                rs.getString("logo_url"),
                rs.getString("support_email"),
                rs.getString("legal_notice_url"),
                rs.getLong("version"),
                rs.getTimestamp("updated_at").toInstant());
    }

    private static void rollbackQuietly(Connection conn) {
        try {
            conn.rollback();
        } catch (SQLException rollbackEx) {
            LOG.warn("Rollback tenant branding DDL failed", rollbackEx);
        }
    }

    private static void restoreAutoCommit(Connection conn, boolean origAutoCommit) {
        try {
            conn.setAutoCommit(origAutoCommit);
        } catch (SQLException restoreEx) {
            LOG.warn("Restore autoCommit after tenant branding DDL failed", restoreEx);
        }
    }
}
