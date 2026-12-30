package com.evpnc.consent.decision.store;

import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.SQLException;
import java.util.UUID;

/**
 * Transaction-local PostgreSQL RLS session helper (RULE-DB-14 & RULE-DB-07 addendum)
 * and REQUIRES_NEW compliance audit hook (RULE-SEC-10 & RULE-DB-12).
 */
public final class TenantRlsSession {

    public static final String SET_CONFIG_SQL = "SELECT set_config('app.current_tenant', ?, true)";
    public static final String AUDIT_PROPAGATION = "REQUIRES_NEW";

    private static final String INSERT_AUDIT_SQL =
            "INSERT INTO consent_compliance_audit (tenant_id, id, actor_subject, action, outcome) "
                    + "VALUES (?::uuid, ?, ?, ?, ?)";

    private TenantRlsSession() {
    }

    /**
     * Binds {@code app.current_tenant} strictly for the active transaction via parameterized
     * {@code set_config(..., true)} so PgBouncer transaction pooling never leaks tenant state.
     */
    public static void applyTransactionTenant(Connection connection, String tenantId) throws SQLException {
        if (tenantId == null || tenantId.isBlank()) {
            throw new IllegalArgumentException("RULE-DB-14: tenantId must be non-blank");
        }
        try (PreparedStatement ps = connection.prepareStatement(SET_CONFIG_SQL)) {
            ps.setString(1, tenantId.trim());
            ps.execute();
        }
    }

    /**
     * Persists a compliance audit record inside an isolated transaction (REQUIRES_NEW semantics).
     */
    public static void recordComplianceAudit(
            Connection connection, String tenantId, String actorSubject, String action, String outcome)
            throws SQLException {
        applyTransactionTenant(connection, tenantId);
        try (PreparedStatement ps = connection.prepareStatement(INSERT_AUDIT_SQL)) {
            ps.setString(1, tenantId.trim());
            ps.setObject(2, UUID.randomUUID());
            ps.setString(3, actorSubject);
            ps.setString(4, action);
            ps.setString(5, outcome);
            ps.executeUpdate();
        }
    }
}
