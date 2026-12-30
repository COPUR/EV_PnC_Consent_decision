package com.evpnc.consent.decision.store;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

import com.evpnc.consent.decision.auth.TenantContextHolder;
import java.sql.Connection;
import java.sql.PreparedStatement;
import java.util.UUID;
import org.junit.jupiter.api.Test;

class TenantRlsSessionTest {

    @Test
    void tenantContextHolderSetsReadsAndClears() {
        TenantContextHolder.clear();
        assertThat(TenantContextHolder.getTenantId()).isNull();

        TenantContextHolder.setTenantId("tr-evpnc-emsp-01");
        assertThat(TenantContextHolder.getTenantId()).isEqualTo("tr-evpnc-emsp-01");

        TenantContextHolder.setTenantId("   ");
        assertThat(TenantContextHolder.getTenantId()).isNull();

        TenantContextHolder.setTenantId("tr-evpnc-emsp-01");
        TenantContextHolder.clear();
        assertThat(TenantContextHolder.getTenantId()).isNull();
    }

    @Test
    void applyTransactionTenantUsesParameterizedSetConfig() throws Exception {
        Connection conn = mock(Connection.class);
        PreparedStatement ps = mock(PreparedStatement.class);
        when(conn.prepareStatement(TenantRlsSession.SET_CONFIG_SQL)).thenReturn(ps);

        String tenantId = UUID.randomUUID().toString();
        TenantRlsSession.applyTransactionTenant(conn, tenantId);

        verify(conn).prepareStatement("SELECT set_config('app.current_tenant', ?, true)");
        verify(ps).setString(1, tenantId);
        verify(ps).execute();
    }

    @Test
    void applyTransactionTenantRejectsBlankTenant() {
        Connection conn = mock(Connection.class);
        assertThatThrownBy(() -> TenantRlsSession.applyTransactionTenant(conn, "  "))
                .isInstanceOf(IllegalArgumentException.class)
                .hasMessageContaining("RULE-DB-14");
    }

    @Test
    void recordComplianceAuditAppliesTenantAndInsertsAuditRow() throws Exception {
        Connection conn = mock(Connection.class);
        PreparedStatement setCfgPs = mock(PreparedStatement.class);
        PreparedStatement insertPs = mock(PreparedStatement.class);
        when(conn.prepareStatement(TenantRlsSession.SET_CONFIG_SQL)).thenReturn(setCfgPs);
        when(conn.prepareStatement(anyString())).thenReturn(setCfgPs, insertPs);

        String tenantId = UUID.randomUUID().toString();
        TenantRlsSession.recordComplianceAudit(conn, tenantId, "subj-1", "DECISION_EVAL", "DENY");

        verify(setCfgPs).execute();
        verify(insertPs).executeUpdate();
        assertThat(TenantRlsSession.AUDIT_PROPAGATION).isEqualTo("REQUIRES_NEW");
    }
}
