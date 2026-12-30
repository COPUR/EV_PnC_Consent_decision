-- RULE-DB-14 & RULE-SEC-10: Role split (DDL owner vs NOSUPERUSER/NOBYPASSRLS runtime),
-- composite (tenant_id, id) PK/FK schema, ENABLE + FORCE RLS with fail-closed policy,
-- and pgAudit compliance audit trail.

DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'consent_migration_owner') THEN
        CREATE ROLE consent_migration_owner NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE;
    END IF;
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'consent_decision_app') THEN
        CREATE ROLE consent_decision_app LOGIN NOSUPERUSER NOBYPASSRLS NOCREATEDB NOCREATEROLE;
    END IF;
END
$$;

CREATE EXTENSION IF NOT EXISTS pgaudit;

CREATE TABLE IF NOT EXISTS consent_grants (
    tenant_id UUID NOT NULL,
    id UUID NOT NULL,
    driver_ref VARCHAR(128) NOT NULL,
    purpose_key VARCHAR(128) NOT NULL,
    status VARCHAR(32) NOT NULL,
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    PRIMARY KEY (tenant_id, id)
);

CREATE TABLE IF NOT EXISTS consent_cross_border_safeguards (
    tenant_id UUID NOT NULL,
    id UUID NOT NULL,
    grant_id UUID NOT NULL,
    hub_id VARCHAR(64) NOT NULL,
    destination_country CHAR(2) NOT NULL,
    active BOOLEAN NOT NULL DEFAULT FALSE,
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    PRIMARY KEY (tenant_id, id),
    CONSTRAINT fk_safeguard_grant_tenant
        FOREIGN KEY (tenant_id, grant_id)
        REFERENCES consent_grants (tenant_id, id)
);

CREATE TABLE IF NOT EXISTS consent_decision_outbox (
    tenant_id UUID NOT NULL,
    id UUID NOT NULL,
    event_type VARCHAR(128) NOT NULL,
    payload JSONB NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    PRIMARY KEY (tenant_id, id)
);

CREATE TABLE IF NOT EXISTS consent_compliance_audit (
    tenant_id UUID NOT NULL,
    id UUID NOT NULL,
    actor_subject VARCHAR(128) NOT NULL,
    action VARCHAR(64) NOT NULL,
    outcome VARCHAR(32) NOT NULL,
    recorded_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    PRIMARY KEY (tenant_id, id)
);

ALTER TABLE consent_grants ENABLE ROW LEVEL SECURITY;
ALTER TABLE consent_grants FORCE ROW LEVEL SECURITY;
CREATE POLICY consent_grants_tenant_isolation ON consent_grants
    USING (tenant_id = NULLIF(current_setting('app.current_tenant', true), '')::uuid)
    WITH CHECK (tenant_id = NULLIF(current_setting('app.current_tenant', true), '')::uuid);

ALTER TABLE consent_cross_border_safeguards ENABLE ROW LEVEL SECURITY;
ALTER TABLE consent_cross_border_safeguards FORCE ROW LEVEL SECURITY;
CREATE POLICY consent_safeguards_tenant_isolation ON consent_cross_border_safeguards
    USING (tenant_id = NULLIF(current_setting('app.current_tenant', true), '')::uuid)
    WITH CHECK (tenant_id = NULLIF(current_setting('app.current_tenant', true), '')::uuid);

ALTER TABLE consent_decision_outbox ENABLE ROW LEVEL SECURITY;
ALTER TABLE consent_decision_outbox FORCE ROW LEVEL SECURITY;
CREATE POLICY consent_outbox_tenant_isolation ON consent_decision_outbox
    USING (tenant_id = NULLIF(current_setting('app.current_tenant', true), '')::uuid)
    WITH CHECK (tenant_id = NULLIF(current_setting('app.current_tenant', true), '')::uuid);

ALTER TABLE consent_compliance_audit ENABLE ROW LEVEL SECURITY;
ALTER TABLE consent_compliance_audit FORCE ROW LEVEL SECURITY;
CREATE POLICY consent_audit_tenant_isolation ON consent_compliance_audit
    USING (tenant_id = NULLIF(current_setting('app.current_tenant', true), '')::uuid)
    WITH CHECK (tenant_id = NULLIF(current_setting('app.current_tenant', true), '')::uuid);

GRANT SELECT, INSERT, UPDATE, DELETE ON
    consent_grants,
    consent_cross_border_safeguards,
    consent_decision_outbox,
    consent_compliance_audit
TO consent_decision_app;
