@CON-54 @UC-CON-12 @CON-FS-12 @CON-F12 @mvp-5
Feature: CON golden principles additions
  Scenario: Fail-closed RLS and tenant resolution block unauthorized access
    Given NOSUPERUSER NOBYPASSRLS runtime roles, FORCE RLS, and BearerJwtAuthFilter
    When tenant context is absent, malformed, or cross-tenant
    Then DB reads return zero rows, writes fail, and HTTP returns 403 with finally cleanup

  Scenario: Pooling, TLS verify-full, and compliance audit apply
    Given PostgreSQL datasource, PgBouncer, and audit config
    When data changes or unauthorized access occurs
    Then verify-full, prepareThreshold=0, pool_mode=transaction, and pgAudit/REQUIRES_NEW audit apply
