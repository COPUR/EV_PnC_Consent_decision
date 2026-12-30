@CON-20 @kaneo-backlog @UC-EV-11 @T-RC-13 @RC-TEN-001 @RC-TEN-002
Feature: [K-11] Multi-tenant isolation and branding
  As the owner of the CON backlog
  I want eMSP tenants isolated with per-eMSP consent portal branding
  So that each external eMSP sees only its own branding and consent records with zero cross-tenant leakage

  @happy @T-RC-13 @RC-TEN-001 @RC-TEN-002
  Scenario: Tenant portal isolates consent data and applies per-eMSP branding without cross-tenant leakage
    Given two distinct eMSP tenants "emsp-alpha" and "emsp-beta" provisioned with distinct branding
    And each tenant holds an active roaming consent grant for the same driver reference
    When a caller accesses "emsp-alpha" branding, portal view, and tenant grant listing
    Then "emsp-alpha" branding is rendered with its display name, colors, and logo
    And "emsp-alpha" grant listing returns only "emsp-alpha" consent records
    And "emsp-beta" branding and consent records are strictly inaccessible to "emsp-alpha"

  @negative @RC-TEN-001 @RC-TEN-002
  Scenario: Invalid or cross-tenant input for CON-20 fails closed
    Given a branding request with invalid color, non-HTTPS logo URL, or blank display name
    Or a cross-tenant request where JWT tenant_id and X-Tenant-Id do not match the target tenant
    When the service handles that input
    Then it is rejected with an explicit RFC 9457 error and no partial state is written

  @idempotency @RC-TEN-002
  Scenario: Re-running tenant branding provisioning does not duplicate effects
    Given tenant "emsp-alpha" branding was already provisioned
    When the same provisioning operation runs again with the same payload or Idempotency-Key
    Then the result is unchanged with the same version and no duplicate tenant record is created
