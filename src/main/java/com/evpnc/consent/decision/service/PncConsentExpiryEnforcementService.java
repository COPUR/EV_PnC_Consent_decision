package com.evpnc.consent.decision.service;

import com.evpnc.consent.decision.api.DecisionApiException;
import com.evpnc.consent.decision.audit.ExpiryAuditEntry;
import com.evpnc.consent.decision.audit.ImmutableExpiryAuditLedger;
import com.evpnc.consent.decision.model.DecisionOutcome;
import com.evpnc.consent.decision.model.DecisionReasonCode;
import com.evpnc.consent.decision.model.GrantProjection;
import com.evpnc.consent.decision.model.GrantStatus;
import com.evpnc.consent.decision.persistence.PostgresRedisConsentStore;
import java.time.Clock;
import java.time.Instant;
import java.util.List;
import java.util.Locale;
import java.util.Objects;
import java.util.UUID;
import java.util.concurrent.ConcurrentHashMap;
import org.springframework.http.HttpStatus;
import org.springframework.stereotype.Service;

/**
 * Fail-closed PnC consent expiry boundary evaluator and immutable charging denial audit service (CON-58).
 */
@Service
public class PncConsentExpiryEnforcementService {

    private final PostgresRedisConsentStore consentStore;
    private final ImmutableExpiryAuditLedger auditLedger;
    private final Clock clock;
    private final ConcurrentHashMap<UUID, Object> grantLocks = new ConcurrentHashMap<>();

    public PncConsentExpiryEnforcementService(
            PostgresRedisConsentStore consentStore,
            ImmutableExpiryAuditLedger auditLedger,
            Clock clock) {
        this.consentStore = Objects.requireNonNull(consentStore, "consentStore must not be null");
        this.auditLedger = Objects.requireNonNull(auditLedger, "auditLedger must not be null");
        this.clock = Objects.requireNonNull(clock, "clock must not be null");
    }

    public ExpiryEvaluationResult evaluateExpiry(ExpiryCheckCommand command) {
        if (command == null || command.tenantId() == null || command.tenantId().isBlank()) {
            throw new DecisionApiException(
                    HttpStatus.BAD_REQUEST, "INVALID_EXPIRY_CHECK", "tenantId is required");
        }
        if (command.grantId() == null) {
            throw new DecisionApiException(
                    HttpStatus.BAD_REQUEST, "INVALID_EXPIRY_CHECK", "grantId is required");
        }

        String normTenant = command.tenantId().trim().toLowerCase(Locale.ROOT);
        Instant evaluatedAt = command.evaluatedAt() != null ? command.evaluatedAt() : clock.instant();

        Object lock = grantLocks.computeIfAbsent(command.grantId(), ignored -> new Object());
        synchronized (lock) {
            PostgresRedisConsentStore.GrantRecord existing = consentStore.findGrant(command.grantId())
                    .orElseThrow(() -> new DecisionApiException(
                            HttpStatus.NOT_FOUND, "GRANT_NOT_FOUND",
                            "Grant not found: " + command.grantId()));

            if (!normTenant.equals(existing.projection().tenantId())) {
                throw new DecisionApiException(
                        HttpStatus.FORBIDDEN, "TENANT_MISMATCH",
                        "Grant belongs to another tenant");
            }

            GrantProjection current = existing.projection();
            DecisionOutcome outcome;
            DecisionReasonCode reasonCode;
            boolean expired = false;

            if (current.status() == GrantStatus.REVOKED) {
                outcome = DecisionOutcome.DENY;
                reasonCode = DecisionReasonCode.GRANT_REVOKED;
            } else if (current.status() == GrantStatus.EXPIRED || current.isExpiredAt(evaluatedAt)) {
                outcome = DecisionOutcome.DENY;
                reasonCode = DecisionReasonCode.GRANT_EXPIRED;
                expired = true;
                if (current.status() == GrantStatus.ACTIVE) {
                    GrantProjection expiredProjection = new GrantProjection(
                            current.grantId(),
                            current.tenantId(),
                            current.version() + 1L,
                            current.driverRef(),
                            current.hubId(),
                            current.purposes(),
                            current.dataCategories(),
                            GrantStatus.EXPIRED,
                            current.safeguardId(),
                            current.grantedAt(),
                            current.expiresAt(),
                            current.revokedAt(),
                            evaluatedAt);
                    consentStore.saveGrant(new PostgresRedisConsentStore.GrantRecord(
                            expiredProjection,
                            existing.mandateId(),
                            existing.emaid(),
                            existing.spendCapMinor(),
                            existing.receiptJws()));
                }
            } else {
                outcome = DecisionOutcome.ALLOW;
                reasonCode = DecisionReasonCode.GRANT_AND_SAFEGUARD_VALID;
            }

            ExpiryAuditEntry entry = auditLedger.append(
                    normTenant, current.grantId(), current.driverRef(),
                    outcome.name(), reasonCode.name(), evaluatedAt, current.expiresAt());

            return new ExpiryEvaluationResult(
                    current.grantId(), normTenant, outcome, reasonCode,
                    expired, evaluatedAt, current.expiresAt(), entry);
        }
    }

    public List<ExpiryAuditEntry> getAuditTrail(String tenantId, UUID grantId) {
        return auditLedger.entriesForGrant(tenantId, grantId);
    }

    public boolean verifyLedgerIntegrity(String tenantId) {
        return auditLedger.verifyIntegrity(tenantId);
    }

    public record ExpiryCheckCommand(
            String tenantId,
            UUID grantId,
            Instant evaluatedAt) {
    }

    public record ExpiryEvaluationResult(
            UUID grantId,
            String tenantId,
            DecisionOutcome outcome,
            DecisionReasonCode reasonCode,
            boolean expired,
            Instant evaluatedAt,
            Instant expiresAt,
            ExpiryAuditEntry auditEntry) {
    }
}
