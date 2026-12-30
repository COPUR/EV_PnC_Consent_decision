package com.evpnc.consent.decision.service;

import com.evpnc.consent.decision.api.DecisionApiException;
import com.evpnc.consent.decision.audit.ImmutableRevocationAuditLedger;
import com.evpnc.consent.decision.audit.RevocationAuditEntry;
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
 * Atomic, fail-closed PnC consent revocation service with idempotency and immutable audit trail (CON-57).
 */
@Service
public class PncConsentRevocationService {

    private final PostgresRedisConsentStore consentStore;
    private final ImmutableRevocationAuditLedger auditLedger;
    private final Clock clock;
    private final ConcurrentHashMap<UUID, Object> grantLocks = new ConcurrentHashMap<>();
    private final ConcurrentHashMap<String, RecordedRevocation> revocationsByIdemKey =
            new ConcurrentHashMap<>();

    public PncConsentRevocationService(
            PostgresRedisConsentStore consentStore,
            ImmutableRevocationAuditLedger auditLedger,
            Clock clock) {
        this.consentStore = Objects.requireNonNull(consentStore, "consentStore must not be null");
        this.auditLedger = Objects.requireNonNull(auditLedger, "auditLedger must not be null");
        this.clock = Objects.requireNonNull(clock, "clock must not be null");
    }

    public RevocationResult revoke(RevokeCommand command) {
        if (command == null || command.tenantId() == null || command.tenantId().isBlank()) {
            throw new DecisionApiException(
                    HttpStatus.BAD_REQUEST, "INVALID_REVOCATION_REQUEST", "tenantId is required");
        }
        if (command.grantId() == null) {
            throw new DecisionApiException(
                    HttpStatus.BAD_REQUEST, "INVALID_REVOCATION_REQUEST", "grantId is required");
        }
        if (command.reason() == null || command.reason().isBlank()) {
            throw new DecisionApiException(
                    HttpStatus.BAD_REQUEST, "INVALID_REVOCATION_REQUEST", "revocation reason is required");
        }

        String normTenant = command.tenantId().trim().toLowerCase(Locale.ROOT);
        String normReason = command.reason().trim();
        String normKey = command.idempotencyKey() == null ? "" : command.idempotencyKey().trim();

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

            if (!normKey.isEmpty()) {
                String compositeKey = normTenant + "|" + command.grantId() + "|" + normKey;
                RecordedRevocation prior = revocationsByIdemKey.get(compositeKey);
                if (prior != null) {
                    if (!prior.reason().equals(normReason)) {
                        throw new DecisionApiException(
                                HttpStatus.CONFLICT, "IDEMPOTENCY_KEY_CONFLICT",
                                "Idempotency-Key already used with a different revocation reason");
                    }
                    return new RevocationResult(
                            prior.result().grantId(),
                            prior.result().tenantId(),
                            prior.result().status(),
                            prior.result().revokedAt(),
                            prior.result().auditEntry(),
                            true);
                }
            }

            GrantProjection current = existing.projection();
            if (current.status() == GrantStatus.REVOKED) {
                throw new DecisionApiException(
                        HttpStatus.CONFLICT, "GRANT_ALREADY_REVOKED",
                        "Grant is already revoked: " + command.grantId());
            }

            Instant now = clock.instant();
            GrantProjection revokedProjection = new GrantProjection(
                    current.grantId(),
                    current.tenantId(),
                    current.version() + 1L,
                    current.driverRef(),
                    current.hubId(),
                    current.purposes(),
                    current.dataCategories(),
                    GrantStatus.REVOKED,
                    current.safeguardId(),
                    current.grantedAt(),
                    current.expiresAt(),
                    now,
                    now);
            consentStore.saveGrant(new PostgresRedisConsentStore.GrantRecord(
                    revokedProjection,
                    existing.mandateId(),
                    existing.emaid(),
                    existing.spendCapMinor(),
                    existing.receiptJws()));

            RevocationAuditEntry auditEntry = auditLedger.append(
                    normTenant, current.grantId(), current.driverRef(), normReason, normKey, now);
            RevocationResult result = new RevocationResult(
                    current.grantId(), normTenant, GrantStatus.REVOKED, now, auditEntry, false);

            if (!normKey.isEmpty()) {
                String compositeKey = normTenant + "|" + command.grantId() + "|" + normKey;
                revocationsByIdemKey.put(compositeKey, new RecordedRevocation(normReason, result));
            }
            return result;
        }
    }

    public List<RevocationAuditEntry> getAuditTrail(String tenantId, UUID grantId) {
        return auditLedger.entriesForGrant(tenantId, grantId);
    }

    public boolean verifyLedgerIntegrity(String tenantId) {
        return auditLedger.verifyIntegrity(tenantId);
    }

    public record RevokeCommand(
            String tenantId,
            UUID grantId,
            String reason,
            String idempotencyKey) {
    }

    public record RevocationResult(
            UUID grantId,
            String tenantId,
            GrantStatus status,
            Instant revokedAt,
            RevocationAuditEntry auditEntry,
            boolean idempotentReplay) {
    }

    private record RecordedRevocation(String reason, RevocationResult result) {
    }
}
