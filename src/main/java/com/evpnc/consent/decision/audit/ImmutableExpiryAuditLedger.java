package com.evpnc.consent.decision.audit;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.time.Instant;
import java.util.ArrayList;
import java.util.HexFormat;
import java.util.List;
import java.util.Locale;
import java.util.Objects;
import java.util.UUID;
import java.util.concurrent.ConcurrentHashMap;
import org.springframework.stereotype.Component;

/**
 * Append-only, tenant-scoped, SHA-256 hash-chained audit ledger for PnC consent expiry checks (CON-58).
 */
@Component
public class ImmutableExpiryAuditLedger {

    public static final String GENESIS_HASH =
            "0000000000000000000000000000000000000000000000000000000000000000";

    private final ConcurrentHashMap<String, List<ExpiryAuditEntry>> chainsByTenant =
            new ConcurrentHashMap<>();

    public ExpiryAuditEntry append(
            String tenantId,
            UUID grantId,
            String driverRef,
            String outcome,
            String reasonCode,
            Instant evaluatedAt,
            Instant expiresAt) {
        String normTenant = normalizeTenant(tenantId);
        Objects.requireNonNull(grantId, "grantId must not be null");
        Objects.requireNonNull(evaluatedAt, "evaluatedAt must not be null");

        List<ExpiryAuditEntry> chain =
                chainsByTenant.computeIfAbsent(normTenant, ignored -> new ArrayList<>());
        synchronized (chain) {
            long sequence = chain.size() + 1L;
            String previousHash = chain.isEmpty() ? GENESIS_HASH : chain.get(chain.size() - 1).entryHash();
            UUID auditId = UUID.randomUUID();
            String safeDriver = driverRef == null ? "" : driverRef.trim();
            String safeOutcome = outcome == null ? "" : outcome.trim();
            String safeReason = reasonCode == null ? "" : reasonCode.trim();
            String entryHash = computeHash(
                    sequence, auditId, normTenant, grantId, safeDriver,
                    safeOutcome, safeReason, evaluatedAt, expiresAt, previousHash);
            ExpiryAuditEntry entry = new ExpiryAuditEntry(
                    sequence, auditId, normTenant, grantId, safeDriver,
                    safeOutcome, safeReason, evaluatedAt, expiresAt, previousHash, entryHash);
            chain.add(entry);
            return entry;
        }
    }

    public List<ExpiryAuditEntry> entriesForTenant(String tenantId) {
        List<ExpiryAuditEntry> chain = chainsByTenant.get(normalizeTenant(tenantId));
        if (chain == null) {
            return List.of();
        }
        synchronized (chain) {
            return List.copyOf(chain);
        }
    }

    public List<ExpiryAuditEntry> entriesForGrant(String tenantId, UUID grantId) {
        Objects.requireNonNull(grantId, "grantId must not be null");
        return entriesForTenant(tenantId).stream()
                .filter(entry -> grantId.equals(entry.grantId()))
                .toList();
    }

    public boolean verifyIntegrity(String tenantId) {
        List<ExpiryAuditEntry> snapshot = entriesForTenant(tenantId);
        String expectedPrev = GENESIS_HASH;
        for (int i = 0; i < snapshot.size(); i++) {
            ExpiryAuditEntry e = snapshot.get(i);
            if (e.sequence() != i + 1L || !expectedPrev.equals(e.previousHash())) {
                return false;
            }
            String recomputed = computeHash(
                    e.sequence(), e.auditId(), e.tenantId(), e.grantId(), e.driverRef(),
                    e.outcome(), e.reasonCode(), e.evaluatedAt(), e.expiresAt(), e.previousHash());
            if (!recomputed.equals(e.entryHash())) {
                return false;
            }
            expectedPrev = e.entryHash();
        }
        return true;
    }

    private static String computeHash(
            long sequence,
            UUID auditId,
            String tenantId,
            UUID grantId,
            String driverRef,
            String outcome,
            String reasonCode,
            Instant evaluatedAt,
            Instant expiresAt,
            String previousHash) {
        String payload = sequence + "|" + auditId + "|" + tenantId + "|" + grantId + "|"
                + driverRef + "|" + outcome + "|" + reasonCode + "|"
                + evaluatedAt + "|" + (expiresAt == null ? "" : expiresAt) + "|" + previousHash;
        try {
            MessageDigest md = MessageDigest.getInstance("SHA-256");
            return HexFormat.of().formatHex(md.digest(payload.getBytes(StandardCharsets.UTF_8)));
        } catch (NoSuchAlgorithmException ex) {
            throw new IllegalStateException("SHA-256 unavailable", ex);
        }
    }

    private static String normalizeTenant(String tenantId) {
        if (tenantId == null || tenantId.isBlank()) {
            throw new IllegalArgumentException("tenantId must not be blank");
        }
        return tenantId.trim().toLowerCase(Locale.ROOT);
    }
}
