package com.evpnc.consent.decision.audit;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.ArrayList;
import java.util.HexFormat;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Objects;
import java.util.UUID;
import java.util.concurrent.ConcurrentHashMap;

/**
 * Append-only, tenant-scoped SHA-256 hash-chained audit ledger for PnC consent revocations.
 * Uses length-prefixed canonical framing so field delimiters cannot cause hash-preimage collisions.
 * Delegates durably to a dedicated {@link RevocationAuditStore} when configured, keeping audit
 * persistence isolated from grant writers and strictly append-only across restarts and pods.
 */
public class ImmutableRevocationAuditLedger implements AutoCloseable {

    public static final String GENESIS_HASH = "GENESIS";

    private final RevocationAuditStore durableStore;
    private final Map<String, List<RevocationAuditEntry>> chainsByTenant = new ConcurrentHashMap<>();

    public ImmutableRevocationAuditLedger() {
        this(null);
    }

    public ImmutableRevocationAuditLedger(RevocationAuditStore durableStore) {
        this.durableStore = durableStore;
    }

    public boolean isDurable() {
        return durableStore != null;
    }

    public RevocationAuditEntry append(
            UUID grantId,
            String tenantId,
            String driverRef,
            String hubId,
            String idempotencyKey,
            String reason,
            Instant revokedAt) {
        Objects.requireNonNull(grantId, "grantId must not be null");
        String normalizedTenant = normalizeTenant(tenantId);
        Objects.requireNonNull(driverRef, "driverRef must not be null");
        Objects.requireNonNull(hubId, "hubId must not be null");
        Objects.requireNonNull(reason, "reason must not be null");
        Instant effectiveRevokedAt = Objects.requireNonNull(revokedAt, "revokedAt must not be null")
                .truncatedTo(ChronoUnit.MILLIS);
        String normalizedKey = idempotencyKey == null ? "" : idempotencyKey.trim();

        if (durableStore != null) {
            return durableStore.append(
                    grantId, normalizedTenant, driverRef, hubId, normalizedKey, reason, effectiveRevokedAt);
        }

        List<RevocationAuditEntry> chain = chainsByTenant.computeIfAbsent(
                normalizedTenant, ignored -> new ArrayList<>());
        synchronized (chain) {
            long nextSequence = chain.size() + 1L;
            String previousHash = chain.isEmpty() ? GENESIS_HASH : chain.get(chain.size() - 1).entryHash();
            UUID entryId = UUID.randomUUID();
            String entryHash = computeHash(
                    entryId, nextSequence, grantId, normalizedTenant, driverRef, hubId,
                    normalizedKey, reason, effectiveRevokedAt, previousHash);
            RevocationAuditEntry entry = new RevocationAuditEntry(
                    entryId,
                    nextSequence,
                    grantId,
                    normalizedTenant,
                    driverRef,
                    hubId,
                    normalizedKey,
                    reason,
                    effectiveRevokedAt,
                    previousHash,
                    entryHash);
            chain.add(entry);
            return entry;
        }
    }

    public List<RevocationAuditEntry> entriesForTenant(String tenantId) {
        String normalizedTenant = normalizeTenant(tenantId);
        if (durableStore != null) {
            return durableStore.findByTenant(normalizedTenant);
        }
        List<RevocationAuditEntry> chain = chainsByTenant.get(normalizedTenant);
        if (chain == null) {
            return List.of();
        }
        synchronized (chain) {
            return List.copyOf(chain);
        }
    }

    public List<RevocationAuditEntry> entriesForGrant(String tenantId, UUID grantId) {
        Objects.requireNonNull(grantId, "grantId must not be null");
        String normalizedTenant = normalizeTenant(tenantId);
        if (durableStore != null) {
            return durableStore.findByTenantAndGrant(normalizedTenant, grantId);
        }
        List<RevocationAuditEntry> all = entriesForTenant(normalizedTenant);
        if (all.isEmpty()) {
            return List.of();
        }
        return all.stream()
                .filter(entry -> grantId.equals(entry.grantId()))
                .toList();
    }

    public boolean verifyChain(String tenantId) {
        List<RevocationAuditEntry> entries = entriesForTenant(tenantId);
        String expectedPrevious = GENESIS_HASH;
        long expectedSequence = 1L;
        for (RevocationAuditEntry entry : entries) {
            if (entry.sequence() != expectedSequence
                    || !expectedPrevious.equals(entry.previousHash())
                    || !verifyEntry(entry)) {
                return false;
            }
            expectedPrevious = entry.entryHash();
            expectedSequence++;
        }
        return true;
    }

    public boolean verifyEntry(RevocationAuditEntry entry) {
        if (entry == null) {
            return false;
        }
        String recomputed = computeHash(
                entry.entryId(),
                entry.sequence(),
                entry.grantId(),
                entry.tenantId(),
                entry.driverRef(),
                entry.hubId(),
                entry.idempotencyKey(),
                entry.reason(),
                entry.revokedAt(),
                entry.previousHash());
        return recomputed.equals(entry.entryHash());
    }

    /**
     * Clears only volatile local test state; never deletes durable PostgreSQL audit records.
     */
    public void clear() {
        chainsByTenant.clear();
    }

    @Override
    public void close() {
        if (durableStore != null) {
            durableStore.close();
        }
    }

    static String normalizeTenant(String tenantId) {
        if (tenantId == null || tenantId.isBlank()) {
            throw new IllegalArgumentException("tenantId must not be blank");
        }
        return tenantId.trim().toLowerCase(Locale.ROOT);
    }

    static String computeHash(
            UUID entryId,
            long sequence,
            UUID grantId,
            String tenantId,
            String driverRef,
            String hubId,
            String idempotencyKey,
            String reason,
            Instant revokedAt,
            String previousHash) {
        StringBuilder canonical = new StringBuilder(256);
        appendFramed(canonical, entryId.toString());
        appendFramed(canonical, Long.toString(sequence));
        appendFramed(canonical, grantId.toString());
        appendFramed(canonical, tenantId);
        appendFramed(canonical, driverRef);
        appendFramed(canonical, hubId);
        appendFramed(canonical, idempotencyKey);
        appendFramed(canonical, reason);
        appendFramed(canonical, Long.toString(revokedAt.toEpochMilli()));
        appendFramed(canonical, previousHash);
        try {
            byte[] digest = MessageDigest.getInstance("SHA-256")
                    .digest(canonical.toString().getBytes(StandardCharsets.UTF_8));
            return HexFormat.of().formatHex(digest);
        } catch (NoSuchAlgorithmException ex) {
            throw new IllegalStateException("SHA-256 algorithm unavailable", ex);
        }
    }

    private static void appendFramed(StringBuilder out, String value) {
        out.append(value.length()).append(':').append(value).append('|');
    }
}
