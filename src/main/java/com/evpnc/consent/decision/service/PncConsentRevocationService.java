package com.evpnc.consent.decision.service;

import com.evpnc.consent.decision.api.DecisionApiException;
import com.evpnc.consent.decision.audit.ImmutableRevocationAuditLedger;
import com.evpnc.consent.decision.audit.RevocationAuditEntry;
import com.evpnc.consent.decision.model.GrantProjection;
import com.evpnc.consent.decision.model.GrantStatus;
import com.evpnc.consent.decision.persistence.PostgresRedisConsentStore;
import io.micrometer.core.instrument.Counter;
import io.micrometer.core.instrument.MeterRegistry;
import io.micrometer.core.instrument.simple.SimpleMeterRegistry;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.time.Clock;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.HexFormat;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.UUID;
import java.util.concurrent.locks.ReentrantLock;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.http.HttpStatus;
import tools.jackson.databind.ObjectMapper;

/**
 * Single-domain BIAN consent revocation service enforcing atomic grant state transition,
 * bounded and backing-store durable idempotency replay and conflict detection, fail-closed
 * rejection on already-revoked or expired grants, and immutable hash-chained audit recording.
 */
public class PncConsentRevocationService {

    public static final String METRIC_COMPLETED = "evpnc.decision.revocation.completed";
    public static final String METRIC_REPLAY = "evpnc.decision.revocation.idempotency.replay";
    public static final String METRIC_REJECTED = "evpnc.decision.revocation.rejected";

    private static final Logger LOG = LoggerFactory.getLogger(PncConsentRevocationService.class);
    private static final String OPERATION_REVOKE_GRANT = "revoke_grant";
    private static final int DEFAULT_MAX_IDEMPOTENCY_ENTRIES = 10000;
    private static final long DEFAULT_IDEMPOTENCY_TTL_SECONDS = 3600L;
    private static final long DISTRIBUTED_LOCK_TTL_MS = 5000L;
    private static final int MAX_REASON_LENGTH = 512;
    private static final int MAX_IDEMPOTENCY_KEY_LENGTH = 128;
    private static final int TENANT_LOCK_STRIPES = 64;

    private final PostgresRedisConsentStore consentStore;
    private final ImmutableRevocationAuditLedger auditLedger;
    private final Clock clock;
    private final int maxIdempotencyEntries;
    private final long idempotencyTtlSeconds;
    private final MeterRegistry meterRegistry;
    private final Counter completedCounter;
    private final Counter replayCounter;
    private final ObjectMapper objectMapper;
    private final Map<String, IdempotentRevocationRecord> idempotencyStore;
    private final ReentrantLock[] tenantLocks = createTenantLocks();

    public PncConsentRevocationService(
            PostgresRedisConsentStore consentStore,
            ImmutableRevocationAuditLedger auditLedger,
            Clock clock) {
        this(consentStore, auditLedger, clock, DEFAULT_MAX_IDEMPOTENCY_ENTRIES,
                DEFAULT_IDEMPOTENCY_TTL_SECONDS, new SimpleMeterRegistry(), new ObjectMapper());
    }

    public PncConsentRevocationService(
            PostgresRedisConsentStore consentStore,
            ImmutableRevocationAuditLedger auditLedger,
            Clock clock,
            int maxIdempotencyEntries) {
        this(consentStore, auditLedger, clock, maxIdempotencyEntries,
                DEFAULT_IDEMPOTENCY_TTL_SECONDS, new SimpleMeterRegistry(), new ObjectMapper());
    }

    public PncConsentRevocationService(
            PostgresRedisConsentStore consentStore,
            ImmutableRevocationAuditLedger auditLedger,
            Clock clock,
            int maxIdempotencyEntries,
            long idempotencyTtlSeconds,
            MeterRegistry meterRegistry,
            ObjectMapper objectMapper) {
        this.consentStore = Objects.requireNonNull(consentStore, "consentStore must not be null");
        this.auditLedger = Objects.requireNonNull(auditLedger, "auditLedger must not be null");
        this.clock = Objects.requireNonNull(clock, "clock must not be null");
        this.maxIdempotencyEntries = Math.max(1, maxIdempotencyEntries);
        this.idempotencyTtlSeconds = Math.max(1L, idempotencyTtlSeconds);
        this.meterRegistry = meterRegistry != null ? meterRegistry : new SimpleMeterRegistry();
        this.completedCounter = Counter.builder(METRIC_COMPLETED)
                .description("Number of completed PnC consent revocations")
                .register(this.meterRegistry);
        this.replayCounter = Counter.builder(METRIC_REPLAY)
                .description("Number of idempotent PnC consent revocation replays")
                .register(this.meterRegistry);
        this.objectMapper = objectMapper != null ? objectMapper : new ObjectMapper();
        this.idempotencyStore = new LinkedHashMap<>(Math.min(256, this.maxIdempotencyEntries), 0.75f, true) {
            @Override
            protected boolean removeEldestEntry(Map.Entry<String, IdempotentRevocationRecord> eldest) {
                return size() > PncConsentRevocationService.this.maxIdempotencyEntries;
            }
        };
    }

    public RevocationResult revoke(RevokeCommand command) {
        if (command == null || command.grantId() == null) {
            throw reject(HttpStatus.BAD_REQUEST, "INVALID_REVOCATION_REQUEST", "grantId is required");
        }
        String normalizedTenant = normalizeTenant(command.tenantId());
        String normalizedReason = validateReason(command.reason());
        String normalizedKey = validateIdempotencyKey(command.idempotencyKey());
        String fingerprint = computeFingerprint(normalizedTenant, command.grantId(), normalizedReason);
        String cacheKey = normalizedKey.isEmpty()
                ? ""
                : OPERATION_REVOKE_GRANT + "|" + normalizedTenant + "|" + normalizedKey;

        ReentrantLock tenantLock = lockForTenant(normalizedTenant);
        tenantLock.lock();
        try {
            Instant now = clock.instant();
            if (!cacheKey.isEmpty()) {
                Optional<RevocationResult> replayed = lookupReplay(cacheKey, fingerprint, now);
                if (replayed.isPresent()) {
                    replayCounter.increment();
                    return replayed.get();
                }
            }

            boolean useDistributedLock = !cacheKey.isEmpty() && consentStore.hasDistributedIdempotencyBacking();
            String lockToken = useDistributedLock ? UUID.randomUUID().toString() : null;
            if (useDistributedLock && !consentStore.tryAcquireIdempotencyLock(
                    cacheKey, lockToken, DISTRIBUTED_LOCK_TTL_MS)) {
                Optional<RevocationResult> retried = lookupReplay(cacheKey, fingerprint, clock.instant());
                if (retried.isPresent()) {
                    replayCounter.increment();
                    return retried.get();
                }
                throw reject(HttpStatus.CONFLICT, "IDEMPOTENCY_IN_FLIGHT",
                        "Revocation request with this Idempotency-Key is currently in flight");
            }

            try {
                if (useDistributedLock) {
                    Optional<RevocationResult> afterLock = lookupReplay(cacheKey, fingerprint, clock.instant());
                    if (afterLock.isPresent()) {
                        replayCounter.increment();
                        return afterLock.get();
                    }
                }
                return executeRevocation(command.grantId(), normalizedTenant, normalizedKey,
                        normalizedReason, cacheKey, fingerprint);
            } finally {
                if (useDistributedLock) {
                    consentStore.releaseIdempotencyLock(cacheKey, lockToken);
                }
            }
        } finally {
            tenantLock.unlock();
        }
    }

    private RevocationResult executeRevocation(
            UUID grantId,
            String normalizedTenant,
            String normalizedKey,
            String normalizedReason,
            String cacheKey,
            String fingerprint) {
        PostgresRedisConsentStore.GrantRecord grantRecord = consentStore.findGrantDurable(grantId)
                .orElseThrow(() -> reject(
                        HttpStatus.NOT_FOUND, "GRANT_NOT_FOUND", "Grant not found: " + grantId));

        GrantProjection current = grantRecord.projection();
        if (!normalizedTenant.equals(current.tenantId())) {
            throw reject(HttpStatus.FORBIDDEN, "TENANT_MISMATCH", "Grant belongs to another tenant");
        }
        if (current.status() == GrantStatus.REVOKED) {
            throw reject(HttpStatus.CONFLICT, "GRANT_ALREADY_REVOKED",
                    "Consent grant is already revoked: " + grantId);
        }
        Instant revokedAt = clock.instant().truncatedTo(ChronoUnit.MILLIS);
        if (current.status() == GrantStatus.EXPIRED
                || (current.expiresAt() != null && !current.expiresAt().isAfter(revokedAt))) {
            throw reject(HttpStatus.CONFLICT, "GRANT_ALREADY_EXPIRED",
                    "Consent grant is already expired: " + grantId);
        }

        long nextVersion = current.version() + 1L;
        GrantProjection revokedProjection = new GrantProjection(
                current.grantId(),
                current.tenantId(),
                nextVersion,
                current.driverRef(),
                current.hubId(),
                current.purposes(),
                current.dataCategories(),
                GrantStatus.REVOKED,
                current.safeguardId(),
                current.grantedAt(),
                current.expiresAt(),
                revokedAt,
                revokedAt);

        boolean transitioned = consentStore.revokeGrantAtomic(
                new PostgresRedisConsentStore.GrantRecord(
                        revokedProjection,
                        grantRecord.mandateId(),
                        grantRecord.emaid(),
                        grantRecord.spendCapMinor(),
                        grantRecord.receiptJws()),
                current.version());
        if (!transitioned) {
            throw reject(HttpStatus.CONFLICT, "GRANT_ALREADY_REVOKED",
                    "Consent grant was concurrently revoked: " + grantId);
        }

        RevocationAuditEntry entry;
        try {
            entry = auditLedger.append(
                    revokedProjection.grantId(),
                    normalizedTenant,
                    revokedProjection.driverRef(),
                    revokedProjection.hubId(),
                    normalizedKey,
                    normalizedReason,
                    revokedAt);
        } catch (RuntimeException ex) {
            LOG.error("Revocation audit append failed after grant transition: grantId={} tenantId={}",
                    revokedProjection.grantId(), normalizedTenant, ex);
            throw ex;
        }

        RevocationResult result = new RevocationResult(
                revokedProjection.grantId(),
                normalizedTenant,
                GrantStatus.REVOKED.name(),
                nextVersion,
                revokedAt,
                false,
                entry);

        if (!cacheKey.isEmpty()) {
            Instant expiresAt = revokedAt.plusSeconds(idempotencyTtlSeconds);
            synchronized (idempotencyStore) {
                idempotencyStore.put(cacheKey, new IdempotentRevocationRecord(fingerprint, result, expiresAt));
            }
            if (consentStore.hasDistributedIdempotencyBacking()) {
                String json = objectMapper.writeValueAsString(result);
                consentStore.saveCommandIdempotency(
                        cacheKey, normalizedTenant, fingerprint, json, expiresAt, revokedAt);
            }
        }
        completedCounter.increment();
        return result;
    }

    private Optional<RevocationResult> lookupReplay(String cacheKey, String expectedFingerprint, Instant now) {
        IdempotentRevocationRecord local;
        synchronized (idempotencyStore) {
            local = idempotencyStore.get(cacheKey);
            if (local != null && !local.expiresAt().isAfter(now)) {
                idempotencyStore.remove(cacheKey);
                local = null;
            }
        }
        if (local != null) {
            assertSamePayload(local.fingerprint(), expectedFingerprint);
            return Optional.of(local.result().asReplay());
        }
        if (consentStore.hasDistributedIdempotencyBacking()) {
            Optional<PostgresRedisConsentStore.StoredIdempotencyRecord> durable =
                    consentStore.findCommandIdempotency(cacheKey, now);
            if (durable.isPresent()) {
                PostgresRedisConsentStore.StoredIdempotencyRecord stored = durable.get();
                assertSamePayload(stored.fingerprint(), expectedFingerprint);
                RevocationResult parsed = objectMapper.readValue(stored.responseJson(), RevocationResult.class);
                synchronized (idempotencyStore) {
                    idempotencyStore.put(cacheKey, new IdempotentRevocationRecord(
                            stored.fingerprint(), parsed, stored.expiresAt()));
                }
                return Optional.of(parsed.asReplay());
            }
        }
        return Optional.empty();
    }

    public boolean isAuditChainValid(String tenantId) {
        return auditLedger.verifyChain(normalizeTenant(tenantId));
    }

    public AuditTrailView getAuditTrail(String tenantId, UUID grantId) {
        String normalizedTenant = normalizeTenant(tenantId);
        if (grantId == null) {
            throw reject(HttpStatus.BAD_REQUEST, "INVALID_REVOCATION_REQUEST", "grantId is required");
        }
        PostgresRedisConsentStore.GrantRecord grantRecord = consentStore.findGrantDurable(grantId)
                .orElseThrow(() -> reject(
                        HttpStatus.NOT_FOUND, "GRANT_NOT_FOUND", "Grant not found: " + grantId));
        if (!normalizedTenant.equals(grantRecord.projection().tenantId())) {
            throw reject(HttpStatus.FORBIDDEN, "TENANT_MISMATCH", "Grant belongs to another tenant");
        }
        List<RevocationAuditEntry> entries = auditLedger.entriesForGrant(normalizedTenant, grantId);
        boolean chainValid = auditLedger.verifyChain(normalizedTenant);
        return new AuditTrailView(grantId, normalizedTenant, chainValid, entries);
    }

    public void clearIdempotencyCache() {
        synchronized (idempotencyStore) {
            idempotencyStore.clear();
        }
    }

    private ReentrantLock lockForTenant(String normalizedTenant) {
        return tenantLocks[Math.floorMod(normalizedTenant.hashCode(), tenantLocks.length)];
    }

    private static ReentrantLock[] createTenantLocks() {
        ReentrantLock[] locks = new ReentrantLock[TENANT_LOCK_STRIPES];
        for (int i = 0; i < locks.length; i++) {
            locks[i] = new ReentrantLock();
        }
        return locks;
    }

    private String validateIdempotencyKey(String idempotencyKey) {
        if (idempotencyKey == null) {
            return "";
        }
        String trimmed = idempotencyKey.trim();
        if (trimmed.length() > MAX_IDEMPOTENCY_KEY_LENGTH) {
            throw reject(HttpStatus.BAD_REQUEST, "INVALID_REVOCATION_REQUEST",
                    "Idempotency-Key exceeds maximum length of " + MAX_IDEMPOTENCY_KEY_LENGTH);
        }
        return trimmed;
    }

    private void assertSamePayload(String storedFingerprint, String incomingFingerprint) {
        if (!Objects.equals(storedFingerprint, incomingFingerprint)) {
            throw reject(HttpStatus.CONFLICT, "IDEMPOTENCY_KEY_CONFLICT",
                    "Idempotency-Key reused with a conflicting revocation payload");
        }
    }

    private DecisionApiException reject(HttpStatus status, String code, String message) {
        meterRegistry.counter(METRIC_REJECTED, "code", code).increment();
        return new DecisionApiException(status, code, message);
    }

    private String normalizeTenant(String tenantId) {
        if (tenantId == null || tenantId.isBlank()) {
            throw reject(HttpStatus.BAD_REQUEST, "TENANT_HEADER_BLANK",
                    "X-Tenant-Id header must not be blank");
        }
        return tenantId.trim().toLowerCase(Locale.ROOT);
    }

    private String validateReason(String reason) {
        if (reason == null || reason.isBlank()) {
            throw reject(HttpStatus.BAD_REQUEST, "INVALID_REVOCATION_REQUEST",
                    "Revocation reason must not be blank");
        }
        String trimmed = reason.trim();
        if (trimmed.length() > MAX_REASON_LENGTH) {
            throw reject(HttpStatus.BAD_REQUEST, "INVALID_REVOCATION_REQUEST",
                    "Revocation reason exceeds maximum length of " + MAX_REASON_LENGTH);
        }
        return trimmed;
    }

    private static String computeFingerprint(String tenantId, UUID grantId, String reason) {
        String framed = tenantId.length() + ":" + tenantId + "|"
                + grantId + "|" + reason.length() + ":" + reason;
        try {
            byte[] hash = MessageDigest.getInstance("SHA-256")
                    .digest(framed.getBytes(StandardCharsets.UTF_8));
            return HexFormat.of().formatHex(hash);
        } catch (NoSuchAlgorithmException ex) {
            throw new IllegalStateException("SHA-256 algorithm unavailable", ex);
        }
    }

    /**
     * Command input for revoking an active PnC consent grant.
     */
    public record RevokeCommand(UUID grantId, String tenantId, String idempotencyKey, String reason) {
    }

    /**
     * Result returned on initial revocation or idempotent replay.
     */
    public record RevocationResult(
            UUID grantId,
            String tenantId,
            String status,
            long version,
            Instant revokedAt,
            boolean idempotentReplay,
            RevocationAuditEntry auditEntry) {

        RevocationResult asReplay() {
            return new RevocationResult(
                    grantId, tenantId, status, version, revokedAt, true, auditEntry);
        }
    }

    /**
     * Tenant-scoped immutable audit trail projection for a consent grant.
     */
    public record AuditTrailView(
            UUID grantId,
            String tenantId,
            boolean chainValid,
            List<RevocationAuditEntry> entries) {
    }

    private record IdempotentRevocationRecord(
            String fingerprint,
            RevocationResult result,
            Instant expiresAt) {
    }
}
