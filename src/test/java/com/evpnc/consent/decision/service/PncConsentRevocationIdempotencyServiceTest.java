package com.evpnc.consent.decision.service;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import com.evpnc.consent.decision.api.DecisionApiException;
import com.evpnc.consent.decision.audit.ImmutableRevocationAuditLedger;
import com.evpnc.consent.decision.audit.RevocationAuditEntry;
import com.evpnc.consent.decision.cache.BoundedDecisionCache;
import com.evpnc.consent.decision.model.GrantProjection;
import com.evpnc.consent.decision.model.GrantStatus;
import com.evpnc.consent.decision.persistence.PostgresRedisConsentStore;
import com.evpnc.consent.decision.projection.ConsentReadModelStore;
import io.micrometer.core.instrument.MeterRegistry;
import io.micrometer.core.instrument.simple.SimpleMeterRegistry;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Clock;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.UUID;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.atomic.AtomicBoolean;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.http.HttpStatus;
import org.yaml.snakeyaml.Yaml;
import tools.jackson.databind.ObjectMapper;

/**
 * Unit tests for {@link PncConsentRevocationService}, {@link ImmutableRevocationAuditLedger},
 * {@link RevocationAuditEntry}, durable cross-pod idempotency replay/conflict handling, atomic
 * failure protection, hash-chain verification, and CON-88 manifest/contract invariants.
 */
class PncConsentRevocationIdempotencyServiceTest {

    private static final String TENANT = "tr-evpnc-emsp-01";
    private static final Instant FIXED_NOW = Instant.parse("2026-12-30T15:00:00Z");

    private Clock fixedClock;
    private ConsentReadModelStore readModelStore;
    private PostgresRedisConsentStore consentStore;
    private ImmutableRevocationAuditLedger auditLedger;
    private MeterRegistry meterRegistry;
    private PncConsentRevocationService service;

    @BeforeEach
    void setUp() {
        fixedClock = Clock.fixed(FIXED_NOW, ZoneOffset.UTC);
        BoundedDecisionCache cache = new BoundedDecisionCache(1000, fixedClock);
        readModelStore = new ConsentReadModelStore(cache);
        consentStore = new PostgresRedisConsentStore(readModelStore, "", "", "", false, "");
        auditLedger = new ImmutableRevocationAuditLedger();
        meterRegistry = new SimpleMeterRegistry();
        service = new PncConsentRevocationService(
                consentStore, auditLedger, fixedClock, 2, 3600L, meterRegistry, new ObjectMapper());
    }

    @Test
    void idempotentReplayReturnsOriginalResultDetectsConflictsAndRecordsMetrics() {
        UUID grant1 = saveGrant(TENANT, "drv_unit_01", GrantStatus.ACTIVE);
        UUID grant2 = saveGrant(TENANT, "drv_unit_02", GrantStatus.ACTIVE);

        PncConsentRevocationService.RevocationResult first = service.revoke(
                new PncConsentRevocationService.RevokeCommand(
                        grant1, TENANT, "idem-unit-1", "USER_WITHDRAWAL"));
        assertThat(first.idempotentReplay()).isFalse();
        assertThat(first.version()).isEqualTo(2L);
        assertThat(first.status()).isEqualTo(GrantStatus.REVOKED.name());
        assertThat(first.auditEntry().sequence()).isEqualTo(1L);
        assertThat(first.auditEntry().previousHash()).isEqualTo(ImmutableRevocationAuditLedger.GENESIS_HASH);
        assertThat(auditLedger.verifyEntry(first.auditEntry())).isTrue();

        PncConsentRevocationService.RevocationResult replay = service.revoke(
                new PncConsentRevocationService.RevokeCommand(
                        grant1, "  TR-EVPNC-EMSP-01 ", " idem-unit-1 ", "USER_WITHDRAWAL"));
        assertThat(replay.idempotentReplay()).isTrue();
        assertThat(replay.auditEntry()).isEqualTo(first.auditEntry());
        assertThat(auditLedger.entriesForTenant(TENANT)).hasSize(1);

        assertThatThrownBy(() -> service.revoke(
                new PncConsentRevocationService.RevokeCommand(
                        grant2, TENANT, "idem-unit-1", "USER_WITHDRAWAL")))
                .isInstanceOf(DecisionApiException.class)
                .satisfies(ex -> {
                    DecisionApiException api = (DecisionApiException) ex;
                    assertThat(api.status()).isEqualTo(HttpStatus.CONFLICT);
                    assertThat(api.code()).isEqualTo("IDEMPOTENCY_KEY_CONFLICT");
                });

        assertThatThrownBy(() -> service.revoke(
                new PncConsentRevocationService.RevokeCommand(
                        grant1, TENANT, "idem-unit-1", "DIFFERENT_REASON")))
                .isInstanceOf(DecisionApiException.class)
                .satisfies(ex -> {
                    DecisionApiException api = (DecisionApiException) ex;
                    assertThat(api.status()).isEqualTo(HttpStatus.CONFLICT);
                    assertThat(api.code()).isEqualTo("IDEMPOTENCY_KEY_CONFLICT");
                });

        PncConsentRevocationService.RevocationResult second = service.revoke(
                new PncConsentRevocationService.RevokeCommand(
                        grant2, TENANT, null, "OPERATOR_TERMINATION"));
        assertThat(second.idempotentReplay()).isFalse();
        assertThat(second.auditEntry().sequence()).isEqualTo(2L);
        assertThat(second.auditEntry().previousHash()).isEqualTo(first.auditEntry().entryHash());
        assertThat(auditLedger.verifyChain(TENANT)).isTrue();
        assertThat(auditLedger.entriesForTenant(TENANT)).hasSize(2);

        assertThat(meterRegistry.counter(PncConsentRevocationService.METRIC_COMPLETED).count()).isEqualTo(2.0d);
        assertThat(meterRegistry.counter(PncConsentRevocationService.METRIC_REPLAY).count()).isEqualTo(1.0d);
        assertThat(meterRegistry.counter(
                PncConsentRevocationService.METRIC_REJECTED, "code", "IDEMPOTENCY_KEY_CONFLICT").count())
                .isEqualTo(2.0d);
    }

    @Test
    void boundedLruEvictionExpiredGrantAndHashChainTamperVerificationCoverEdgeCases() {
        UUID grant1 = saveGrant(TENANT, "drv_lru_01", GrantStatus.ACTIVE);
        UUID grant2 = saveGrant(TENANT, "drv_lru_02", GrantStatus.ACTIVE);
        UUID grant3 = saveGrant(TENANT, "drv_lru_03", GrantStatus.ACTIVE);
        UUID expiredGrant = saveGrant(TENANT, "drv_exp_04", GrantStatus.EXPIRED);

        service.revoke(new PncConsentRevocationService.RevokeCommand(grant1, TENANT, "k1", "R1"));
        service.revoke(new PncConsentRevocationService.RevokeCommand(grant2, TENANT, "k2", "R2"));
        service.revoke(new PncConsentRevocationService.RevokeCommand(grant3, TENANT, "k3", "R3"));

        // k1 was evicted by maxEntries=2; re-submitting fails closed as already revoked.
        assertThatThrownBy(() -> service.revoke(
                new PncConsentRevocationService.RevokeCommand(grant1, TENANT, "k1", "R1")))
                .isInstanceOf(DecisionApiException.class)
                .satisfies(ex -> assertThat(((DecisionApiException) ex).code())
                        .isEqualTo("GRANT_ALREADY_REVOKED"));

        // Already-expired grant is rejected with explicit BIAN illegal-transition error.
        assertThatThrownBy(() -> service.revoke(
                new PncConsentRevocationService.RevokeCommand(expiredGrant, TENANT, "k-exp", "EXPIRED_TEST")))
                .isInstanceOf(DecisionApiException.class)
                .satisfies(ex -> {
                    DecisionApiException api = (DecisionApiException) ex;
                    assertThat(api.status()).isEqualTo(HttpStatus.CONFLICT);
                    assertThat(api.code()).isEqualTo("GRANT_ALREADY_EXPIRED");
                });

        // Time-expired grant whose stored status is still ACTIVE also fails closed as GRANT_ALREADY_EXPIRED.
        UUID timeExpiredGrant = UUID.randomUUID();
        consentStore.saveGrant(new PostgresRedisConsentStore.GrantRecord(
                new GrantProjection(
                        timeExpiredGrant, TENANT, 1L, "drv_time_exp", "hubject",
                        Set.of("CHARGING_AUTHORISATION"), Set.of("EMAID_CONTRACT_REF"),
                        GrantStatus.ACTIVE, UUID.randomUUID(), FIXED_NOW.minusSeconds(7200),
                        FIXED_NOW, null, FIXED_NOW.minusSeconds(7200)),
                "mnd-time-exp", "TR*EMS*EXP*01", 100000L, "jws"));
        assertThatThrownBy(() -> service.revoke(
                new PncConsentRevocationService.RevokeCommand(
                        timeExpiredGrant, TENANT, "k-time-exp", "EXPIRED_BOUNDARY")))
                .isInstanceOf(DecisionApiException.class)
                .satisfies(ex -> {
                    DecisionApiException api = (DecisionApiException) ex;
                    assertThat(api.status()).isEqualTo(HttpStatus.CONFLICT);
                    assertThat(api.code()).isEqualTo("GRANT_ALREADY_EXPIRED");
                });

        PncConsentRevocationService.AuditTrailView view = service.getAuditTrail(TENANT, grant2);
        assertThat(view.chainValid()).isTrue();
        assertThat(view.entries()).hasSize(1);
        assertThat(view.entries().get(0).sequence()).isEqualTo(2L);

        RevocationAuditEntry genuine = view.entries().get(0);
        RevocationAuditEntry tampered = new RevocationAuditEntry(
                genuine.entryId(),
                genuine.sequence(),
                genuine.grantId(),
                genuine.tenantId(),
                genuine.driverRef(),
                genuine.hubId(),
                genuine.idempotencyKey(),
                "TAMPERED_REASON",
                genuine.revokedAt(),
                genuine.previousHash(),
                genuine.entryHash());
        assertThat(auditLedger.verifyEntry(tampered)).isFalse();
        assertThat(auditLedger.verifyEntry(null)).isFalse();
        assertThat(auditLedger.verifyChain("empty-tenant")).isTrue();
        assertThat(auditLedger.entriesForGrant(TENANT, UUID.randomUUID())).isEmpty();
        assertThat(auditLedger.entriesForGrant("empty-tenant", UUID.randomUUID())).isEmpty();

        // Framing prevents pipe-delimiter preimage collision between idempotencyKey and reason.
        RevocationAuditEntry a = auditLedger.append(
                UUID.randomUUID(), "tenant-frame-a", "d", "h", "x|y", "z", FIXED_NOW);
        RevocationAuditEntry b = auditLedger.append(
                UUID.randomUUID(), "tenant-frame-b", "d", "h", "x", "y|z", FIXED_NOW);
        assertThat(a.entryHash()).isNotEqualTo(b.entryHash());
        assertThat(auditLedger.verifyChain("tenant-frame-a")).isTrue();
        assertThat(auditLedger.verifyChain("tenant-frame-b")).isTrue();

        assertThatThrownBy(() -> new RevocationAuditEntry(
                UUID.randomUUID(), 0L, grant1, TENANT, "d", "h", null, "r", FIXED_NOW, "GENESIS", "hash"))
                .isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> auditLedger.entriesForTenant(" "))
                .isInstanceOf(IllegalArgumentException.class);

        service.clearIdempotencyCache();
        auditLedger.clear();
        assertThat(auditLedger.entriesForTenant(TENANT)).isEmpty();
    }

    @Test
    void durableBackingStoreReplaysAcrossPodsAndHandlesInFlightLockAndStorageFailures() {
        Map<String, PostgresRedisConsentStore.StoredIdempotencyRecord> durableStore = new ConcurrentHashMap<>();
        AtomicBoolean allowLock = new AtomicBoolean(true);
        AtomicBoolean failSaveGrant = new AtomicBoolean(false);

        PostgresRedisConsentStore distributedStore = new PostgresRedisConsentStore(
                readModelStore, "", "", "", false, "") {
            @Override
            public boolean hasDistributedIdempotencyBacking() {
                return true;
            }

            @Override
            public boolean tryAcquireIdempotencyLock(String cacheKey, String lockToken, long ttlMs) {
                return allowLock.get();
            }

            @Override
            public void releaseIdempotencyLock(String cacheKey, String lockToken) {
                // No-op in test stub.
            }

            @Override
            public Optional<StoredIdempotencyRecord> findCommandIdempotency(String cacheKey, Instant now) {
                StoredIdempotencyRecord rec = durableStore.get(cacheKey);
                return (rec != null && rec.expiresAt().isAfter(now)) ? Optional.of(rec) : Optional.empty();
            }

            @Override
            public void saveCommandIdempotency(
                    String cacheKey, String tenantId, String fp, String json, Instant exp, Instant now) {
                durableStore.put(cacheKey, new StoredIdempotencyRecord(fp, json, exp));
            }

            @Override
            public GrantRecord saveGrant(GrantRecord record) {
                if (failSaveGrant.get()) {
                    throw new IllegalStateException("Simulated Postgres write failure");
                }
                return super.saveGrant(record);
            }
        };

        PncConsentRevocationService podA = new PncConsentRevocationService(
                distributedStore, auditLedger, fixedClock, 100, 3600L, meterRegistry, new ObjectMapper());
        PncConsentRevocationService podB = new PncConsentRevocationService(
                distributedStore, auditLedger, fixedClock, 100, 3600L, meterRegistry, new ObjectMapper());

        UUID grantId = UUID.randomUUID();
        distributedStore.saveGrant(new PostgresRedisConsentStore.GrantRecord(
                new GrantProjection(
                        grantId, TENANT, 1L, "drv_pod_01", "hubject",
                        Set.of("CHARGING_AUTHORISATION"), Set.of("EMAID_CONTRACT_REF"),
                        GrantStatus.ACTIVE, UUID.randomUUID(), FIXED_NOW.minusSeconds(60),
                        FIXED_NOW.plusSeconds(3600), null, FIXED_NOW),
                "mnd-pod-01", "TR*EMS*POD*01", 100000L, "jws"));

        // Storage failure leaves zero audit entries and zero idempotency records.
        failSaveGrant.set(true);
        assertThatThrownBy(() -> podA.revoke(
                new PncConsentRevocationService.RevokeCommand(grantId, TENANT, "idem-pod-1", "POD_REVOKE")))
                .isInstanceOf(IllegalStateException.class);
        assertThat(auditLedger.entriesForTenant(TENANT)).isEmpty();
        assertThat(durableStore).isEmpty();

        // Contended in-flight lock fails closed with 409 IDEMPOTENCY_IN_FLIGHT.
        failSaveGrant.set(false);
        allowLock.set(false);
        assertThatThrownBy(() -> podA.revoke(
                new PncConsentRevocationService.RevokeCommand(grantId, TENANT, "idem-pod-1", "POD_REVOKE")))
                .isInstanceOf(DecisionApiException.class)
                .satisfies(ex -> assertThat(((DecisionApiException) ex).code())
                        .isEqualTo("IDEMPOTENCY_IN_FLIGHT"));

        // Pod A succeeds and persists to durable store; Pod B replays identically without new audit entry.
        allowLock.set(true);
        PncConsentRevocationService.RevocationResult first = podA.revoke(
                new PncConsentRevocationService.RevokeCommand(grantId, TENANT, "idem-pod-1", "POD_REVOKE"));
        assertThat(first.idempotentReplay()).isFalse();

        PncConsentRevocationService.RevocationResult replayOnPodB = podB.revoke(
                new PncConsentRevocationService.RevokeCommand(grantId, TENANT, "idem-pod-1", "POD_REVOKE"));
        assertThat(replayOnPodB.idempotentReplay()).isTrue();
        assertThat(replayOnPodB.auditEntry()).isEqualTo(first.auditEntry());
        assertThat(auditLedger.entriesForTenant(TENANT)).hasSize(1);

        // Pod B rejects conflicting payload with 409 IDEMPOTENCY_KEY_CONFLICT.
        assertThatThrownBy(() -> podB.revoke(
                new PncConsentRevocationService.RevokeCommand(grantId, TENANT, "idem-pod-1", "OTHER_REASON")))
                .isInstanceOf(DecisionApiException.class)
                .satisfies(ex -> assertThat(((DecisionApiException) ex).code())
                        .isEqualTo("IDEMPOTENCY_KEY_CONFLICT"));

        // Concurrent cross-pod CAS miss fails closed with 409 GRANT_ALREADY_REVOKED and zero audit append.
        PostgresRedisConsentStore casMissStore = new PostgresRedisConsentStore(
                readModelStore, "", "", "", false, "") {
            @Override
            public boolean revokeGrantAtomic(GrantRecord revokedRecord, long expectedVersion) {
                return false;
            }
        };
        UUID casGrant = UUID.randomUUID();
        casMissStore.saveGrant(new PostgresRedisConsentStore.GrantRecord(
                new GrantProjection(
                        casGrant, TENANT, 1L, "drv_cas_miss", "hubject",
                        Set.of("CHARGING_AUTHORISATION"), Set.of("EMAID_CONTRACT_REF"),
                        GrantStatus.ACTIVE, UUID.randomUUID(), FIXED_NOW.minusSeconds(60),
                        FIXED_NOW.plusSeconds(3600), null, FIXED_NOW),
                "mnd-cas-01", "TR*EMS*CAS*01", 100000L, "jws"));
        ImmutableRevocationAuditLedger casLedger = new ImmutableRevocationAuditLedger();
        PncConsentRevocationService casService = new PncConsentRevocationService(
                casMissStore, casLedger, fixedClock, 100, 3600L, meterRegistry, new ObjectMapper());
        assertThatThrownBy(() -> casService.revoke(
                new PncConsentRevocationService.RevokeCommand(casGrant, TENANT, "idem-cas-1", "CAS_CONFLICT")))
                .isInstanceOf(DecisionApiException.class)
                .satisfies(ex -> {
                    DecisionApiException api = (DecisionApiException) ex;
                    assertThat(api.status()).isEqualTo(HttpStatus.CONFLICT);
                    assertThat(api.code()).isEqualTo("GRANT_ALREADY_REVOKED");
                });
        assertThat(casLedger.entriesForTenant(TENANT)).isEmpty();
    }

    @Test
    void ttlExpirationEvictsLocalIdempotencyRecordAndValidationGuardsRejectBadInput() {
        Instant[] current = {FIXED_NOW};
        Clock mutableClock = new Clock() {
            @Override
            public ZoneOffset getZone() {
                return ZoneOffset.UTC;
            }

            @Override
            public Clock withZone(java.time.ZoneId zone) {
                return this;
            }

            @Override
            public Instant instant() {
                return current[0];
            }
        };
        PncConsentRevocationService shortTtlService = new PncConsentRevocationService(
                consentStore, auditLedger, mutableClock, 10, 5L, meterRegistry, new ObjectMapper());

        UUID grantId = saveGrant(TENANT, "drv_val_01", GrantStatus.ACTIVE);
        shortTtlService.revoke(new PncConsentRevocationService.RevokeCommand(grantId, TENANT, "ttl-key", "R1"));
        current[0] = FIXED_NOW.plusSeconds(10);
        assertThatThrownBy(() -> shortTtlService.revoke(
                new PncConsentRevocationService.RevokeCommand(grantId, TENANT, "ttl-key", "R1")))
                .isInstanceOf(DecisionApiException.class)
                .satisfies(ex -> assertThat(((DecisionApiException) ex).code())
                        .isEqualTo("GRANT_ALREADY_REVOKED"));

        assertThatThrownBy(() -> service.revoke(null))
                .isInstanceOf(DecisionApiException.class)
                .satisfies(ex -> assertThat(((DecisionApiException) ex).status())
                        .isEqualTo(HttpStatus.BAD_REQUEST));

        assertThatThrownBy(() -> service.revoke(
                new PncConsentRevocationService.RevokeCommand(null, TENANT, "k", "REASON")))
                .isInstanceOf(DecisionApiException.class)
                .satisfies(ex -> assertThat(((DecisionApiException) ex).code())
                        .isEqualTo("INVALID_REVOCATION_REQUEST"));

        assertThatThrownBy(() -> service.revoke(
                new PncConsentRevocationService.RevokeCommand(grantId, " ", "k", "REASON")))
                .isInstanceOf(DecisionApiException.class)
                .satisfies(ex -> assertThat(((DecisionApiException) ex).code())
                        .isEqualTo("TENANT_HEADER_BLANK"));

        assertThatThrownBy(() -> service.revoke(
                new PncConsentRevocationService.RevokeCommand(grantId, TENANT, "k", " ")))
                .isInstanceOf(DecisionApiException.class)
                .satisfies(ex -> assertThat(((DecisionApiException) ex).code())
                        .isEqualTo("INVALID_REVOCATION_REQUEST"));

        String overlong = "x".repeat(513);
        assertThatThrownBy(() -> service.revoke(
                new PncConsentRevocationService.RevokeCommand(grantId, TENANT, "k", overlong)))
                .isInstanceOf(DecisionApiException.class)
                .satisfies(ex -> assertThat(((DecisionApiException) ex).code())
                        .isEqualTo("INVALID_REVOCATION_REQUEST"));

        String overlongKey = "k".repeat(129);
        assertThatThrownBy(() -> service.revoke(
                new PncConsentRevocationService.RevokeCommand(grantId, TENANT, overlongKey, "REASON")))
                .isInstanceOf(DecisionApiException.class)
                .satisfies(ex -> assertThat(((DecisionApiException) ex).code())
                        .isEqualTo("INVALID_REVOCATION_REQUEST"));

        assertThat(service.isAuditChainValid(TENANT)).isTrue();

        assertThatThrownBy(() -> service.getAuditTrail(" ", grantId))
                .isInstanceOf(DecisionApiException.class)
                .satisfies(ex -> assertThat(((DecisionApiException) ex).code())
                        .isEqualTo("TENANT_HEADER_BLANK"));

        assertThatThrownBy(() -> service.getAuditTrail(TENANT, null))
                .isInstanceOf(DecisionApiException.class)
                .satisfies(ex -> assertThat(((DecisionApiException) ex).code())
                        .isEqualTo("INVALID_REVOCATION_REQUEST"));

        assertThatThrownBy(() -> service.getAuditTrail(TENANT, UUID.randomUUID()))
                .isInstanceOf(DecisionApiException.class)
                .satisfies(ex -> assertThat(((DecisionApiException) ex).code())
                        .isEqualTo("GRANT_NOT_FOUND"));
    }

    @Test
    @SuppressWarnings("unchecked")
    void manifestsAndOpenApiContractRegisterCon88RevocationEndpoints() throws IOException {
        Map<String, Object> apiManifest = new Yaml().load(
                Files.readString(Path.of("api-manifest.yaml"), StandardCharsets.UTF_8));
        Map<String, Object> metadata = (Map<String, Object>) apiManifest.get("metadata");
        assertThat((List<String>) metadata.get("cards")).contains("CON-88", "CON-89", "CON-90");

        Map<String, Object> openApi = new Yaml().load(
                Files.readString(Path.of("openapi/consent-decision-v1.yaml"), StandardCharsets.UTF_8));
        Map<String, Object> paths = (Map<String, Object>) openApi.get("paths");
        assertThat(paths)
                .containsKey("/v1/grants/{grantId}/revoke")
                .containsKey("/v1/grants/{grantId}/revocation-audit");
        Map<String, Object> components = (Map<String, Object>) openApi.get("components");
        Map<String, Object> schemas = (Map<String, Object>) components.get("schemas");
        assertThat(schemas)
                .containsKey("RevocationResponse")
                .containsKey("RevocationAuditEntry")
                .containsKey("RevocationAuditTrailResponse");

        String manifest = Files.readString(Path.of("regression/MVP-4.manifest"), StandardCharsets.UTF_8);
        for (String expected : List.of(
                "CON-88",
                "PncConsentRevocationIdempotencyAcceptanceTest | PASS",
                "PncConsentRevocationIdempotencyServiceTest | PASS",
                "PostgresRevocationAuditStoreTest | PASS")) {
            assertThat(manifest).contains(expected);
        }
        assertThat(manifest).doesNotContain("| FAIL").doesNotContain("| SKIP");
    }

    private UUID saveGrant(String tenantId, String driverRef, GrantStatus status) {
        UUID grantId = UUID.randomUUID();
        GrantProjection projection = new GrantProjection(
                grantId,
                tenantId,
                1L,
                driverRef,
                "hubject",
                Set.of("CHARGING_AUTHORISATION"),
                Set.of("EMAID_CONTRACT_REF"),
                status,
                UUID.randomUUID(),
                FIXED_NOW.minusSeconds(60),
                FIXED_NOW.plusSeconds(3600),
                null,
                FIXED_NOW);
        consentStore.saveGrant(new PostgresRedisConsentStore.GrantRecord(
                projection, "mnd-" + grantId.toString().substring(0, 8), "TR*EMS*UNIT*01", 100000L, "jws"));
        return grantId;
    }
}
