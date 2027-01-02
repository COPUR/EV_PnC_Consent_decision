package com.evpnc.consent.decision.persistence;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import com.evpnc.consent.decision.cache.BoundedDecisionCache;
import com.evpnc.consent.decision.model.GrantProjection;
import com.evpnc.consent.decision.model.GrantStatus;
import com.evpnc.consent.decision.model.SafeguardProjection;
import com.evpnc.consent.decision.model.SafeguardStatus;
import com.evpnc.consent.decision.projection.ConsentReadModelStore;
import com.evpnc.consent.decision.shared.CommandIdempotencyCache;
import io.micrometer.core.instrument.simple.SimpleMeterRegistry;
import java.lang.reflect.Proxy;
import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Statement;
import java.sql.Timestamp;
import java.time.Clock;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.UUID;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.atomic.AtomicInteger;
import org.junit.jupiter.api.Test;
import org.mockito.Mockito;
import redis.clients.jedis.Jedis;
import redis.clients.jedis.JedisPool;

/**
 * Unit tests for {@link PostgresRedisConsentStore} covering JDBC migration, persistence,
 * hydration, spend-cap accounting, and SQL error propagation.
 */
class PostgresRedisConsentStoreTest {

    @Test
    void migratesPersistsAndHydratesSafeguardsGrantsAndSessions() {
        ConsentReadModelStore readModel = new ConsentReadModelStore(
                new BoundedDecisionCache(100, Clock.systemUTC()));
        List<String> executedSql = new ArrayList<>();
        UUID safeguardId = UUID.randomUUID();
        UUID grantId = UUID.randomUUID();
        Instant now = Instant.parse("2026-12-05T19:00:00Z");

        Connection conn = stubConnection(executedSql, safeguardId, grantId, now);
        PostgresRedisConsentStore store = new PostgresRedisConsentStore(
                readModel, "jdbc:postgresql://db-host:5432/test", true, () -> conn, null);

        store.initializeAndHydrate();
        assertThat(executedSql).hasSize(6);
        assertThat(store.findGrant(grantId)).isPresent();
        assertThat(store.findActiveGrant("tr-evpnc-emsp-01", "drv-hydrated", "hubject", "CHARGING_AUTHORISATION"))
                .isPresent();

        SafeguardProjection safeguard = new SafeguardProjection(
                safeguardId, "tr-evpnc-emsp-01", 1L, "hubject", "DE",
                "KVKK_STANDARD_CONTRACT", SafeguardStatus.ACTIVE, "REF-1",
                now.minusSeconds(60), now.plusSeconds(3600), now);
        store.saveSafeguard(safeguard);

        GrantProjection grant = new GrantProjection(
                grantId, "tr-evpnc-emsp-01", 2L, "drv-hydrated", "hubject",
                Set.of("CHARGING_AUTHORISATION"), Set.of("EMAID_CONTRACT_REF"),
                GrantStatus.ACTIVE, safeguardId, now, now.plusSeconds(3600), null, now);
        store.saveGrant(new PostgresRedisConsentStore.GrantRecord(
                grant, "mnd-1", "TR*EMS*C0001*1", 1000L, "jws-signed"));

        assertThat(store.tryDebitSpendCap("tr-evpnc-emsp-01", "drv-hydrated", 600L)).isTrue();
        assertThat(store.tryDebitSpendCap("tr-evpnc-emsp-01", "drv-hydrated", 500L)).isFalse();

        store.saveSession(UUID.randomUUID(), "tr-evpnc-emsp-01", grantId, UUID.randomUUID(),
                "drv-hydrated", "TR*EMS*C0001*1", 600L, "TRY", "CAPTURED", now);

        // Revoking grant updates Postgres with hub_id + COALESCE(revoked_at) and clears findActiveGrant.
        GrantProjection revoked = new GrantProjection(
                grantId, "tr-evpnc-emsp-01", 3L, "drv-hydrated", "hubject",
                Set.of("CHARGING_AUTHORISATION"), Set.of("EMAID_CONTRACT_REF"),
                GrantStatus.REVOKED, safeguardId, now, now.plusSeconds(3600), now.plusSeconds(10),
                now.plusSeconds(10));
        store.saveGrant(new PostgresRedisConsentStore.GrantRecord(
                revoked, "mnd-1", "TR*EMS*C0001*1", 1000L, "jws-revoked"));
        assertThat(executedSql.getLast()).contains("hub_id = EXCLUDED.hub_id");
        assertThat(executedSql.getLast()).contains("COALESCE(EXCLUDED.revoked_at, consent_grants.revoked_at)");
        assertThat(store.findActiveGrant("tr-evpnc-emsp-01", "drv-hydrated", "hubject", "CHARGING_AUTHORISATION"))
                .isEmpty();

        store.clearLocal();
        assertThat(store.findGrant(grantId)).isEmpty();
    }

    @Test
    void wrapsSqlExceptionsDuringMigrationPersistenceAndHydration() {
        ConsentReadModelStore readModel = new ConsentReadModelStore(
                new BoundedDecisionCache(100, Clock.systemUTC()));
        PostgresRedisConsentStore failing = new PostgresRedisConsentStore(
                readModel, "jdbc:postgresql://db-host:5432/test", true,
                () -> {
                    throw new SQLException("connection refused");
                }, null);

        assertThatThrownBy(failing::migrateSchema).isInstanceOf(IllegalStateException.class);
        assertThatThrownBy(failing::initializeAndHydrate).isInstanceOf(IllegalStateException.class);
        Instant now = Instant.now();
        assertThatThrownBy(() -> failing.saveSafeguard(new SafeguardProjection(
                UUID.randomUUID(), "tr-evpnc-emsp-01", 1L, "hubject", "DE",
                "KVKK_STANDARD_CONTRACT", SafeguardStatus.ACTIVE, "REF-1", now, now, now)))
                .isInstanceOf(IllegalStateException.class);
        assertThatThrownBy(() -> failing.saveGrant(new PostgresRedisConsentStore.GrantRecord(
                new GrantProjection(UUID.randomUUID(), "tr-evpnc-emsp-01", 1L, "d1", "hubject",
                        Set.of("P"), Set.of("C"), GrantStatus.ACTIVE, null, now, now, null, now),
                "mnd-1", "TR*1", 100L, "jws")))
                .isInstanceOf(IllegalStateException.class);
        assertThatThrownBy(() -> failing.saveSession(
                UUID.randomUUID(), "tr-evpnc-emsp-01", UUID.randomUUID(), UUID.randomUUID(),
                "d1", "TR*1", 100L, "TRY", "CAPTURED", now))
                .isInstanceOf(IllegalStateException.class);
        assertThat(readModel.findLatestGrant("tr-evpnc-emsp-01", "d1", "hubject", "P")).isEmpty();
    }

    @Test
    void realRedisAndPostgresIdempotencyRoundTripsPipeFingerprintsAndFencedLocks() {
        ConsentReadModelStore readModel = new ConsentReadModelStore(
                new BoundedDecisionCache(100, Clock.systemUTC()));
        Instant now = Instant.parse("2026-12-17T12:00:00Z");
        Map<String, String> redisKv = new ConcurrentHashMap<>();
        List<String> luaScripts = new ArrayList<>();
        List<List<String>> luaArgs = new ArrayList<>();

        Jedis fakeJedis = new Jedis() {
            @Override
            public String setex(String key, long seconds, String value) {
                redisKv.put(key, value);
                return "OK";
            }

            @Override
            public String get(String key) {
                return redisKv.get(key);
            }

            @Override
            public Object eval(String script, List<String> keys, List<String> args) {
                luaScripts.add(script);
                luaArgs.add(args);
                String lockKey = keys.get(0);
                if (script.contains("NX")) {
                    return redisKv.putIfAbsent(lockKey, args.get(0)) == null ? 1L : 0L;
                }
                if (args.get(0).equals(redisKv.get(lockKey))) {
                    redisKv.remove(lockKey);
                    return 1L;
                }
                return 0L;
            }

            @Override
            public void close() {
            }
        };
        JedisPool fakePool = Mockito.mock(JedisPool.class);
        Mockito.when(fakePool.getResource()).thenReturn(fakeJedis);

        PostgresRedisConsentStore realStore = new PostgresRedisConsentStore(
                readModel, "", false, () -> stubIdempotencyConn(Map.of()), fakePool);

        // Pipe-delimited fingerprint round-trips losslessly through real Base64 Redis serializer.
        String rawPipeFp = "tr-01|drv_1|hubject|EMAID|C2|15000";
        realStore.saveCommandIdempotency(
                "op|tr-01|k1", "tr-01", rawPipeFp, "{\"grantId\":\"g-1\"}", now.plusSeconds(60), now);
        assertThat(realStore.findCommandIdempotency("op|tr-01|k1", now))
                .isPresent()
                .get()
                .satisfies(rec -> {
                    assertThat(rec.fingerprint()).isEqualTo(rawPipeFp);
                    assertThat(rec.responseJson()).isEqualTo("{\"grantId\":\"g-1\"}");
                });

        // Cross-pod CommandIdempotencyCache replay + fenced compare-and-del Redis lock token.
        Clock fixedClock = Clock.fixed(now, java.time.ZoneOffset.UTC);
        CommandIdempotencyCache podA = new CommandIdempotencyCache(
                true, 100, 3600L, fixedClock, new SimpleMeterRegistry(), realStore,
                new tools.jackson.databind.ObjectMapper());
        CommandIdempotencyCache podB = new CommandIdempotencyCache(
                true, 100, 3600L, fixedClock, new SimpleMeterRegistry(), realStore,
                new tools.jackson.databind.ObjectMapper());

        AtomicInteger executions = new AtomicInteger();
        Map<String, Object> first = podA.execute("authorize_session", "tr-01", "idem-redis-1", rawPipeFp, () -> {
            executions.incrementAndGet();
            return Map.of("sessionId", "s-1", "sessionState", "CAPTURED");
        });
        Map<String, Object> replay = podB.execute("authorize_session", "tr-01", "idem-redis-1", rawPipeFp, () -> {
            executions.incrementAndGet();
            return Map.of("sessionId", "s-2", "sessionState", "CAPTURED");
        });

        assertThat(executions.get()).isEqualTo(1);
        assertThat(replay.get("sessionId")).isEqualTo(first.get("sessionId"));
        assertThat(luaScripts).hasSize(2);
        assertThat(luaArgs.get(0).get(0)).isEqualTo(luaArgs.get(1).get(0));
        assertThatThrownBy(() -> podB.execute(
                "authorize_session", "tr-01", "idem-redis-1", rawPipeFp + "|diff", Map::of))
                .isInstanceOf(com.evpnc.consent.decision.api.DecisionApiException.class);
    }

    @Test
    void distributedIdempotencyPersistsAndReplaysAcrossPods() {
        ConsentReadModelStore readModel = new ConsentReadModelStore(
                new BoundedDecisionCache(100, Clock.systemUTC()));
        Instant now = Instant.parse("2026-12-17T12:00:00Z");
        java.util.Map<String, PostgresRedisConsentStore.StoredIdempotencyRecord> dbRows =
                new java.util.concurrent.ConcurrentHashMap<>();

        PostgresRedisConsentStore backingStore = new PostgresRedisConsentStore(
                readModel, "jdbc:postgresql://db-host:5432/test", false, () -> stubIdempotencyConn(dbRows), null) {
            @Override
            public java.util.Optional<StoredIdempotencyRecord> findCommandIdempotency(
                    String cacheKey, Instant checkNow) {
                StoredIdempotencyRecord rec = dbRows.get(cacheKey);
                return (rec != null && rec.expiresAt().isAfter(checkNow))
                        ? java.util.Optional.of(rec) : java.util.Optional.empty();
            }

            @Override
            public void saveCommandIdempotency(
                    String cacheKey, String tenantId, String fp, String json, Instant exp, Instant savedAt) {
                dbRows.put(cacheKey, new StoredIdempotencyRecord(fp, json, exp));
            }
        };

        CommandIdempotencyCache podA = new CommandIdempotencyCache(
                true, 100, 3600L, Clock.fixed(now, java.time.ZoneOffset.UTC),
                new SimpleMeterRegistry(), backingStore, new tools.jackson.databind.ObjectMapper());
        CommandIdempotencyCache podB = new CommandIdempotencyCache(
                true, 100, 3600L, Clock.fixed(now, java.time.ZoneOffset.UTC),
                new SimpleMeterRegistry(), backingStore, new tools.jackson.databind.ObjectMapper());

        AtomicInteger executions = new AtomicInteger();
        java.util.Map<String, Object> first = podA.execute(
                "authorize_session", "tr-01", "idem-cross-pod", "fp-1", () -> {
                    executions.incrementAndGet();
                    return java.util.Map.of("sessionId", "s-1", "sessionState", "CAPTURED");
                });
        java.util.Map<String, Object> replay = podB.execute(
                "authorize_session", "tr-01", "idem-cross-pod", "fp-1", () -> {
                    executions.incrementAndGet();
                    return java.util.Map.of("sessionId", "s-2", "sessionState", "CAPTURED");
                });

        assertThat(executions.get()).isEqualTo(1);
        assertThat(replay.get("sessionId")).isEqualTo(first.get("sessionId"));
        assertThatThrownBy(() -> podB.execute(
                "authorize_session", "tr-01", "idem-cross-pod", "fp-2", java.util.Map::of))
                .isInstanceOf(com.evpnc.consent.decision.api.DecisionApiException.class);
    }

    @Test
    void coversRedisRevocationMarkersSpendCapPostgresIdempotencyAndCommandCacheEdges() {
        ConsentReadModelStore readModel = new ConsentReadModelStore(
                new BoundedDecisionCache(100, Clock.systemUTC()));
        Instant now = Instant.parse("2026-12-20T10:00:00Z");
        Map<String, String> redisKv = new ConcurrentHashMap<>();

        Jedis fakeJedis = new Jedis() {
            @Override
            public String set(String key, String value) {
                redisKv.put(key, value);
                return "OK";
            }

            @Override
            public long setnx(String key, String value) {
                return redisKv.putIfAbsent(key, value) == null ? 1L : 0L;
            }

            @Override
            public String get(String key) {
                return redisKv.get(key);
            }

            @Override
            public Object eval(String script, List<String> keys, List<String> args) {
                String k0 = keys.get(0);
                if (script.contains("INCRBY")) {
                    long cap = Long.parseLong(redisKv.getOrDefault(k0, "0"));
                    long spent = Long.parseLong(redisKv.getOrDefault(keys.get(1), "0"));
                    long amt = Long.parseLong(args.get(0));
                    if (spent + amt > cap) {
                        return 0L;
                    }
                    redisKv.put(keys.get(1), Long.toString(spent + amt));
                    return 1L;
                }
                redisKv.put(k0, args.get(1));
                return 1L;
            }

            @Override
            public void close() {
            }
        };
        JedisPool fakePool = Mockito.mock(JedisPool.class);
        Mockito.when(fakePool.getResource()).thenReturn(fakeJedis);

        PostgresRedisConsentStore redisStore = new PostgresRedisConsentStore(
                readModel, "", false, () -> stubIdempotencyConn(Map.of()), fakePool);

        // Blank DB with databaseRequired=true fails closed on initializeAndHydrate.
        PostgresRedisConsentStore requiredMissingDb = new PostgresRedisConsentStore(
                readModel, "", true, () -> stubIdempotencyConn(Map.of()), null);
        assertThatThrownBy(requiredMissingDb::initializeAndHydrate)
                .isInstanceOf(IllegalStateException.class)
                .hasMessageContaining("DATABASE_URL");
        requiredMissingDb.migrateSchema();
        requiredMissingDb.saveSession(UUID.randomUUID(), "tr-01", UUID.randomUUID(), UUID.randomUUID(),
                "drv-1", "TR*1", 100L, "TRY", "CAPTURED", now);
        assertThat(requiredMissingDb.tryDebitSpendCap("tr-01", "drv-1", -1L)).isFalse();
        assertThat(requiredMissingDb.findRedisRevocationMarker(null, "drv-1", "P")).isEmpty();

        // Redis spend cap set + Lua debit allow & deny.
        UUID grantId = UUID.randomUUID();
        UUID sgId = UUID.randomUUID();
        GrantProjection active = new GrantProjection(
                grantId, "tr-01", 1L, "drv-redis-1", "hubject",
                Set.of("CHARGING_AUTHORISATION"), Set.of("EMAID"), GrantStatus.ACTIVE,
                sgId, now.minusSeconds(30), now.plusSeconds(3600), null, now);
        redisStore.saveGrant(new PostgresRedisConsentStore.GrantRecord(
                active, "mnd-r1", "TR*EMS*R1*1", 500L, "jws-1"));
        assertThat(redisStore.tryDebitSpendCap("tr-01", "drv-redis-1", 300L)).isTrue();
        assertThat(redisStore.tryDebitSpendCap("tr-01", "drv-redis-1", 300L)).isFalse();

        // Redis revocation marker persisted on REVOKED grant & readable via findRedisRevocationMarker.
        assertThat(redisStore.findRedisRevocationMarker("tr-01", "drv-redis-1", "CHARGING_AUTHORISATION"))
                .isEmpty();
        GrantProjection revoked = new GrantProjection(
                grantId, "tr-01", 2L, "drv-redis-1", "hubject",
                Set.of("CHARGING_AUTHORISATION"), Set.of("EMAID"), GrantStatus.REVOKED,
                sgId, now.minusSeconds(30), now.plusSeconds(3600), now, now);
        redisStore.saveGrant(new PostgresRedisConsentStore.GrantRecord(
                revoked, "mnd-r1", "TR*EMS*R1*1", 500L, "jws-2"));
        assertThat(redisStore.findRedisRevocationMarker("tr-01", "drv-redis-1", "CHARGING_AUTHORISATION"))
                .isPresent()
                .get()
                .satisfies(m -> {
                    assertThat(m.grantId()).isEqualTo(grantId);
                    assertThat(m.version()).isEqualTo(2L);
                    assertThat(m.revokedAt()).isEqualTo(now);
                });

        // Malformed Redis revocation marker fails closed.
        redisKv.put("evpnc:revoked:tr-01:drv-bad:CHARGING_AUTHORISATION", "corrupt-marker");
        assertThatThrownBy(() -> redisStore.findRedisRevocationMarker(
                "tr-01", "drv-bad", "CHARGING_AUTHORISATION"))
                .isInstanceOf(IllegalStateException.class)
                .hasMessageContaining("Malformed");

        // Malformed Redis idempotency values return empty safely.
        redisKv.put("evpnc:idem:bad1", "no-pipes");
        redisKv.put("evpnc:idem:bad2", "12345|only-one-pipe");
        assertThat(redisStore.findCommandIdempotency("bad1", now)).isEmpty();
        assertThat(redisStore.findCommandIdempotency("bad2", now)).isEmpty();

        // Postgres idempotency save + query + SQL error propagation.
        List<String> idemSql = new ArrayList<>();
        Connection pgIdemConn = stubPostgresIdempotencyConn(idemSql, "fp-pg", "{\"ok\":true}", now.plusSeconds(60));
        PostgresRedisConsentStore pgOnlyStore = new PostgresRedisConsentStore(
                readModel, "jdbc:postgresql://db-host:5432/test", false, () -> pgIdemConn, null);
        assertThat(pgOnlyStore.tryAcquireIdempotencyLock("k-pg", "tok", 1000L)).isTrue();
        pgOnlyStore.releaseIdempotencyLock("k-pg", "tok");
        pgOnlyStore.saveCommandIdempotency("k-pg", "tr-01", "fp-pg", "{\"ok\":true}", now.plusSeconds(60), now);
        assertThat(pgOnlyStore.findCommandIdempotency("k-pg", now))
                .isPresent()
                .get()
                .extracting(PostgresRedisConsentStore.StoredIdempotencyRecord::fingerprint)
                .isEqualTo("fp-pg");

        PostgresRedisConsentStore pgFail = new PostgresRedisConsentStore(
                readModel, "jdbc:postgresql://db-host:5432/test", false,
                () -> {
                    throw new SQLException("pg down");
                }, null);
        assertThatThrownBy(() -> pgFail.findCommandIdempotency("k-pg", now))
                .isInstanceOf(IllegalStateException.class);
        assertThatThrownBy(() -> pgFail.saveCommandIdempotency(
                "k-pg", "tr-01", "fp", "{}", now.plusSeconds(60), now))
                .isInstanceOf(IllegalStateException.class);
        redisStore.close();

        // CommandIdempotencyCache 5-arg ctor, disabled mode, TTL expiry, and lock contention (in-flight).
        java.util.concurrent.atomic.AtomicReference<Instant> clockRef =
                new java.util.concurrent.atomic.AtomicReference<>(now);
        Clock mutableClock = new Clock() {
            @Override
            public java.time.ZoneOffset getZone() {
                return java.time.ZoneOffset.UTC;
            }

            @Override
            public Clock withZone(java.time.ZoneId zone) {
                return this;
            }

            @Override
            public Instant instant() {
                return clockRef.get();
            }
        };
        CommandIdempotencyCache disabledCache = new CommandIdempotencyCache(
                false, 10, 60L, mutableClock, new SimpleMeterRegistry());
        assertThat(disabledCache.isEnabled()).isFalse();
        assertThat(disabledCache.execute("op", "tr-01", "k", "fp", () -> Map.of("v", 1)))
                .containsEntry("v", 1);

        CommandIdempotencyCache localTtlCache = new CommandIdempotencyCache(
                true, 2, 10L, mutableClock, new SimpleMeterRegistry());
        assertThat(localTtlCache.isEnabled()).isTrue();
        AtomicInteger runs = new AtomicInteger();
        localTtlCache.execute("op", "tr-01", "k-exp", "fp", () -> Map.of("n", runs.incrementAndGet()));
        clockRef.set(now.plusSeconds(20));
        assertThat(localTtlCache.execute("op", "tr-01", "k-exp", "fp",
                () -> Map.of("n", runs.incrementAndGet()))).containsEntry("n", 2);

        PostgresRedisConsentStore contendedStore = new PostgresRedisConsentStore(
                readModel, "jdbc:postgresql://db-host:5432/test", false, () -> pgIdemConn, null) {
            @Override
            public boolean tryAcquireIdempotencyLock(String cacheKey, String lockToken, long ttlMs) {
                return false;
            }

            @Override
            public java.util.Optional<StoredIdempotencyRecord> findCommandIdempotency(
                    String cacheKey, Instant checkNow) {
                return java.util.Optional.empty();
            }
        };
        CommandIdempotencyCache contendedCache = new CommandIdempotencyCache(
                true, 10, 60L, mutableClock, new SimpleMeterRegistry(),
                contendedStore, new tools.jackson.databind.ObjectMapper());
        assertThatThrownBy(() -> contendedCache.execute("op", "tr-01", "k-lock", "fp", Map::of))
                .isInstanceOf(com.evpnc.consent.decision.api.DecisionApiException.class)
                .hasMessageContaining("in flight");
    }

    private static Connection stubPostgresIdempotencyConn(
            List<String> executedSql,
            String fp,
            String json,
            Instant expiresAt) {
        AtomicInteger rows = new AtomicInteger(0);
        ResultSet rs = (ResultSet) Proxy.newProxyInstance(
                PostgresRedisConsentStoreTest.class.getClassLoader(),
                new Class<?>[] {ResultSet.class},
                (proxy, method, args) -> switch (method.getName()) {
                    case "next" -> rows.getAndIncrement() == 0;
                    case "getString" -> "fingerprint".equals(String.valueOf(args[0])) ? fp : json;
                    case "getTimestamp" -> Timestamp.from(expiresAt);
                    case "close" -> null;
                    default -> defaultReturn(method.getReturnType());
                });
        PreparedStatement ps = (PreparedStatement) Proxy.newProxyInstance(
                PostgresRedisConsentStoreTest.class.getClassLoader(),
                new Class<?>[] {PreparedStatement.class},
                (proxy, method, args) -> switch (method.getName()) {
                    case "executeUpdate" -> 1;
                    case "executeQuery" -> rs;
                    case "close" -> null;
                    default -> defaultReturn(method.getReturnType());
                });
        return (Connection) Proxy.newProxyInstance(
                PostgresRedisConsentStoreTest.class.getClassLoader(),
                new Class<?>[] {Connection.class},
                (proxy, method, args) -> switch (method.getName()) {
                    case "prepareStatement" -> {
                        executedSql.add(String.valueOf(args[0]));
                        yield ps;
                    }
                    case "close" -> null;
                    default -> defaultReturn(method.getReturnType());
                });
    }

    private static Connection stubIdempotencyConn(
            java.util.Map<String, PostgresRedisConsentStore.StoredIdempotencyRecord> dbRows) {
        return stubConnection(new ArrayList<>(), UUID.randomUUID(), UUID.randomUUID(), Instant.now());
    }

    private static Connection stubConnection(
            List<String> executedSql,
            UUID safeguardId,
            UUID grantId,
            Instant now) {
        PreparedStatement ps = (PreparedStatement) Proxy.newProxyInstance(
                PostgresRedisConsentStoreTest.class.getClassLoader(),
                new Class<?>[] {PreparedStatement.class},
                (proxy, method, args) -> switch (method.getName()) {
                    case "executeUpdate" -> 1;
                    case "close" -> null;
                    default -> defaultReturn(method.getReturnType());
                });

        AtomicInteger queryIdx = new AtomicInteger(0);
        Statement st = (Statement) Proxy.newProxyInstance(
                PostgresRedisConsentStoreTest.class.getClassLoader(),
                new Class<?>[] {Statement.class},
                (proxy, method, args) -> switch (method.getName()) {
                    case "execute" -> {
                        executedSql.add(String.valueOf(args[0]));
                        yield true;
                    }
                    case "executeQuery" -> {
                        executedSql.add(String.valueOf(args[0]));
                        int idx = queryIdx.getAndIncrement();
                        yield stubResultSet(idx == 0, safeguardId, grantId, now);
                    }
                    case "close" -> null;
                    default -> defaultReturn(method.getReturnType());
                });

        return (Connection) Proxy.newProxyInstance(
                PostgresRedisConsentStoreTest.class.getClassLoader(),
                new Class<?>[] {Connection.class},
                (proxy, method, args) -> switch (method.getName()) {
                    case "createStatement" -> st;
                    case "prepareStatement" -> {
                        executedSql.add(String.valueOf(args[0]));
                        yield ps;
                    }
                    case "close" -> null;
                    default -> defaultReturn(method.getReturnType());
                });
    }

    private static ResultSet stubResultSet(boolean safeguardsQuery, UUID safeguardId, UUID grantId, Instant now) {
        AtomicInteger rows = new AtomicInteger(0);
        return (ResultSet) Proxy.newProxyInstance(
                PostgresRedisConsentStoreTest.class.getClassLoader(),
                new Class<?>[] {ResultSet.class},
                (proxy, method, args) -> switch (method.getName()) {
                    case "next" -> rows.getAndIncrement() == 0;
                    case "getObject" -> {
                        String col = String.valueOf(args[0]);
                        yield "safeguard_id".equals(col) ? safeguardId : grantId;
                    }
                    case "getString" -> {
                        String col = String.valueOf(args[0]);
                        yield switch (col) {
                            case "tenant_id" -> "tr-evpnc-emsp-01";
                            case "hub_id" -> "hubject";
                            case "destination_country" -> "DE";
                            case "mechanism" -> "KVKK_STANDARD_CONTRACT";
                            case "status" -> "ACTIVE";
                            case "board_notification_ref" -> "KVKK-SCC-2026";
                            case "driver_ref" -> "drv-hydrated";
                            case "purposes" -> "CHARGING_AUTHORISATION";
                            case "data_categories" -> "EMAID_CONTRACT_REF";
                            case "mandate_id" -> "mnd-hyd";
                            case "emaid" -> "TR*EMS*C0001*1";
                            case "receipt_jws" -> "jws-hyd";
                            default -> safeguardsQuery ? "ACTIVE" : "ACTIVE";
                        };
                    }
                    case "getLong" -> "spend_cap_minor".equals(String.valueOf(args[0])) ? 1000L : 1L;
                    case "getTimestamp" -> "revoked_at".equals(String.valueOf(args[0]))
                            ? null
                            : Timestamp.from(now);
                    case "close" -> null;
                    default -> defaultReturn(method.getReturnType());
                });
    }

    private static Object defaultReturn(Class<?> returnType) {
        if (returnType == boolean.class) {
            return false;
        }
        if (returnType == int.class || returnType == long.class) {
            return 0;
        }
        return null;
    }
}
