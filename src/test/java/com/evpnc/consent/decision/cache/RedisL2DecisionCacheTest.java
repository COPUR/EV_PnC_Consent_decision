package com.evpnc.consent.decision.cache;

import static org.assertj.core.api.Assertions.assertThat;

import com.evpnc.consent.decision.model.DecisionOutcome;
import com.evpnc.consent.decision.model.DecisionReasonCode;
import com.evpnc.consent.decision.model.DecisionResponse;
import java.time.Clock;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.UUID;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.function.Consumer;
import org.junit.jupiter.api.Test;
import tools.jackson.databind.ObjectMapper;

class RedisL2DecisionCacheTest {

    private static final String TENANT = "tr-evpnc-emsp-01";
    private static final String DRIVER = "drv-secret-pii-001";
    private static final String HUB = "hubject";
    private static final String PURPOSE = "ROAMING_TOKEN_SYNC";
    private static final Set<String> CATEGORIES = Set.of("TOKEN_UID", "EMAID_CONTRACT_REF");
    private static final Instant NOW = Instant.parse("2026-12-12T01:00:00Z");

    private static DecisionResponse allowResponse(UUID grantId, UUID safeguardId, int ttlSeconds, Instant expiresAt) {
        return new DecisionResponse(
                UUID.randomUUID(), TENANT, DRIVER, HUB, PURPOSE, CATEGORIES,
                DecisionOutcome.ALLOW, DecisionReasonCode.GRANT_AND_SAFEGUARD_VALID,
                "Active grant and safeguard verified", ttlSeconds, false, false,
                NOW, expiresAt, grantId, safeguardId, "v1.0.0", "corr-1");
    }

    @Test
    void l1MissHitsL2PromotesToL1HashesDriverKeysAndSkipsDenyOrExpired() {
        Clock clock = Clock.fixed(NOW, ZoneOffset.UTC);
        InMemoryRedisBackend backend = new InMemoryRedisBackend(clock);
        ObjectMapper om = new ObjectMapper();

        BoundedDecisionCache replicaAL1 = new BoundedDecisionCache(10, clock);
        RedisL2DecisionCache replicaAL2 = new RedisL2DecisionCache(
                replicaAL1, om, "con:pdp:inv:v1", 900, "node-a", backend, clock, true);
        replicaAL1.attachL2(replicaAL2);

        BoundedDecisionCache replicaBL1 = new BoundedDecisionCache(10, clock);
        RedisL2DecisionCache replicaBL2 = new RedisL2DecisionCache(
                replicaBL1, om, "con:pdp:inv:v1", 900, "node-b", backend, clock, true);
        replicaBL1.attachL2(replicaBL2);

        UUID grantId = UUID.randomUUID();
        UUID safeguardId = UUID.randomUUID();
        DecisionResponse allow = allowResponse(grantId, safeguardId, 60, NOW.plusSeconds(60));
        replicaAL1.put(allow);

        // Keys must NEVER contain raw driverRef PII or raw data categories.
        assertThat(backend.storedKeys()).isNotEmpty();
        assertThat(backend.storedKeys()).noneMatch(k -> k.contains(DRIVER));

        // Replica B has empty L1 -> L1 miss hits L2 -> promotes into Replica B L1.
        assertThat(replicaBL1.size()).isZero();
        Optional<BoundedDecisionCache.CachedDecision> fromB = replicaBL1.get(
                TENANT, DRIVER, HUB, PURPOSE, CATEGORIES);
        assertThat(fromB).isPresent();
        assertThat(fromB.get().response().grantId()).isEqualTo(grantId);
        assertThat(replicaBL1.size()).isEqualTo(1);

        // DENY and already-expired ALLOW are never stored into L2.
        DecisionResponse deny = new DecisionResponse(
                UUID.randomUUID(), TENANT, DRIVER, HUB, PURPOSE, CATEGORIES,
                DecisionOutcome.DENY, DecisionReasonCode.GRANT_REVOKED, "revoked", 0, true, false,
                NOW, NOW, grantId, safeguardId, "v1.0.0", "corr-2");
        DecisionResponse expired = allowResponse(UUID.randomUUID(), safeguardId, 30, NOW.minusSeconds(1));
        int keysBefore = backend.storedKeys().size();
        replicaAL2.put(deny);
        replicaAL2.put(expired);
        assertThat(backend.storedKeys()).hasSize(keysBefore);
    }

    @Test
    void crossReplicaPubSubEvictsL1WithoutSelfLoopAndEpochBumpCoversDroppedPubSub() {
        Clock clock = Clock.fixed(NOW, ZoneOffset.UTC);
        InMemoryRedisBackend backend = new InMemoryRedisBackend(clock);
        ObjectMapper om = new ObjectMapper();

        BoundedDecisionCache replicaAL1 = new BoundedDecisionCache(10, clock);
        RedisL2DecisionCache replicaAL2 = new RedisL2DecisionCache(
                replicaAL1, om, "con:pdp:inv:v1", 900, "node-a", backend, clock, true);
        replicaAL1.attachL2(replicaAL2);

        BoundedDecisionCache replicaBL1 = new BoundedDecisionCache(10, clock);
        RedisL2DecisionCache replicaBL2 = new RedisL2DecisionCache(
                replicaBL1, om, "con:pdp:inv:v1", 900, "node-b", backend, clock, true);
        replicaBL1.attachL2(replicaBL2);

        backend.subscribeConsumer("con:pdp:inv:v1", replicaAL2::onInvalidationMessage);
        backend.subscribeConsumer("con:pdp:inv:v1", replicaBL2::onInvalidationMessage);

        UUID grantId = UUID.randomUUID();
        UUID safeguardId = UUID.randomUUID();
        replicaAL1.put(allowResponse(grantId, safeguardId, 120, NOW.plusSeconds(120)));
        assertThat(replicaBL1.get(TENANT, DRIVER, HUB, PURPOSE, CATEGORIES)).isPresent();
        assertThat(replicaAL1.size()).isEqualTo(1);
        assertThat(replicaBL1.size()).isEqualTo(1);

        // Replica B invalidates by purpose -> Pub/Sub immediately evicts Replica A's L1 without re-publishing.
        int publishesBefore = backend.publishCount();
        replicaBL1.invalidateDriverPurposes(TENANT, DRIVER, Set.of(PURPOSE));
        assertThat(replicaBL1.size()).isZero();
        assertThat(replicaAL1.size()).isZero();
        assertThat(backend.publishCount()).isEqualTo(publishesBefore + 1);
        assertThat(replicaBL1.get(TENANT, DRIVER, HUB, PURPOSE, CATEGORIES)).isEmpty();

        // Populate again and simulate dropped Pub/Sub (Tier 3 at-most-once): epoch bump must still fail closed on L2.
        replicaAL1.put(allowResponse(grantId, safeguardId, 120, NOW.plusSeconds(120)));
        assertThat(replicaBL1.get(TENANT, DRIVER, HUB, PURPOSE, CATEGORIES)).isPresent();
        backend.dropNextPubSub(true);
        replicaBL1.invalidateGrant(grantId);
        // Replica A's L1 was not cleared due to dropped Pub/Sub; remove L1 to simulate another pod / cold L1 read.
        replicaAL1.invalidateLocalGrant(grantId);
        assertThat(replicaAL1.get(TENANT, DRIVER, HUB, PURPOSE, CATEGORIES)).isEmpty();

        // Test invalidateDriverHub & invalidateHub via Pub/Sub too.
        backend.dropNextPubSub(false);
        replicaAL1.put(allowResponse(grantId, safeguardId, 120, NOW.plusSeconds(120)));
        assertThat(replicaBL1.get(TENANT, DRIVER, HUB, PURPOSE, CATEGORIES)).isPresent();
        replicaBL1.invalidateHub(TENANT, HUB);
        assertThat(replicaAL1.size()).isZero();
        assertThat(replicaAL1.get(TENANT, DRIVER, HUB, PURPOSE, CATEGORIES)).isEmpty();

        replicaAL1.put(allowResponse(grantId, safeguardId, 120, NOW.plusSeconds(120)));
        assertThat(replicaBL1.get(TENANT, DRIVER, HUB, PURPOSE, CATEGORIES)).isPresent();
        replicaBL1.invalidateDriverHub(TENANT, DRIVER, HUB);
        assertThat(replicaAL1.size()).isZero();
    }

    @Test
    void degradesGracefullyOnRedisOutageAndDisabledLifecycleIsNoOp() {
        Clock clock = Clock.fixed(NOW, ZoneOffset.UTC);
        BoundedDecisionCache l1 = new BoundedDecisionCache(10, clock);
        RedisL2DecisionCache failingL2 = new RedisL2DecisionCache(
                l1, new ObjectMapper(), "con:pdp:inv:v1", 900, "node-err", new FailingRedisBackend(), clock, true);
        l1.attachL2(failingL2);

        DecisionResponse allow = allowResponse(UUID.randomUUID(), UUID.randomUUID(), 60, NOW.plusSeconds(60));
        l1.put(allow);
        assertThat(failingL2.errorCount()).isGreaterThanOrEqualTo(1L);
        assertThat(failingL2.get(TENANT, DRIVER, HUB, PURPOSE, CATEGORIES)).isEmpty();
        l1.invalidateDriver(TENANT, DRIVER);
        assertThat(l1.size()).isZero();

        RedisL2DecisionCache disabled = new RedisL2DecisionCache(
                l1, new ObjectMapper(), "", "con:pdp:inv:v1", 250, 900, false, clock);
        disabled.start();
        assertThat(disabled.isSubscriberRunning()).isFalse();
        assertThat(disabled.get(TENANT, DRIVER, HUB, PURPOSE, CATEGORIES)).isEmpty();
        disabled.close();
    }

    private static final class InMemoryRedisBackend implements RedisL2DecisionCache.RedisBackend {

        private final Clock clock;
        private final Map<String, Entry> store = new ConcurrentHashMap<>();
        private final Map<String, List<Consumer<String>>> subscribers = new ConcurrentHashMap<>();
        private final AtomicBoolean dropPubSub = new AtomicBoolean(false);
        private int publishes;

        InMemoryRedisBackend(Clock clock) {
            this.clock = clock;
        }

        void subscribeConsumer(String channel, Consumer<String> listener) {
            subscribers.computeIfAbsent(channel, ignored -> new CopyOnWriteArrayList<>()).add(listener);
        }

        void dropNextPubSub(boolean drop) {
            dropPubSub.set(drop);
        }

        int publishCount() {
            return publishes;
        }

        List<String> storedKeys() {
            return new ArrayList<>(store.keySet());
        }

        @Override
        public List<String> mget(List<String> keys) {
            Instant now = clock.instant();
            List<String> out = new ArrayList<>(keys.size());
            for (String key : keys) {
                Entry entry = store.get(key);
                if (entry == null || entry.expiresAt().isBefore(now)) {
                    store.remove(key);
                    out.add(null);
                } else {
                    out.add(entry.value());
                }
            }
            return out;
        }

        @Override
        public void setex(String key, long ttlSeconds, String value) {
            store.put(key, new Entry(value, clock.instant().plusSeconds(ttlSeconds)));
        }

        @Override
        public void del(String key) {
            store.remove(key);
        }

        @Override
        public long incrWithTtl(String key, long ttlSeconds) {
            Instant exp = clock.instant().plusSeconds(ttlSeconds);
            Entry updated = store.compute(key, (ignored, existing) -> {
                long next = (existing == null) ? 1L : Long.parseLong(existing.value()) + 1L;
                return new Entry(Long.toString(next), exp);
            });
            return Long.parseLong(updated.value());
        }

        @Override
        public void publish(String channel, String message) {
            publishes++;
            if (dropPubSub.get()) {
                return;
            }
            for (Consumer<String> listener : subscribers.getOrDefault(channel, List.of())) {
                listener.accept(message);
            }
        }

        private record Entry(String value, Instant expiresAt) {
        }
    }

    private static final class FailingRedisBackend implements RedisL2DecisionCache.RedisBackend {

        @Override
        public List<String> mget(List<String> keys) {
            throw new IllegalStateException("Redis connection timeout");
        }

        @Override
        public void setex(String key, long ttlSeconds, String value) {
            throw new IllegalStateException("Redis connection timeout");
        }

        @Override
        public void del(String key) {
            throw new IllegalStateException("Redis connection timeout");
        }

        @Override
        public long incrWithTtl(String key, long ttlSeconds) {
            throw new IllegalStateException("Redis connection timeout");
        }

        @Override
        public void publish(String channel, String message) {
            throw new IllegalStateException("Redis connection timeout");
        }
    }
}
