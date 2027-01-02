package com.evpnc.consent.decision.cache;

import static org.assertj.core.api.Assertions.assertThat;

import com.evpnc.consent.decision.model.DecisionOutcome;
import com.evpnc.consent.decision.model.DecisionReasonCode;
import com.evpnc.consent.decision.model.DecisionResponse;
import java.time.Clock;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.UUID;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicReference;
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
    void l1MissHitsL2PromotesToL1ScrubsPiiAndSkipsDenyOrExpired() {
        Clock clock = Clock.fixed(NOW, ZoneOffset.UTC);
        InMemoryRedisBackend backend = new InMemoryRedisBackend(() -> clock.instant());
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

        // Neither Redis keys nor stored JSON values may leak raw driverRef PII.
        assertThat(backend.storedKeys()).isNotEmpty();
        assertThat(backend.storedKeys()).noneMatch(k -> k.contains(DRIVER));
        assertThat(backend.storedValues()).noneMatch(v -> v.contains(DRIVER));

        // Replica B has empty L1 -> L1 miss hits L2 -> restores driverRef and promotes into L1.
        assertThat(replicaBL1.size()).isZero();
        Optional<BoundedDecisionCache.CachedDecision> fromB = replicaBL1.get(
                TENANT, DRIVER, HUB, PURPOSE, CATEGORIES);
        assertThat(fromB).isPresent();
        assertThat(fromB.get().response().grantId()).isEqualTo(grantId);
        assertThat(fromB.get().response().driverRef()).isEqualTo(DRIVER);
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
    void crossReplicaPubSubEvictsZeroPiiAndUniqueEpochTokensPreventExpiryCollision() {
        AtomicReference<Instant> clockRef = new AtomicReference<>(NOW);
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
                return clockRef.get();
            }
        };
        InMemoryRedisBackend backend = new InMemoryRedisBackend(clockRef::get);
        ObjectMapper om = new ObjectMapper();

        BoundedDecisionCache replicaAL1 = new BoundedDecisionCache(10, mutableClock);
        RedisL2DecisionCache replicaAL2 = new RedisL2DecisionCache(
                replicaAL1, om, "con:pdp:inv:v1", 900, "node-a", backend, mutableClock, true);
        replicaAL1.attachL2(replicaAL2);

        BoundedDecisionCache replicaBL1 = new BoundedDecisionCache(10, mutableClock);
        RedisL2DecisionCache replicaBL2 = new RedisL2DecisionCache(
                replicaBL1, om, "con:pdp:inv:v1", 900, "node-b", backend, mutableClock, true);
        replicaBL1.attachL2(replicaBL2);

        backend.subscribeConsumer("con:pdp:inv:v1", replicaAL2::onInvalidationMessage);
        backend.subscribeConsumer("con:pdp:inv:v1", replicaBL2::onInvalidationMessage);

        UUID grantId = UUID.randomUUID();
        UUID safeguardId = UUID.randomUUID();
        replicaAL1.put(allowResponse(grantId, safeguardId, 120, NOW.plusSeconds(120)));
        assertThat(replicaBL1.get(TENANT, DRIVER, HUB, PURPOSE, CATEGORIES)).isPresent();
        assertThat(replicaAL1.size()).isEqualTo(1);
        assertThat(replicaBL1.size()).isEqualTo(1);

        // Replica B invalidates by purpose (with null/blank entries filtered) -> Pub/Sub carries zero PII.
        int publishesBefore = backend.publishCount();
        replicaBL1.invalidateDriverPurposes(TENANT, DRIVER, Arrays.asList(null, " ", PURPOSE));
        assertThat(replicaBL2.errorCount()).isZero();
        assertThat(replicaBL1.size()).isZero();
        assertThat(replicaAL1.size()).isZero();
        assertThat(backend.publishCount()).isEqualTo(publishesBefore + 1);
        assertThat(backend.publishedMessages()).noneMatch(msg -> msg.contains(DRIVER));
        assertThat(replicaBL1.get(TENANT, DRIVER, HUB, PURPOSE, CATEGORIES)).isEmpty();

        // Populate again and simulate dropped Pub/Sub -> epoch token mismatch still fails closed.
        replicaAL1.put(allowResponse(grantId, safeguardId, 120, NOW.plusSeconds(120)));
        assertThat(replicaBL1.get(TENANT, DRIVER, HUB, PURPOSE, CATEGORIES)).isPresent();
        backend.dropNextPubSub(true);
        replicaBL1.invalidateGrant(grantId);
        replicaAL1.invalidateLocalGrant(grantId);
        assertThat(replicaAL1.get(TENANT, DRIVER, HUB, PURPOSE, CATEGORIES)).isEmpty();

        // Finding 3 check: Revocation #1 at t=0, re-grant at t=100, epoch expires past epochTtlSeconds,
        // Revocation #2 creates a brand new UUID epoch token so no 1==1 collision can ever occur.
        replicaAL1.clear();
        backend.dropNextPubSub(false);
        replicaAL1.put(allowResponse(grantId, safeguardId, 900, NOW.plusSeconds(2500)));
        replicaBL1.invalidateDriverHub(TENANT, DRIVER, HUB);
        Instant futureReConsent = NOW.plusSeconds(100);
        clockRef.set(futureReConsent);
        replicaAL1.put(allowResponse(grantId, safeguardId, 900, futureReConsent.plusSeconds(2500)));
        clockRef.set(futureReConsent.plusSeconds(replicaAL2.epochTtlSeconds() + 10));
        backend.dropNextPubSub(true);
        replicaBL1.invalidateDriverHub(TENANT, DRIVER, HUB);
        replicaAL1.invalidateLocalDriverHub(TENANT, DRIVER, HUB);
        assertThat(replicaAL1.get(TENANT, DRIVER, HUB, PURPOSE, CATEGORIES)).isEmpty();

        // Test invalidateHub and clear via Pub/Sub.
        backend.dropNextPubSub(false);
        Instant t3 = futureReConsent.plusSeconds(replicaAL2.epochTtlSeconds() + 20);
        clockRef.set(t3);
        replicaAL1.put(allowResponse(grantId, safeguardId, 120, t3.plusSeconds(120)));
        assertThat(replicaBL1.get(TENANT, DRIVER, HUB, PURPOSE, CATEGORIES)).isPresent();
        replicaBL1.invalidateHub(TENANT, HUB);
        assertThat(replicaAL1.size()).isZero();

        replicaAL1.put(allowResponse(grantId, safeguardId, 120, t3.plusSeconds(120)));
        assertThat(replicaBL1.get(TENANT, DRIVER, HUB, PURPOSE, CATEGORIES)).isPresent();
        replicaBL1.clear();
        assertThat(replicaAL1.size()).isZero();
        assertThat(replicaAL1.get(TENANT, DRIVER, HUB, PURPOSE, CATEGORIES)).isEmpty();
    }

    @Test
    void closesToctouRacesOnPutAndGetAndDegradesGracefullyOnOutage() {
        Clock clock = Clock.fixed(NOW, ZoneOffset.UTC);
        InMemoryRedisBackend backend = new InMemoryRedisBackend(() -> clock.instant());
        ObjectMapper om = new ObjectMapper();

        BoundedDecisionCache l1 = new BoundedDecisionCache(10, clock);
        RedisL2DecisionCache l2 = new RedisL2DecisionCache(
                l1, om, "con:pdp:inv:v1", 900, "node-race", backend, clock, true);
        l1.attachL2(l2);

        UUID grantId = UUID.randomUUID();
        UUID safeguardId = UUID.randomUUID();
        DecisionResponse allow = allowResponse(grantId, safeguardId, 60, NOW.plusSeconds(60));

        // Finding 1: revocation during put()'s mget aborts L2 write so stale ALLOW is never persisted.
        long expectedEpoch = l1.currentEpoch();
        backend.onNextMget(() -> l1.invalidateGrant(grantId));
        assertThat(l1.put(allow, expectedEpoch)).isTrue();
        assertThat(l1.get(TENANT, DRIVER, HUB, PURPOSE, CATEGORIES)).isEmpty();

        // Finding 1 (post-setex race): revocation right after setex deletes the stale key from Redis.
        long epoch2 = l1.currentEpoch();
        backend.onNextSetex(() -> l1.invalidateGrant(grantId));
        assertThat(l1.put(allow, epoch2)).isTrue();
        assertThat(l1.get(TENANT, DRIVER, HUB, PURPOSE, CATEGORIES)).isEmpty();

        // Finding 2: if invalidation happens while l2.get() is in flight, get() must return Optional.empty().
        assertThat(l1.put(allow, l1.currentEpoch())).isTrue();
        l1.invalidateLocalGrant(grantId);
        backend.onNextMget(() -> l1.invalidateLocalGrant(grantId));
        assertThat(l1.get(TENANT, DRIVER, HUB, PURPOSE, CATEGORIES)).isEmpty();

        // Redis outage degrades gracefully without throwing, plus disabled lifecycle + malformed Pub/Sub checks.
        BoundedDecisionCache errL1 = new BoundedDecisionCache(10, clock);
        RedisL2DecisionCache failingL2 = new RedisL2DecisionCache(
                errL1, om, "con:pdp:inv:v1", 900, "node-err", new FailingRedisBackend(), clock, true);
        errL1.attachL2(failingL2);
        errL1.put(allow);
        assertThat(failingL2.errorCount()).isGreaterThanOrEqualTo(1L);
        assertThat(failingL2.get(TENANT, DRIVER, HUB, PURPOSE, CATEGORIES)).isEmpty();
        errL1.invalidateDriver(TENANT, DRIVER);
        failingL2.onInvalidationMessage("{not-json");
        failingL2.onInvalidationMessage("{\"originNodeId\":\"other\",\"scope\":\"UNKNOWN\"}");
        assertThat(errL1.size()).isZero();

        RedisL2DecisionCache disabled = new RedisL2DecisionCache(
                errL1, om, "", "con:pdp:inv:v1", 250, 900, false, clock);
        disabled.start();
        assertThat(disabled.isSubscriberRunning()).isFalse();
        assertThat(disabled.get(TENANT, DRIVER, HUB, PURPOSE, CATEGORIES)).isEmpty();
        disabled.put(allow);
        disabled.invalidateGrant(grantId);
        disabled.invalidateDriverHub(TENANT, DRIVER, HUB);
        disabled.invalidateDriverPurposes(TENANT, DRIVER, List.of(PURPOSE));
        disabled.invalidateDriver(TENANT, DRIVER);
        disabled.invalidateHub(TENANT, HUB);
        disabled.clear();
        disabled.close();

        // Corrupted JSON, non-ALLOW, expired L2 entries, blank/DRIVER/GRANT Pub/Sub, and null/empty guards.
        InMemoryRedisBackend edgeBackend = new InMemoryRedisBackend(() -> clock.instant());
        BoundedDecisionCache edgeL1 = new BoundedDecisionCache(10, clock);
        RedisL2DecisionCache edgeL2 = new RedisL2DecisionCache(
                edgeL1, om, " ", 900, " ", edgeBackend, clock, true);
        edgeL1.attachL2(edgeL2);
        edgeL1.put(allow);
        String storedKey = edgeBackend.storedKeys().stream()
                .filter(k -> k.startsWith("con:pdp:l2:v1:"))
                .findFirst()
                .orElseThrow();

        edgeBackend.setex(storedKey, 60L, "{corrupt-json");
        assertThat(edgeL2.get(TENANT, DRIVER, HUB, PURPOSE, CATEGORIES)).isEmpty();
        assertThat(edgeL2.errorCount()).isGreaterThanOrEqualTo(1L);

        DecisionResponse denyEntry = new DecisionResponse(
                UUID.randomUUID(), TENANT, "", HUB, PURPOSE, CATEGORIES,
                DecisionOutcome.DENY, DecisionReasonCode.GRANT_REVOKED, "revoked", 0, true, false,
                NOW, NOW.plusSeconds(60), grantId, safeguardId, "v1.0.0", "c");
        edgeBackend.setex(storedKey, 60L, "{\"response\":" + om.writeValueAsString(denyEntry) + "}");
        assertThat(edgeL2.get(TENANT, DRIVER, HUB, PURPOSE, CATEGORIES)).isEmpty();

        DecisionResponse expiredEntry = allowResponse(grantId, safeguardId, 60, NOW.minusSeconds(5));
        edgeBackend.setex(storedKey, 60L, "{\"response\":" + om.writeValueAsString(expiredEntry) + "}");
        assertThat(edgeL2.get(TENANT, DRIVER, HUB, PURPOSE, CATEGORIES)).isEmpty();

        edgeL2.onInvalidationMessage(null);
        edgeL2.onInvalidationMessage(" ");
        edgeL2.onInvalidationMessage("{\"originNodeId\":\"other\"}");
        edgeL2.onInvalidationMessage("{\"originNodeId\":\"other\",\"scope\":\"DRIVER\","
                + "\"tenantId\":\"" + TENANT + "\",\"driverHash\":\"abc\"}");
        edgeL2.onInvalidationMessage("{\"originNodeId\":\"other\",\"scope\":\"GRANT\","
                + "\"grantId\":\"" + grantId + "\"}");
        edgeL2.invalidateDriverPurposes(TENANT, DRIVER, List.of());
        edgeL2.invalidateDriverPurposes(TENANT, DRIVER, Arrays.asList(null, " "));
        edgeL2.invalidateGrant(null);
        edgeL2.put(allow, () -> false);
        edgeL2.put(null, () -> true);

        failingL2.invalidateDriverPurposes(TENANT, DRIVER, List.of(PURPOSE));
        failingL2.invalidateDriverHub(TENANT, DRIVER, HUB);
        failingL2.invalidateHub(TENANT, HUB);
        failingL2.clear();
        failingL2.close();
    }

    @Test
    void boundedDecisionCacheEnforcesBoundsAndInvalidationEdgeGuards() {
        Clock clock = Clock.fixed(NOW, ZoneOffset.UTC);
        org.assertj.core.api.Assertions.assertThatThrownBy(() -> new BoundedDecisionCache(0, clock))
                .isInstanceOf(IllegalArgumentException.class);

        BoundedDecisionCache l1 = new BoundedDecisionCache(4, clock);
        UUID grantId = UUID.randomUUID();
        UUID safeguardId = UUID.randomUUID();
        DecisionResponse allow = allowResponse(grantId, safeguardId, 60, NOW.plusSeconds(60));
        DecisionResponse zeroTtl = allowResponse(grantId, safeguardId, 0, NOW.plusSeconds(60));

        assertThat(l1.put(null, l1.currentEpoch())).isFalse();
        assertThat(l1.put(zeroTtl, l1.currentEpoch())).isFalse();
        assertThat(l1.put(allow, l1.currentEpoch())).isTrue();
        assertThat(l1.size()).isEqualTo(1);

        l1.invalidateLocalDriverHubByHash(TENANT, " ", HUB);
        l1.invalidateLocalDriverPurposesByHash(TENANT, " ", List.of(PURPOSE));
        l1.invalidateLocalDriverPurposesByHash(
                TENANT, BoundedDecisionCache.sha256Hex(DRIVER), Arrays.asList(" ", null));
        l1.invalidateLocalDriverByHash(TENANT, " ");
        l1.invalidateLocalGrant(null);
        assertThat(l1.size()).isEqualTo(1);

        l1.invalidateGrantId(grantId);
        assertThat(l1.size()).isZero();
        assertThat(l1.get(TENANT, DRIVER, HUB, PURPOSE, Set.of())).isEmpty();
    }

    private static final class InMemoryRedisBackend implements RedisL2DecisionCache.RedisBackend {

        private final java.util.function.Supplier<Instant> nowSupplier;
        private final Map<String, Entry> store = new ConcurrentHashMap<>();
        private final Map<String, List<Consumer<String>>> subscribers = new ConcurrentHashMap<>();
        private final List<String> published = new CopyOnWriteArrayList<>();
        private final AtomicBoolean dropPubSub = new AtomicBoolean(false);
        private final AtomicReference<Runnable> nextMgetHook = new AtomicReference<>();
        private final AtomicReference<Runnable> nextSetexHook = new AtomicReference<>();

        InMemoryRedisBackend(java.util.function.Supplier<Instant> nowSupplier) {
            this.nowSupplier = nowSupplier;
        }

        void subscribeConsumer(String channel, Consumer<String> listener) {
            subscribers.computeIfAbsent(channel, ignored -> new CopyOnWriteArrayList<>()).add(listener);
        }

        void dropNextPubSub(boolean drop) {
            dropPubSub.set(drop);
        }

        void onNextMget(Runnable hook) {
            nextMgetHook.set(hook);
        }

        void onNextSetex(Runnable hook) {
            nextSetexHook.set(hook);
        }

        int publishCount() {
            return published.size();
        }

        List<String> publishedMessages() {
            return List.copyOf(published);
        }

        List<String> storedKeys() {
            return new ArrayList<>(store.keySet());
        }

        List<String> storedValues() {
            return store.values().stream().map(Entry::value).toList();
        }

        @Override
        public List<String> mget(List<String> keys) {
            Instant now = nowSupplier.get();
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
            Runnable hook = nextMgetHook.getAndSet(null);
            if (hook != null) {
                hook.run();
            }
            return out;
        }

        @Override
        public void setex(String key, long ttlSeconds, String value) {
            store.put(key, new Entry(value, nowSupplier.get().plusSeconds(ttlSeconds)));
            Runnable hook = nextSetexHook.getAndSet(null);
            if (hook != null) {
                hook.run();
            }
        }

        @Override
        public void del(String key) {
            store.remove(key);
        }

        @Override
        public void publish(String channel, String message) {
            published.add(message);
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
        public void publish(String channel, String message) {
            throw new IllegalStateException("Redis connection timeout");
        }
    }
}
