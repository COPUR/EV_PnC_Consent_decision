package com.evpnc.consent.decision.cache;

import com.evpnc.consent.decision.model.DecisionOutcome;
import com.evpnc.consent.decision.model.DecisionResponse;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.Collection;
import java.util.HexFormat;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.Set;
import java.util.TreeSet;
import java.util.UUID;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicLong;
import java.util.concurrent.atomic.AtomicReference;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import redis.clients.jedis.Jedis;
import redis.clients.jedis.JedisPool;
import redis.clients.jedis.JedisPoolConfig;
import redis.clients.jedis.JedisPubSub;
import tools.jackson.core.JacksonException;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.ObjectMapper;

/**
 * Redis-backed L2 cache for ALLOW PDP decisions using SHA-256 PII-safe keys, durable epoch guards
 * checked on every read, and Redis Pub/Sub cross-replica L1 eviction without re-publish loops.
 */
public class RedisL2DecisionCache implements DecisionCacheL2, AutoCloseable {

    private static final Logger log = LoggerFactory.getLogger(RedisL2DecisionCache.class);
    private static final HexFormat HEX = HexFormat.of();
    private static final String PREFIX = "con:pdp:";
    private static final String GLOBAL_EPOCH_KEY = PREFIX + "ep:v1:global";

    private final BoundedDecisionCache localL1;
    private final ObjectMapper objectMapper;
    private final String invalidationChannel;
    private final int maxTtlSeconds;
    private final String nodeId;
    private final RedisBackend backend;
    private final Clock clock;
    private final boolean enabled;
    private final JedisPool subscriberPool;
    private final AtomicBoolean running = new AtomicBoolean(false);
    private final AtomicLong errorCount = new AtomicLong();
    private final AtomicReference<JedisPubSub> activePubSub = new AtomicReference<>();
    private final Object lifecycleLock = new Object();
    private Thread subscriberThread;

    public RedisL2DecisionCache(
            BoundedDecisionCache localL1,
            ObjectMapper objectMapper,
            String redisUrl,
            String invalidationChannel,
            int timeoutMs,
            int maxTtlSeconds,
            boolean enabled,
            Clock clock) {
        this.localL1 = Objects.requireNonNull(localL1, "localL1 must not be null");
        this.objectMapper = Objects.requireNonNull(objectMapper, "objectMapper must not be null");
        this.invalidationChannel = (invalidationChannel == null || invalidationChannel.isBlank())
                ? "con:pdp:inv:v1" : invalidationChannel.trim();
        this.maxTtlSeconds = Math.max(1, Math.min(900, maxTtlSeconds));
        this.nodeId = "pdp-" + UUID.randomUUID();
        this.clock = Objects.requireNonNull(clock, "clock must not be null");
        String trimmedUrl = redisUrl == null ? "" : redisUrl.trim();
        int clampedTimeout = Math.max(50, Math.min(1000, timeoutMs));
        this.enabled = enabled && !trimmedUrl.isBlank();
        if (this.enabled) {
            JedisPoolConfig poolCfg = new JedisPoolConfig();
            JedisPool pool = new JedisPool(poolCfg, URI.create(trimmedUrl), clampedTimeout, clampedTimeout);
            this.subscriberPool = pool;
            this.backend = new JedisRedisBackend(pool);
        } else {
            this.subscriberPool = null;
            this.backend = new NoOpBackend();
        }
    }

    RedisL2DecisionCache(
            BoundedDecisionCache localL1,
            ObjectMapper objectMapper,
            String invalidationChannel,
            int maxTtlSeconds,
            String nodeId,
            RedisBackend backend,
            Clock clock,
            boolean enabled) {
        this.localL1 = Objects.requireNonNull(localL1, "localL1 must not be null");
        this.objectMapper = Objects.requireNonNull(objectMapper, "objectMapper must not be null");
        this.invalidationChannel = (invalidationChannel == null || invalidationChannel.isBlank())
                ? "con:pdp:inv:v1" : invalidationChannel.trim();
        this.maxTtlSeconds = Math.max(1, Math.min(900, maxTtlSeconds));
        this.nodeId = (nodeId == null || nodeId.isBlank()) ? "pdp-" + UUID.randomUUID() : nodeId.trim();
        this.backend = Objects.requireNonNull(backend, "backend must not be null");
        this.clock = Objects.requireNonNull(clock, "clock must not be null");
        this.subscriberPool = null;
        this.enabled = enabled;
    }

    public void start() {
        synchronized (lifecycleLock) {
            if (!enabled || subscriberPool == null || running.get()) {
                return;
            }
            running.set(true);
            subscriberThread = Thread.ofPlatform()
                    .name("con-decision-redis-l2-sub")
                    .daemon(true)
                    .start(this::runSubscriberLoop);
        }
    }

    @Override
    public void close() {
        Thread toJoin;
        synchronized (lifecycleLock) {
            running.set(false);
            JedisPubSub pubSub = activePubSub.get();
            if (pubSub != null && pubSub.isSubscribed()) {
                try {
                    pubSub.unsubscribe();
                } catch (RuntimeException ex) {
                    errorCount.incrementAndGet();
                }
            }
            toJoin = subscriberThread;
            subscriberThread = null;
        }
        if (toJoin != null) {
            try {
                toJoin.join(1500L);
            } catch (InterruptedException ex) {
                Thread.currentThread().interrupt();
            }
        }
        try {
            backend.close();
        } catch (RuntimeException ex) {
            errorCount.incrementAndGet();
        }
    }

    public boolean isSubscriberRunning() {
        return running.get();
    }

    public long errorCount() {
        return errorCount.get();
    }

    @Override
    public Optional<BoundedDecisionCache.CachedDecision> get(
            String tenantId,
            String driverRef,
            String hubId,
            String purposeCode,
            Set<String> requestedCategories) {
        if (!enabled) {
            return Optional.empty();
        }
        String normTenant = normalizeLower(tenantId);
        String normDriver = normalizeTrim(driverRef);
        String normHub = normalizeLower(hubId);
        String normPurpose = normalizeUpper(purposeCode);
        String dataKey = dataKey(normTenant, normDriver, normHub, normPurpose, requestedCategories);
        String drvKey = driverEpochKey(normTenant, normDriver);
        String dhKey = driverHubEpochKey(normTenant, normDriver, normHub);
        String dpKey = driverPurposeEpochKey(normTenant, normDriver, normPurpose);
        String hubKey = hubEpochKey(normTenant, normHub);
        try {
            List<String> values = backend.mget(List.of(dataKey, GLOBAL_EPOCH_KEY, drvKey, dhKey, dpKey, hubKey));
            if (values == null || values.isEmpty() || values.get(0) == null) {
                return Optional.empty();
            }
            L2Entry entry = objectMapper.readValue(values.get(0), L2Entry.class);
            if (entry == null || entry.response() == null
                    || entry.response().outcome() != DecisionOutcome.ALLOW) {
                backend.del(dataKey);
                return Optional.empty();
            }
            Instant now = clock.instant();
            if (entry.response().expiresAt() == null || !entry.response().expiresAt().isAfter(now)) {
                backend.del(dataKey);
                return Optional.empty();
            }
            if (epochChanged(entry.globalEpoch(), parseEpoch(values, 1))
                    || epochChanged(entry.driverEpoch(), parseEpoch(values, 2))
                    || epochChanged(entry.driverHubEpoch(), parseEpoch(values, 3))
                    || epochChanged(entry.driverPurposeEpoch(), parseEpoch(values, 4))
                    || epochChanged(entry.hubEpoch(), parseEpoch(values, 5))) {
                backend.del(dataKey);
                return Optional.empty();
            }
            UUID grantId = entry.response().grantId();
            if (grantId != null) {
                List<String> grantVal = backend.mget(List.of(grantEpochKey(grantId)));
                long liveGrantEpoch = (grantVal == null || grantVal.isEmpty()) ? 0L : parseEpoch(grantVal.get(0));
                if (epochChanged(entry.grantEpoch(), liveGrantEpoch)) {
                    backend.del(dataKey);
                    return Optional.empty();
                }
            }
            return Optional.of(new BoundedDecisionCache.CachedDecision(
                    entry.response(), entry.response().expiresAt()));
        } catch (JacksonException ex) {
            errorCount.incrementAndGet();
            safeDelete(dataKey);
            return Optional.empty();
        } catch (RuntimeException ex) {
            errorCount.incrementAndGet();
            log.debug("Redis L2 get fallback: {}", ex.getClass().getSimpleName());
            return Optional.empty();
        }
    }

    @Override
    public void put(DecisionResponse response) {
        if (!enabled || response == null || response.outcome() != DecisionOutcome.ALLOW
                || response.ttlSeconds() <= 0 || response.expiresAt() == null) {
            return;
        }
        Instant now = clock.instant();
        long remaining = Duration.between(now, response.expiresAt()).toSeconds();
        if (remaining <= 0L) {
            return;
        }
        long ttl = Math.min(maxTtlSeconds, remaining);
        String normTenant = normalizeLower(response.tenantId());
        String normDriver = normalizeTrim(response.driverRef());
        String normHub = normalizeLower(response.hubId());
        String normPurpose = normalizeUpper(response.purposeCode());
        String dataKey = dataKey(
                normTenant, normDriver, normHub, normPurpose, response.requestedDataCategories());
        String drvKey = driverEpochKey(normTenant, normDriver);
        String dhKey = driverHubEpochKey(normTenant, normDriver, normHub);
        String dpKey = driverPurposeEpochKey(normTenant, normDriver, normPurpose);
        String hubKey = hubEpochKey(normTenant, normHub);
        String grtKey = response.grantId() != null ? grantEpochKey(response.grantId()) : GLOBAL_EPOCH_KEY;
        try {
            List<String> epochs = backend.mget(List.of(GLOBAL_EPOCH_KEY, drvKey, dhKey, dpKey, hubKey, grtKey));
            L2Entry entry = new L2Entry(
                    response,
                    parseEpoch(epochs, 0),
                    parseEpoch(epochs, 1),
                    parseEpoch(epochs, 2),
                    parseEpoch(epochs, 3),
                    parseEpoch(epochs, 4),
                    response.grantId() != null ? parseEpoch(epochs, 5) : 0L);
            backend.setex(dataKey, ttl, objectMapper.writeValueAsString(entry));
        } catch (RuntimeException ex) {
            errorCount.incrementAndGet();
            log.debug("Redis L2 put skipped: {}", ex.getClass().getSimpleName());
        }
    }

    @Override
    public void invalidateDriverHub(String tenantId, String driverRef, String hubId) {
        if (!enabled) {
            return;
        }
        String normTenant = normalizeLower(tenantId);
        String normDriver = normalizeTrim(driverRef);
        String normHub = normalizeLower(hubId);
        bumpEpochAndPublish(
                driverHubEpochKey(normTenant, normDriver, normHub),
                "DRIVER_HUB", normTenant, normDriver, normHub, null, null);
    }

    @Override
    public void invalidateDriverPurposes(String tenantId, String driverRef, Collection<String> purposes) {
        if (!enabled || purposes == null || purposes.isEmpty()) {
            return;
        }
        String normTenant = normalizeLower(tenantId);
        String normDriver = normalizeTrim(driverRef);
        try {
            long ttl = epochTtlSeconds();
            for (String purpose : purposes) {
                if (purpose != null && !purpose.isBlank()) {
                    backend.incrWithTtl(driverPurposeEpochKey(normTenant, normDriver, normalizeUpper(purpose)), ttl);
                }
            }
            publishMessage("DRIVER_PURPOSES", normTenant, normDriver, null, List.copyOf(purposes), null);
        } catch (RuntimeException ex) {
            errorCount.incrementAndGet();
            log.debug("Redis L2 purpose invalidation error: {}", ex.getClass().getSimpleName());
        }
    }

    @Override
    public void invalidateDriver(String tenantId, String driverRef) {
        if (!enabled) {
            return;
        }
        String normTenant = normalizeLower(tenantId);
        String normDriver = normalizeTrim(driverRef);
        bumpEpochAndPublish(driverEpochKey(normTenant, normDriver),
                "DRIVER", normTenant, normDriver, null, null, null);
    }

    @Override
    public void invalidateGrant(UUID grantId) {
        if (!enabled || grantId == null) {
            return;
        }
        bumpEpochAndPublish(grantEpochKey(grantId),
                "GRANT", null, null, null, null, grantId);
    }

    @Override
    public void invalidateHub(String tenantId, String hubId) {
        if (!enabled) {
            return;
        }
        String normTenant = normalizeLower(tenantId);
        String normHub = normalizeLower(hubId);
        bumpEpochAndPublish(hubEpochKey(normTenant, normHub),
                "HUB", normTenant, null, normHub, null, null);
    }

    @Override
    public void clear() {
        if (!enabled) {
            return;
        }
        bumpEpochAndPublish(GLOBAL_EPOCH_KEY, "CLEAR", null, null, null, null, null);
    }

    void onInvalidationMessage(String rawJson) {
        if (rawJson == null || rawJson.isBlank()) {
            return;
        }
        try {
            JsonNode root = objectMapper.readTree(rawJson);
            String origin = textOrNull(root, "originNodeId");
            if (nodeId.equals(origin)) {
                return;
            }
            String scope = textOrNull(root, "scope");
            if (scope == null) {
                return;
            }
            switch (scope) {
                case "DRIVER_HUB" -> localL1.invalidateLocalDriverHub(
                        textOrNull(root, "tenantId"),
                        textOrNull(root, "driverRef"),
                        textOrNull(root, "hubId"));
                case "DRIVER_PURPOSES" -> localL1.invalidateLocalDriverPurposes(
                        textOrNull(root, "tenantId"),
                        textOrNull(root, "driverRef"),
                        stringList(root.get("purposes")));
                case "DRIVER" -> localL1.invalidateLocalDriver(
                        textOrNull(root, "tenantId"),
                        textOrNull(root, "driverRef"));
                case "GRANT" -> {
                    String grantRaw = textOrNull(root, "grantId");
                    if (grantRaw != null) {
                        localL1.invalidateLocalGrant(UUID.fromString(grantRaw));
                    }
                }
                case "HUB" -> localL1.invalidateLocalHub(
                        textOrNull(root, "tenantId"),
                        textOrNull(root, "hubId"));
                case "CLEAR" -> localL1.clearLocal();
                default -> log.debug("Ignoring unknown L2 invalidation scope");
            }
        } catch (JacksonException | IllegalArgumentException ex) {
            errorCount.incrementAndGet();
        }
    }

    private void runSubscriberLoop() {
        try {
            while (running.get()) {
                try (Jedis jedis = subscriberPool.getResource()) {
                    JedisPubSub pubSub = new JedisPubSub() {
                        @Override
                        public void onMessage(String channel, String message) {
                            onInvalidationMessage(message);
                        }
                    };
                    activePubSub.set(pubSub);
                    jedis.subscribe(pubSub, invalidationChannel);
                } catch (RuntimeException ex) {
                    if (running.get()) {
                        errorCount.incrementAndGet();
                        log.debug("Redis L2 Pub/Sub reconnect pending: {}", ex.getClass().getSimpleName());
                        sleepQuietly(250L);
                    }
                } finally {
                    activePubSub.set(null);
                }
            }
        } finally {
            running.set(false);
        }
    }

    private void bumpEpochAndPublish(
            String epochKey,
            String scope,
            String tenantId,
            String driverRef,
            String hubId,
            List<String> purposes,
            UUID grantId) {
        try {
            backend.incrWithTtl(epochKey, epochTtlSeconds());
            publishMessage(scope, tenantId, driverRef, hubId, purposes, grantId);
        } catch (RuntimeException ex) {
            errorCount.incrementAndGet();
            log.debug("Redis L2 invalidation error: {}", ex.getClass().getSimpleName());
        }
    }

    private void publishMessage(
            String scope,
            String tenantId,
            String driverRef,
            String hubId,
            List<String> purposes,
            UUID grantId) {
        Map<String, Object> msg = new LinkedHashMap<>();
        msg.put("originNodeId", nodeId);
        msg.put("scope", scope);
        if (tenantId != null) {
            msg.put("tenantId", tenantId);
        }
        if (driverRef != null) {
            msg.put("driverRef", driverRef);
        }
        if (hubId != null) {
            msg.put("hubId", hubId);
        }
        if (purposes != null && !purposes.isEmpty()) {
            msg.put("purposes", purposes);
        }
        if (grantId != null) {
            msg.put("grantId", grantId.toString());
        }
        try {
            backend.publish(invalidationChannel, objectMapper.writeValueAsString(msg));
        } catch (JacksonException ex) {
            errorCount.incrementAndGet();
        }
    }

    private long epochTtlSeconds() {
        return maxTtlSeconds + 60L;
    }

    private void safeDelete(String key) {
        try {
            backend.del(key);
        } catch (RuntimeException ex) {
            errorCount.incrementAndGet();
        }
    }

    private static boolean epochChanged(long stored, long current) {
        return current > stored;
    }

    private static long parseEpoch(List<String> values, int idx) {
        if (values == null || idx >= values.size()) {
            return 0L;
        }
        return parseEpoch(values.get(idx));
    }

    private static long parseEpoch(String raw) {
        if (raw == null || raw.isBlank()) {
            return 0L;
        }
        return Long.parseLong(raw.trim());
    }

    private static String dataKey(
            String tenant, String driver, String hub, String purpose, Set<String> categories) {
        TreeSet<String> sortedCats = new TreeSet<>();
        if (categories != null) {
            for (String c : categories) {
                if (c != null && !c.isBlank()) {
                    sortedCats.add(c.trim().toUpperCase(Locale.ROOT));
                }
            }
        }
        String catDigest = sha256Hex(String.join(",", sortedCats));
        return PREFIX + "l2:v1:" + tenant + ":" + sha256Hex(driver) + ":" + hub + ":" + purpose + ":" + catDigest;
    }

    private static String driverEpochKey(String tenant, String driver) {
        return PREFIX + "ep:v1:drv:" + tenant + ":" + sha256Hex(driver);
    }

    private static String driverHubEpochKey(String tenant, String driver, String hub) {
        return PREFIX + "ep:v1:dh:" + tenant + ":" + sha256Hex(driver) + ":" + hub;
    }

    private static String driverPurposeEpochKey(String tenant, String driver, String purpose) {
        return PREFIX + "ep:v1:dp:" + tenant + ":" + sha256Hex(driver) + ":" + purpose;
    }

    private static String hubEpochKey(String tenant, String hub) {
        return PREFIX + "ep:v1:hub:" + tenant + ":" + hub;
    }

    private static String grantEpochKey(UUID grantId) {
        return PREFIX + "ep:v1:grt:" + grantId;
    }

    private static String sha256Hex(String input) {
        try {
            byte[] digest = MessageDigest.getInstance("SHA-256")
                    .digest((input == null ? "" : input).getBytes(StandardCharsets.UTF_8));
            return HEX.formatHex(digest);
        } catch (NoSuchAlgorithmException ex) {
            throw new IllegalStateException("SHA-256 unavailable", ex);
        }
    }

    private static String normalizeLower(String value) {
        return value == null ? "" : value.trim().toLowerCase(Locale.ROOT);
    }

    private static String normalizeTrim(String value) {
        return value == null ? "" : value.trim();
    }

    private static String normalizeUpper(String value) {
        return value == null ? "" : value.trim().toUpperCase(Locale.ROOT);
    }

    private static String textOrNull(JsonNode root, String field) {
        JsonNode node = root.get(field);
        if (node == null || node.isNull() || !node.isString()) {
            return null;
        }
        String trimmed = node.asString().trim();
        return trimmed.isEmpty() ? null : trimmed;
    }

    private static List<String> stringList(JsonNode node) {
        if (node == null || !node.isArray()) {
            return List.of();
        }
        java.util.ArrayList<String> out = new java.util.ArrayList<>(node.size());
        for (JsonNode item : node) {
            if (item != null && item.isString() && !item.asString().isBlank()) {
                out.add(item.asString().trim());
            }
        }
        return List.copyOf(out);
    }

    private static void sleepQuietly(long millis) {
        try {
            Thread.sleep(millis);
        } catch (InterruptedException ex) {
            Thread.currentThread().interrupt();
        }
    }

    interface RedisBackend extends AutoCloseable {

        List<String> mget(List<String> keys);

        void setex(String key, long ttlSeconds, String value);

        void del(String key);

        long incrWithTtl(String key, long ttlSeconds);

        void publish(String channel, String message);

        @Override
        default void close() {
        }
    }

    private static final class JedisRedisBackend implements RedisBackend {

        private final JedisPool pool;

        JedisRedisBackend(JedisPool pool) {
            this.pool = Objects.requireNonNull(pool);
        }

        @Override
        public List<String> mget(List<String> keys) {
            try (Jedis jedis = pool.getResource()) {
                return jedis.mget(keys.toArray(String[]::new));
            }
        }

        @Override
        public void setex(String key, long ttlSeconds, String value) {
            try (Jedis jedis = pool.getResource()) {
                jedis.setex(key, ttlSeconds, value);
            }
        }

        @Override
        public void del(String key) {
            try (Jedis jedis = pool.getResource()) {
                jedis.del(key);
            }
        }

        @Override
        public long incrWithTtl(String key, long ttlSeconds) {
            try (Jedis jedis = pool.getResource()) {
                long v = jedis.incr(key);
                jedis.expire(key, ttlSeconds);
                return v;
            }
        }

        @Override
        public void publish(String channel, String message) {
            try (Jedis jedis = pool.getResource()) {
                jedis.publish(channel, message);
            }
        }

        @Override
        public void close() {
            pool.close();
        }
    }

    private static final class NoOpBackend implements RedisBackend {

        @Override
        public List<String> mget(List<String> keys) {
            return List.of();
        }

        @Override
        public void setex(String key, long ttlSeconds, String value) {
        }

        @Override
        public void del(String key) {
        }

        @Override
        public long incrWithTtl(String key, long ttlSeconds) {
            return 0L;
        }

        @Override
        public void publish(String channel, String message) {
        }
    }

    private record L2Entry(
            DecisionResponse response,
            long globalEpoch,
            long driverEpoch,
            long driverHubEpoch,
            long driverPurposeEpoch,
            long hubEpoch,
            long grantEpoch) {
    }
}
