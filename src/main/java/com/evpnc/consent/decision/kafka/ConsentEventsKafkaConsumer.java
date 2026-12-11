package com.evpnc.consent.decision.kafka;

import com.evpnc.consent.decision.model.GrantProjection;
import com.evpnc.consent.decision.model.GrantStatus;
import com.evpnc.consent.decision.model.SafeguardProjection;
import com.evpnc.consent.decision.model.SafeguardStatus;
import com.evpnc.consent.decision.persistence.PostgresRedisConsentStore;
import java.time.Duration;
import java.time.Instant;
import java.time.format.DateTimeParseException;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Objects;
import java.util.Properties;
import java.util.Set;
import java.util.UUID;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicLong;
import java.util.concurrent.atomic.AtomicReference;
import java.util.function.Supplier;
import org.apache.kafka.clients.CommonClientConfigs;
import org.apache.kafka.clients.consumer.Consumer;
import org.apache.kafka.clients.consumer.ConsumerConfig;
import org.apache.kafka.clients.consumer.ConsumerRecord;
import org.apache.kafka.clients.consumer.ConsumerRecords;
import org.apache.kafka.clients.consumer.KafkaConsumer;
import org.apache.kafka.clients.consumer.OffsetAndMetadata;
import org.apache.kafka.common.TopicPartition;
import org.apache.kafka.common.errors.WakeupException;
import org.apache.kafka.common.serialization.StringDeserializer;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import tools.jackson.core.JacksonException;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.ObjectMapper;

/**
 * Env-configurable Kafka consumer ingesting {@code ev.consent.grant-changed.v1} and
 * {@code ev.consent.safeguard-changed.v1} into {@link PostgresRedisConsentStore} so read models
 * stay synchronized and cached ALLOW decisions evict immediately.
 */
public class ConsentEventsKafkaConsumer implements AutoCloseable {

    private static final Logger log = LoggerFactory.getLogger(ConsentEventsKafkaConsumer.class);

    private final PostgresRedisConsentStore consentStore;
    private final ObjectMapper objectMapper;
    private final String bootstrapServers;
    private final String grantChangedTopic;
    private final String safeguardChangedTopic;
    private final long pollTimeoutMs;
    private final boolean enabled;
    private final Supplier<Consumer<String, String>> consumerFactory;

    private final AtomicBoolean running = new AtomicBoolean(false);
    private final AtomicLong processedGrants = new AtomicLong();
    private final AtomicLong processedSafeguards = new AtomicLong();
    private final AtomicLong poisonPillCount = new AtomicLong();
    private final AtomicLong transientFailureCount = new AtomicLong();
    private final AtomicReference<Consumer<String, String>> activeConsumer = new AtomicReference<>();
    private final Object lifecycleLock = new Object();
    private Thread workerThread;

    public ConsentEventsKafkaConsumer(
            PostgresRedisConsentStore consentStore,
            ObjectMapper objectMapper,
            String bootstrapServers,
            String groupId,
            String grantChangedTopic,
            String safeguardChangedTopic,
            long pollTimeoutMs,
            String autoOffsetReset,
            boolean enabled) {
        this.consentStore = Objects.requireNonNull(consentStore, "consentStore must not be null");
        this.objectMapper = Objects.requireNonNull(objectMapper, "objectMapper must not be null");
        this.bootstrapServers = bootstrapServers == null ? "" : bootstrapServers.trim();
        this.grantChangedTopic = requireTopic(grantChangedTopic, "grantChangedTopic");
        this.safeguardChangedTopic = requireTopic(safeguardChangedTopic, "safeguardChangedTopic");
        this.pollTimeoutMs = Math.max(50L, Math.min(5000L, pollTimeoutMs));
        this.enabled = enabled;
        Properties props = buildConsumerProperties(this.bootstrapServers, groupId, autoOffsetReset);
        this.consumerFactory = () -> new KafkaConsumer<>(props);
    }

    ConsentEventsKafkaConsumer(
            PostgresRedisConsentStore consentStore,
            ObjectMapper objectMapper,
            String grantChangedTopic,
            String safeguardChangedTopic,
            long pollTimeoutMs,
            Supplier<Consumer<String, String>> consumerFactory) {
        this.consentStore = Objects.requireNonNull(consentStore, "consentStore must not be null");
        this.objectMapper = Objects.requireNonNull(objectMapper, "objectMapper must not be null");
        this.bootstrapServers = "mock";
        this.grantChangedTopic = requireTopic(grantChangedTopic, "grantChangedTopic");
        this.safeguardChangedTopic = requireTopic(safeguardChangedTopic, "safeguardChangedTopic");
        this.pollTimeoutMs = Math.max(50L, Math.min(5000L, pollTimeoutMs));
        this.enabled = true;
        this.consumerFactory = Objects.requireNonNull(consumerFactory, "consumerFactory must not be null");
    }

    public static Properties buildConsumerProperties(
            String bootstrapServers, String groupId, String autoOffsetReset) {
        String resolvedGroup = (groupId == null || groupId.isBlank())
                ? "con-decision-projections" : groupId.trim();
        String reset = normalizeOffsetReset(autoOffsetReset);
        Properties props = new Properties();
        props.put(CommonClientConfigs.BOOTSTRAP_SERVERS_CONFIG,
                bootstrapServers == null ? "" : bootstrapServers.trim());
        props.put(ConsumerConfig.GROUP_ID_CONFIG, resolvedGroup);
        props.put(ConsumerConfig.KEY_DESERIALIZER_CLASS_CONFIG, StringDeserializer.class.getName());
        props.put(ConsumerConfig.VALUE_DESERIALIZER_CLASS_CONFIG, StringDeserializer.class.getName());
        props.put(ConsumerConfig.ENABLE_AUTO_COMMIT_CONFIG, "false");
        props.put(ConsumerConfig.ISOLATION_LEVEL_CONFIG, "read_committed");
        props.put(ConsumerConfig.AUTO_OFFSET_RESET_CONFIG, reset);
        props.put(ConsumerConfig.MAX_POLL_RECORDS_CONFIG, "50");
        return props;
    }

    public void start() {
        synchronized (lifecycleLock) {
            if (!enabled || bootstrapServers.isBlank() || running.get()) {
                return;
            }
            running.set(true);
            workerThread = Thread.ofPlatform()
                    .name("con-decision-kafka-consumer")
                    .daemon(true)
                    .start(this::runLoop);
        }
    }

    @Override
    public void close() {
        Thread toJoin;
        synchronized (lifecycleLock) {
            running.set(false);
            Consumer<String, String> c = activeConsumer.get();
            if (c != null) {
                c.wakeup();
            }
            toJoin = workerThread;
            workerThread = null;
        }
        if (toJoin != null) {
            try {
                toJoin.join(3000L);
            } catch (InterruptedException ex) {
                Thread.currentThread().interrupt();
            }
        }
    }

    int pollOnce(Consumer<String, String> consumer) {
        ConsumerRecords<String, String> records = consumer.poll(Duration.ofMillis(pollTimeoutMs));
        if (records.isEmpty()) {
            return 0;
        }
        int seen = 0;
        Map<TopicPartition, OffsetAndMetadata> completedOffsets = new LinkedHashMap<>();
        boolean hadTransientFailure = false;
        for (TopicPartition tp : records.partitions()) {
            List<ConsumerRecord<String, String>> partRecords = records.records(tp);
            if (partRecords.isEmpty()) {
                continue;
            }
            if (hadTransientFailure) {
                consumer.seek(tp, partRecords.getFirst().offset());
                continue;
            }
            for (ConsumerRecord<String, String> record : partRecords) {
                seen++;
                try {
                    handleRecord(record);
                    completedOffsets.put(tp, new OffsetAndMetadata(record.offset() + 1L));
                } catch (JacksonException | IllegalArgumentException ex) {
                    poisonPillCount.incrementAndGet();
                    completedOffsets.put(tp, new OffsetAndMetadata(record.offset() + 1L));
                    log.warn("Skipping malformed projection event topic={} partition={} offset={} reason={}",
                            record.topic(), record.partition(), record.offset(), ex.getClass().getSimpleName());
                } catch (RuntimeException ex) {
                    transientFailureCount.incrementAndGet();
                    log.error("Transient failure processing projection event topic={} partition={} offset={} reason={}",
                            record.topic(), record.partition(), record.offset(), ex.getClass().getSimpleName());
                    consumer.seek(tp, record.offset());
                    hadTransientFailure = true;
                    break;
                }
            }
        }
        if (!completedOffsets.isEmpty()) {
            consumer.commitSync(completedOffsets);
        }
        return seen;
    }

    public boolean isRunning() {
        return running.get();
    }

    public long processedGrants() {
        return processedGrants.get();
    }

    public long processedSafeguards() {
        return processedSafeguards.get();
    }

    public long poisonPillCount() {
        return poisonPillCount.get();
    }

    public long transientFailureCount() {
        return transientFailureCount.get();
    }

    private void runLoop() {
        try {
            while (running.get()) {
                try (Consumer<String, String> consumer = consumerFactory.get()) {
                    activeConsumer.set(consumer);
                    consumer.subscribe(List.of(grantChangedTopic, safeguardChangedTopic));
                    while (running.get()) {
                        long beforeFailures = transientFailureCount.get();
                        pollOnce(consumer);
                        if (transientFailureCount.get() > beforeFailures) {
                            sleepQuietly(250L);
                        }
                    }
                } catch (WakeupException ex) {
                    if (!running.get()) {
                        break;
                    }
                } catch (RuntimeException ex) {
                    transientFailureCount.incrementAndGet();
                    log.error("Kafka consumer lifecycle error reason={}", ex.getClass().getSimpleName());
                    sleepQuietly(250L);
                } finally {
                    activeConsumer.set(null);
                }
            }
        } finally {
            activeConsumer.set(null);
            running.set(false);
        }
    }

    private void handleRecord(ConsumerRecord<String, String> record) {
        if (grantChangedTopic.equals(record.topic())) {
            applyGrantChanged(parseObject(record.value()));
        } else if (safeguardChangedTopic.equals(record.topic())) {
            applySafeguardChanged(parseObject(record.value()));
        } else {
            log.warn("Ignoring record on unexpected topic={}", record.topic());
        }
    }

    private JsonNode parseObject(String rawJson) {
        if (rawJson == null || rawJson.isBlank()) {
            throw new IllegalArgumentException("event payload must not be blank");
        }
        JsonNode root = objectMapper.readTree(rawJson);
        if (root == null || !root.isObject()) {
            throw new IllegalArgumentException("event payload must be a JSON object");
        }
        return root;
    }

    private void applyGrantChanged(JsonNode root) {
        UUID grantId = parseUuid(requiredText(root, "grantId"), "grantId");
        String tenantId = requiredText(root, "tenantId").toLowerCase(Locale.ROOT);
        long version = requiredPositiveLong(root, "version");
        String driverRef = requiredText(root, "driverRef");
        String hubId = requiredText(root, "hubId").toLowerCase(Locale.ROOT);
        Set<String> purposes = parsePurposes(root);
        Set<String> dataCategories = parseRequiredStringSet(root, "dataCategories");
        GrantStatus status = GrantStatus.valueOf(requiredText(root, "status").toUpperCase(Locale.ROOT));
        UUID safeguardId = parseOptionalUuid(root.get("safeguardId"), "safeguardId");
        Instant grantedAt = parseOptionalInstant(root.get("grantedAt"), "grantedAt");
        Instant expiresAt = parseOptionalInstant(root.get("expiresAt"), "expiresAt");
        Instant revokedAt = parseOptionalInstant(root.get("revokedAt"), "revokedAt");
        Instant updatedAt = parseUpdatedAt(root);

        GrantProjection projection = new GrantProjection(
                grantId, tenantId, version, driverRef, hubId, purposes, dataCategories,
                status, safeguardId, grantedAt, expiresAt, revokedAt, updatedAt);

        PostgresRedisConsentStore.GrantRecord existing = consentStore.findGrant(grantId).orElse(null);
        String mandateId = optionalText(root, "mandateId");
        if (mandateId == null) {
            mandateId = existing != null ? existing.mandateId() : "mnd-" + grantId.toString().substring(0, 8);
        }
        String emaid = optionalText(root, "emaid");
        if (emaid == null) {
            emaid = existing != null ? existing.emaid() : "UNBOUND";
        }
        long spendCapMinor = existing != null ? existing.spendCapMinor() : 0L;
        JsonNode spendCapNode = root.get("spendCapMinor");
        if (spendCapNode != null && !spendCapNode.isNull()) {
            if (!spendCapNode.canConvertToLong()) {
                throw new IllegalArgumentException("spendCapMinor must be numeric");
            }
            spendCapMinor = Math.max(0L, spendCapNode.asLong());
        }
        String receiptJws = optionalText(root, "receiptJws");
        if (receiptJws == null) {
            receiptJws = existing != null ? existing.receiptJws() : "";
        }

        consentStore.saveGrant(new PostgresRedisConsentStore.GrantRecord(
                projection, mandateId, emaid, spendCapMinor, receiptJws));
        processedGrants.incrementAndGet();
    }

    private void applySafeguardChanged(JsonNode root) {
        UUID safeguardId = parseUuid(requiredText(root, "safeguardId"), "safeguardId");
        String tenantId = requiredText(root, "tenantId").toLowerCase(Locale.ROOT);
        long version = requiredPositiveLong(root, "version");
        String hubId = requiredText(root, "hubId").toLowerCase(Locale.ROOT);
        String destinationCountry = requiredText(root, "destinationCountry").toUpperCase(Locale.ROOT);
        String mechanism = requiredText(root, "mechanism").toUpperCase(Locale.ROOT);
        SafeguardStatus status = SafeguardStatus.valueOf(requiredText(root, "status").toUpperCase(Locale.ROOT));
        String boardNotificationRef = optionalText(root, "boardNotificationRef");
        Instant effectiveFrom = parseOptionalInstant(root.get("effectiveFrom"), "effectiveFrom");
        Instant expiresAt = parseOptionalInstant(root.get("expiresAt"), "expiresAt");
        Instant updatedAt = parseUpdatedAt(root);

        SafeguardProjection projection = new SafeguardProjection(
                safeguardId, tenantId, version, hubId, destinationCountry, mechanism, status,
                boardNotificationRef, effectiveFrom, expiresAt, updatedAt);
        consentStore.saveSafeguard(projection);
        processedSafeguards.incrementAndGet();
    }

    private static Set<String> parsePurposes(JsonNode root) {
        JsonNode array = root.get("purposes");
        if (array != null && array.isArray() && !array.isEmpty()) {
            return parseRequiredStringSet(root, "purposes");
        }
        return Set.of(requiredText(root, "purposeCode").toUpperCase(Locale.ROOT));
    }

    private static Set<String> parseRequiredStringSet(JsonNode root, String field) {
        JsonNode node = root.get(field);
        if (node == null || !node.isArray() || node.isEmpty()) {
            throw new IllegalArgumentException(field + " must be a non-empty array");
        }
        Set<String> out = new LinkedHashSet<>();
        for (JsonNode item : node) {
            if (item == null || !item.isString() || item.asString().isBlank()) {
                throw new IllegalArgumentException(field + " entries must be non-blank strings");
            }
            out.add(item.asString().trim().toUpperCase(Locale.ROOT));
        }
        return Set.copyOf(out);
    }

    private static Instant parseUpdatedAt(JsonNode root) {
        Instant updated = parseOptionalInstant(root.get("updatedAt"), "updatedAt");
        if (updated != null) {
            return updated;
        }
        Instant occurred = parseOptionalInstant(root.get("occurredAt"), "occurredAt");
        return occurred != null ? occurred : Instant.now();
    }

    private static Instant parseOptionalInstant(JsonNode node, String field) {
        if (node == null || node.isNull()) {
            return null;
        }
        if (!node.isString() || node.asString().isBlank()) {
            throw new IllegalArgumentException(field + " must be an ISO-8601 instant string");
        }
        try {
            return Instant.parse(node.asString().trim());
        } catch (DateTimeParseException ex) {
            throw new IllegalArgumentException(field + " must be a valid ISO-8601 instant", ex);
        }
    }

    private static UUID parseUuid(String raw, String field) {
        try {
            return UUID.fromString(raw);
        } catch (IllegalArgumentException ex) {
            throw new IllegalArgumentException(field + " must be a valid UUID", ex);
        }
    }

    private static UUID parseOptionalUuid(JsonNode node, String field) {
        if (node == null || node.isNull()) {
            return null;
        }
        if (!node.isString() || node.asString().isBlank()) {
            throw new IllegalArgumentException(field + " must be a valid UUID");
        }
        return parseUuid(node.asString().trim(), field);
    }

    private static String requiredText(JsonNode root, String field) {
        JsonNode node = root.get(field);
        if (node == null || !node.isString() || node.asString().isBlank()) {
            throw new IllegalArgumentException(field + " must not be blank");
        }
        return node.asString().trim();
    }

    private static String optionalText(JsonNode root, String field) {
        JsonNode node = root.get(field);
        if (node == null || node.isNull() || !node.isString()) {
            return null;
        }
        String trimmed = node.asString().trim();
        return trimmed.isEmpty() ? null : trimmed;
    }

    private static long requiredPositiveLong(JsonNode root, String field) {
        JsonNode node = root.get(field);
        if (node == null || !node.canConvertToLong()) {
            throw new IllegalArgumentException(field + " must be numeric");
        }
        long v = node.asLong();
        if (v < 1) {
            throw new IllegalArgumentException(field + " must be >= 1");
        }
        return v;
    }

    private static String requireTopic(String raw, String field) {
        if (raw == null || raw.isBlank()) {
            throw new IllegalArgumentException(field + " must not be blank");
        }
        return raw.trim();
    }

    private static String normalizeOffsetReset(String raw) {
        if (raw == null || raw.isBlank()) {
            return "earliest";
        }
        String norm = raw.trim().toLowerCase(Locale.ROOT);
        if ("latest".equals(norm) || "earliest".equals(norm)) {
            return norm;
        }
        return "earliest";
    }

    private static void sleepQuietly(long millis) {
        try {
            Thread.sleep(millis);
        } catch (InterruptedException ex) {
            Thread.currentThread().interrupt();
        }
    }
}
