package com.evpnc.consent.decision.outbox;

import jakarta.annotation.PreDestroy;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.Properties;
import java.util.UUID;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.TimeoutException;
import java.util.function.Supplier;
import org.apache.kafka.clients.CommonClientConfigs;
import org.apache.kafka.clients.consumer.Consumer;
import org.apache.kafka.clients.consumer.ConsumerConfig;
import org.apache.kafka.clients.consumer.ConsumerRecord;
import org.apache.kafka.clients.consumer.ConsumerRecords;
import org.apache.kafka.clients.consumer.KafkaConsumer;
import org.apache.kafka.clients.producer.KafkaProducer;
import org.apache.kafka.clients.producer.Producer;
import org.apache.kafka.clients.producer.ProducerConfig;
import org.apache.kafka.clients.producer.ProducerRecord;
import org.apache.kafka.clients.producer.RecordMetadata;
import org.apache.kafka.common.KafkaException;
import org.apache.kafka.common.PartitionInfo;
import org.apache.kafka.common.TopicPartition;
import org.apache.kafka.common.errors.InvalidProducerEpochException;
import org.apache.kafka.common.errors.ProducerFencedException;
import org.apache.kafka.common.errors.RetriableException;
import org.apache.kafka.common.header.Header;
import org.apache.kafka.common.header.internals.RecordHeader;
import org.apache.kafka.common.serialization.StringDeserializer;
import org.apache.kafka.common.serialization.StringSerializer;
import org.apache.kafka.common.utils.Utils;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import tools.jackson.core.JacksonException;
import tools.jackson.databind.ObjectMapper;

/** Idempotent {@code kafka-clients} outbox publisher with bounded fail-fast timeouts and tail dedup. */
public class KafkaOutboxPublisher implements OutboxPublisher, AutoCloseable {

    private static final Logger log = LoggerFactory.getLogger(KafkaOutboxPublisher.class);
    private final String bootstrapServers;
    private final ObjectMapper objectMapper;
    private final Supplier<Producer<String, String>> producerFactory;
    private final Supplier<Consumer<String, String>> consumerFactory;
    private final long sendWaitTimeoutMs, pollDeadlineMs;
    private final Object producerLock = new Object();
    private Producer<String, String> producer;

    public KafkaOutboxPublisher(String bootstrapServers, String clientId, int maxBlockMs, int requestTimeoutMs,
            int deliveryTimeoutMs, int socketSetupTimeoutMs, ObjectMapper objectMapper) {
        this.bootstrapServers = bootstrapServers == null ? "" : bootstrapServers.trim();
        this.objectMapper = Objects.requireNonNull(objectMapper, "objectMapper must not be null");
        int mb = Math.max(200, maxBlockMs), rt = Math.max(200, requestTimeoutMs);
        int dt = Math.max(rt, deliveryTimeoutMs), st = Math.max(200, socketSetupTimeoutMs);
        String cid = (clientId == null || clientId.isBlank()) ? "con-decision-outbox" : clientId.trim();
        this.sendWaitTimeoutMs = mb + dt + 250L; this.pollDeadlineMs = mb + 500L;
        this.producerFactory = () -> new KafkaProducer<>(
                buildProducerProps(this.bootstrapServers, cid, mb, rt, dt, st));
        this.consumerFactory = () -> new KafkaConsumer<>(
                buildConsumerProps(this.bootstrapServers, cid, mb, rt, st));
    }

    KafkaOutboxPublisher(String bootstrapServers, ObjectMapper objectMapper,
            Supplier<Producer<String, String>> producerFactory, Supplier<Consumer<String, String>> consumerFactory,
            long sendWaitTimeoutMs) {
        this.bootstrapServers = bootstrapServers == null ? "" : bootstrapServers.trim();
        this.objectMapper = Objects.requireNonNull(objectMapper, "objectMapper must not be null");
        this.producerFactory = Objects.requireNonNull(producerFactory, "producerFactory must not be null");
        this.consumerFactory = Objects.requireNonNull(consumerFactory, "consumerFactory must not be null");
        this.sendWaitTimeoutMs = Math.max(200L, sendWaitTimeoutMs);
        this.pollDeadlineMs = Math.max(500L, sendWaitTimeoutMs);
    }

    @Override public PublishReceipt publish(OutboxEvent event) {
        Objects.requireNonNull(event, "event must not be null");
        if (bootstrapServers.isBlank()) {
            throw new OutboxPublishException("CON_KAFKA_BOOTSTRAP_SERVERS is not configured", null, true);
        }
        ProducerRecord<String, String> rec = new ProducerRecord<>(
                event.topic(), null, null, event.partitionKey(), event.payloadJson(), buildHeaders(event));
        try {
            RecordMetadata md = getOrCreateProducer().send(rec).get(sendWaitTimeoutMs, TimeUnit.MILLISECONDS);
            return new PublishReceipt(md.partition(), md.offset());
        } catch (InterruptedException ex) {
            Thread.currentThread().interrupt(); throw new OutboxPublishException("Interrupted Kafka ack", ex, true);
        } catch (TimeoutException ex) { throw new OutboxPublishException("Timed out Kafka ack", ex, true); }
        catch (ExecutionException | KafkaException ex) {
            Throwable c = ex instanceof ExecutionException && ex.getCause() != null ? ex.getCause() : ex;
            if (c instanceof ProducerFencedException || c instanceof InvalidProducerEpochException) { resetSession(); }
            throw new OutboxPublishException("Kafka send failed: " + c.getMessage(), c, isBrokerOutage(c));
        }
    }

    @Override public Optional<PublishReceipt> findPublishedEvent(String topic, String partitionKey, UUID eventId) {
        if (bootstrapServers.isBlank() || partitionKey == null || eventId == null) { return Optional.empty(); }
        String target = eventId.toString();
        try (Consumer<String, String> consumer = consumerFactory.get()) {
            List<PartitionInfo> parts = consumer.partitionsFor(topic);
            if (parts == null || parts.isEmpty()) { return Optional.empty(); }
            TopicPartition tp = new TopicPartition(topic,
                    Utils.toPositive(Utils.murmur2(partitionKey.getBytes(StandardCharsets.UTF_8))) % parts.size());
            consumer.assign(List.of(tp));
            long begin = consumer.beginningOffsets(List.of(tp)).getOrDefault(tp, 0L);
            long end = consumer.endOffsets(List.of(tp)).getOrDefault(tp, 0L);
            if (end <= begin) { return Optional.empty(); }
            consumer.seek(tp, Math.max(begin, end - 200L));
            long deadline = System.currentTimeMillis() + pollDeadlineMs;
            for (int empty = 0; consumer.position(tp) < end && System.currentTimeMillis() < deadline; ) {
                ConsumerRecords<String, String> recs = consumer.poll(Duration.ofMillis(150L));
                if (recs.isEmpty()) { if (++empty >= 2) { break; } continue; }
                empty = 0;
                for (ConsumerRecord<String, String> r : recs.records(tp)) {
                    if (matchesEventId(r, target)) {
                        return Optional.of(new PublishReceipt(r.partition(), r.offset()));
                    }
                }
            }
            return Optional.empty();
        } catch (RuntimeException ex) {
            throw new OutboxPublishException("Failed tail scan on Kafka: " + ex.getMessage(), ex, isBrokerOutage(ex));
        }
    }

    @Override public void resetSession() {
        synchronized (producerLock) {
            if (producer != null) {
                try { producer.close(Duration.ofMillis(1500L)); }
                catch (RuntimeException ex) { log.warn("Error closing Kafka producer during reset", ex); }
                finally { producer = null; }
            }
        }
    }
    @PreDestroy @Override public void close() { resetSession(); }
    private Producer<String, String> getOrCreateProducer() {
        synchronized (producerLock) { if (producer == null) { producer = producerFactory.get(); } return producer; }
    }
    private List<Header> buildHeaders(OutboxEvent ev) {
        List<Header> headers = new ArrayList<>();
        if (ev.headersJson() != null && !ev.headersJson().isBlank()) {
            try {
                Map<?, ?> parsed = objectMapper.readValue(ev.headersJson(), Map.class);
                if (parsed != null) {
                    parsed.forEach((k, v) -> {
                        if (k != null && v != null) { addHeader(headers, String.valueOf(k), String.valueOf(v)); }
                    });
                }
            } catch (JacksonException ex) { log.warn("Ignoring malformed headers_json eventId={}", ev.eventId(), ex); }
        }
        Map.of("ce_id", ev.eventId().toString(), "ce_specversion", "1.0", "ce_type", ev.topic(),
                "ce_source", "urn:evpnc:service:consent-decision",
                "ce_time", ev.createdAt() != null ? ev.createdAt().toString() : "",
                "ce_subject", ev.aggregateId().toString(), "traceparent", nvl(ev.traceparent()),
                "correlationid", nvl(ev.correlationId()), "dataclass", "pseudonymous", "tenant_id", ev.tenantId())
                .forEach((k, v) -> {
                    if (headers.stream().noneMatch(h -> k.equals(h.key()))) { addHeader(headers, k, v); }
                });
        addHeader(headers, "outbox_sequence_no", Long.toString(ev.sequenceNo()));
        return headers;
    }
    private boolean matchesEventId(ConsumerRecord<String, String> rec, String target) {
        Header h = rec.headers().lastHeader("ce_id");
        if (h != null && h.value() != null && target.equals(new String(h.value(), StandardCharsets.UTF_8).trim())) {
            return true;
        }
        if (rec.value() == null || rec.value().isBlank()) { return false; }
        try {
            Map<?, ?> body = objectMapper.readValue(rec.value(), Map.class);
            return body != null && target.equals(String.valueOf(body.get("eventId")).trim());
        } catch (JacksonException ex) { log.debug("Ignoring non-JSON tail record", ex); return false; }
    }
    private static String nvl(String s) { return s == null ? "" : s; }
    private static void addHeader(List<Header> hs, String k, String v) {
        hs.add(new RecordHeader(k, v.getBytes(StandardCharsets.UTF_8)));
    }
    private static boolean isBrokerOutage(Throwable ex) {
        for (Throwable c = ex; c != null; c = c.getCause()) {
            if (c instanceof RetriableException || c instanceof TimeoutException
                    || c instanceof org.apache.kafka.common.errors.TimeoutException) { return true; }
        }
        return ex instanceof KafkaException;
    }
    private static Properties props(Object... kv) {
        Properties p = new Properties(); for (int i = 0; i < kv.length; i += 2) { p.put(kv[i], kv[i + 1]); } return p;
    }

    static Properties buildProducerProps(String bs, String cid, int mb, int rt, int dt, int st) {
        return props(ProducerConfig.BOOTSTRAP_SERVERS_CONFIG, bs, ProducerConfig.CLIENT_ID_CONFIG, cid,
                ProducerConfig.KEY_SERIALIZER_CLASS_CONFIG, StringSerializer.class.getName(),
                ProducerConfig.VALUE_SERIALIZER_CLASS_CONFIG, StringSerializer.class.getName(),
                ProducerConfig.ACKS_CONFIG, "all", ProducerConfig.ENABLE_IDEMPOTENCE_CONFIG, "true",
                ProducerConfig.RETRIES_CONFIG, Integer.toString(Integer.MAX_VALUE),
                ProducerConfig.MAX_IN_FLIGHT_REQUESTS_PER_CONNECTION, "5", ProducerConfig.LINGER_MS_CONFIG, "0",
                ProducerConfig.MAX_BLOCK_MS_CONFIG, Integer.toString(mb), ProducerConfig.REQUEST_TIMEOUT_MS_CONFIG,
                Integer.toString(rt), ProducerConfig.DELIVERY_TIMEOUT_MS_CONFIG, Integer.toString(dt),
                CommonClientConfigs.SOCKET_CONNECTION_SETUP_TIMEOUT_MS_CONFIG, Integer.toString(st),
                CommonClientConfigs.SOCKET_CONNECTION_SETUP_TIMEOUT_MAX_MS_CONFIG, Integer.toString(Math.max(st, mb)),
                ProducerConfig.RETRY_BACKOFF_MS_CONFIG, "100", ProducerConfig.RETRY_BACKOFF_MAX_MS_CONFIG, "400",
                CommonClientConfigs.RECONNECT_BACKOFF_MS_CONFIG, "100",
                CommonClientConfigs.RECONNECT_BACKOFF_MAX_MS_CONFIG, "800");
    }

    private static Properties buildConsumerProps(String bs, String cid, int mb, int rt, int st) {
        return props(ConsumerConfig.BOOTSTRAP_SERVERS_CONFIG, bs, ConsumerConfig.GROUP_ID_CONFIG, cid + "-reconcile",
                ConsumerConfig.ENABLE_AUTO_COMMIT_CONFIG, "false", ConsumerConfig.ISOLATION_LEVEL_CONFIG,
                "read_committed", ConsumerConfig.KEY_DESERIALIZER_CLASS_CONFIG, StringDeserializer.class.getName(),
                ConsumerConfig.VALUE_DESERIALIZER_CLASS_CONFIG, StringDeserializer.class.getName(),
                ConsumerConfig.DEFAULT_API_TIMEOUT_MS_CONFIG, Integer.toString(mb),
                ConsumerConfig.REQUEST_TIMEOUT_MS_CONFIG, Integer.toString(rt),
                CommonClientConfigs.SOCKET_CONNECTION_SETUP_TIMEOUT_MS_CONFIG, Integer.toString(st));
    }
}
