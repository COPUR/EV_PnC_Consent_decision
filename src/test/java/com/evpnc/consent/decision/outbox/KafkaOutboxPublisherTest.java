package com.evpnc.consent.decision.outbox;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.UUID;
import org.apache.kafka.clients.consumer.ConsumerRecord;
import org.apache.kafka.clients.consumer.MockConsumer;
import org.apache.kafka.clients.consumer.OffsetResetStrategy;
import org.apache.kafka.clients.producer.MockProducer;
import org.apache.kafka.clients.producer.ProducerConfig;
import org.apache.kafka.common.KafkaException;
import org.apache.kafka.common.Node;
import org.apache.kafka.common.PartitionInfo;
import org.apache.kafka.common.TopicPartition;
import org.apache.kafka.common.errors.ProducerFencedException;
import org.apache.kafka.common.errors.TimeoutException;
import org.apache.kafka.common.header.internals.RecordHeaders;
import org.apache.kafka.common.record.TimestampType;
import org.apache.kafka.common.serialization.StringSerializer;
import org.apache.kafka.common.utils.Utils;
import org.junit.jupiter.api.Test;
import tools.jackson.databind.ObjectMapper;

class KafkaOutboxPublisherTest {

    private static final String TOPIC = "ev.consent.decision-logged.v1";

    @Test
    void publishesWithCloudEventsHeadersReconcilesTailAndHandlesFailures() {
        var props = KafkaOutboxPublisher.buildProducerProps("kafka:9092", "cid", 800, 700, 1000, 700);
        assertThat(props.getProperty(ProducerConfig.ACKS_CONFIG)).isEqualTo("all");
        assertThat(props.getProperty(ProducerConfig.ENABLE_IDEMPOTENCE_CONFIG)).isEqualTo("true");

        MockProducer<String, String> producer = new MockProducer<>(
                true, null, new StringSerializer(), new StringSerializer());
        OutboxEvent ev = sampleEvent(UUID.randomUUID(), "tr-01:drv-murmur-key", "not-json");
        int part = Utils.toPositive(Utils.murmur2(ev.partitionKey().getBytes(StandardCharsets.UTF_8))) % 4;
        TopicPartition tp = new TopicPartition(TOPIC, part);
        Node n = new Node(0, "broker-stub", 9092);
        List<PartitionInfo> infos = List.of(0, 1, 2, 3).stream()
                .map(i -> new PartitionInfo(TOPIC, i, n, new Node[] {n}, new Node[] {n})).toList();
        MockConsumer<String, String> emptyC = mockConsumer(infos, tp, 0L);

        KafkaOutboxPublisher pub = new KafkaOutboxPublisher(
                "kafka:9092", new ObjectMapper(), () -> producer, () -> emptyC, 1000L);
        assertThat(pub.publish(ev).offset()).isZero();
        assertThat(new String(producer.history().getFirst().headers().lastHeader("ce_id").value(),
                StandardCharsets.UTF_8)).isEqualTo(ev.eventId().toString());
        assertThat(pub.findPublishedEvent(TOPIC, ev.partitionKey(), ev.eventId())).isEmpty();

        MockConsumer<String, String> tail = mockConsumer(infos, tp, 2L);
        tail.schedulePollTask(() -> {
            tail.addRecord(new ConsumerRecord<>(TOPIC, part, 0L, 0L, TimestampType.CREATE_TIME, 0, 0,
                    ev.partitionKey(), "{\"eventId\":\"" + UUID.randomUUID() + "\"}",
                    new RecordHeaders(), Optional.empty()));
            tail.addRecord(new ConsumerRecord<>(TOPIC, part, 1L, 0L, TimestampType.CREATE_TIME, 0, 0,
                    ev.partitionKey(), "non-json",
                    new RecordHeaders().add("ce_id", ev.eventId().toString().getBytes(StandardCharsets.UTF_8)),
                    Optional.empty()));
        });
        assertThat(new KafkaOutboxPublisher("kafka:9092", new ObjectMapper(), () -> producer, () -> tail, 1000L)
                .findPublishedEvent(TOPIC, ev.partitionKey(), ev.eventId()))
                .contains(new OutboxPublisher.PublishReceipt(part, 1L));
        pub.close(); assertThat(producer.closed()).isTrue();
        KafkaOutboxPublisher off = new KafkaOutboxPublisher("", "cid", 800, 700, 1000, 700, new ObjectMapper());
        assertThatThrownBy(() -> off.publish(ev)).isInstanceOf(OutboxPublisher.OutboxPublishException.class);
        assertThat(off.findPublishedEvent(TOPIC, "tr-01:d1", ev.eventId())).isEmpty();
        MockProducer<String, String> failP = new MockProducer<>(
                false, null, new StringSerializer(), new StringSerializer());
        MockConsumer<String, String> errC = mockConsumer(
                List.of(new PartitionInfo(TOPIC, 0, n, new Node[] {n}, new Node[] {n})),
                new TopicPartition(TOPIC, 0), 1L);
        errC.setPollException(new KafkaException("poll error"));
        KafkaOutboxPublisher errPub = new KafkaOutboxPublisher(
                "kafka:9092", new ObjectMapper(), () -> failP, () -> errC, 500L);
        OutboxEvent ev2 = sampleEvent(UUID.randomUUID(), "tr-01:d1", "{\"ce_id\":\"x\"}");
        failP.sendException = new TimeoutException("paused");
        assertThatThrownBy(() -> errPub.publish(ev2)).isInstanceOf(OutboxPublisher.OutboxPublishException.class);
        failP.sendException = new ProducerFencedException("fenced");
        assertThatThrownBy(() -> errPub.publish(ev2)).isInstanceOf(OutboxPublisher.OutboxPublishException.class);
        assertThat(failP.closed()).isTrue();
        assertThatThrownBy(() -> errPub.findPublishedEvent(TOPIC, "tr-01:d1", ev2.eventId()))
                .isInstanceOf(OutboxPublisher.OutboxPublishException.class);
    }

    private static MockConsumer<String, String> mockConsumer(List<PartitionInfo> infos, TopicPartition tp, long end) {
        MockConsumer<String, String> c = new MockConsumer<>(OffsetResetStrategy.EARLIEST);
        c.updatePartitions(TOPIC, infos); c.updateBeginningOffsets(Map.of(tp, 0L)); c.updateEndOffsets(Map.of(tp, end));
        return c;
    }

    private static OutboxEvent sampleEvent(UUID id, String key, String headersJson) {
        Instant now = Instant.parse("2026-12-06T12:00:00Z");
        UUID eventId = DeterministicEventId.forDecisionLogged("tr-01", id);
        return OutboxEvent.pending("consent-decision", "tr-01", "drv-1", "CONSENT_DECISION", id, eventId,
                "DecisionLogged", TOPIC, key, "{\"eventId\":\"" + eventId + "\"}", headersJson,
                "corr-1", "00-11-22-01", 0, now);
    }
}
