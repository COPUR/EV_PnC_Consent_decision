package com.evpnc.consent.decision.kafka;

import static org.assertj.core.api.Assertions.assertThat;

import com.evpnc.consent.decision.audit.AsyncDecisionAuditSink;
import com.evpnc.consent.decision.cache.BoundedDecisionCache;
import com.evpnc.consent.decision.model.DecisionLoggedEvent;
import com.evpnc.consent.decision.model.DecisionOutcome;
import com.evpnc.consent.decision.model.DecisionReasonCode;
import com.evpnc.consent.decision.model.DecisionResponse;
import com.evpnc.consent.decision.model.GrantProjection;
import com.evpnc.consent.decision.model.GrantStatus;
import com.evpnc.consent.decision.model.SafeguardProjection;
import com.evpnc.consent.decision.outbox.InMemoryOutboxRepository;
import com.evpnc.consent.decision.outbox.OutboxEvent;
import com.evpnc.consent.decision.outbox.OutboxPublisher;
import com.evpnc.consent.decision.outbox.OutboxRelayService;
import com.evpnc.consent.decision.persistence.PostgresRedisConsentStore;
import com.evpnc.consent.decision.projection.ConsentReadModelStore;
import com.evpnc.consent.decision.service.ConsentDecisionService;
import java.time.Clock;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Properties;
import java.util.Set;
import java.util.UUID;
import org.apache.kafka.clients.consumer.ConsumerConfig;
import org.apache.kafka.clients.consumer.ConsumerRecord;
import org.apache.kafka.clients.consumer.MockConsumer;
import org.apache.kafka.clients.consumer.OffsetResetStrategy;
import org.apache.kafka.common.TopicPartition;
import org.junit.jupiter.api.Test;
import tools.jackson.databind.ObjectMapper;

class ConsentEventsKafkaConsumerTest {

    private static final String TOPIC_GRANT = "ev.consent.grant-changed.v1";
    private static final String TOPIC_SAFEGUARD = "ev.consent.safeguard-changed.v1";
    private static final String TENANT = "tr-evpnc-emsp-01";
    private static final String DRIVER = "drv-kafka-001";
    private static final String HUB = "hubject";
    private static final String PURPOSE = "ROAMING_TOKEN_SYNC";
    private static final Instant FIXED_NOW = Instant.parse("2026-12-12T00:00:00Z");

    private static MockConsumer<String, String> mockConsumerForTopics() {
        MockConsumer<String, String> mc = new MockConsumer<>(OffsetResetStrategy.EARLIEST);
        TopicPartition grantTp = new TopicPartition(TOPIC_GRANT, 0);
        TopicPartition safeguardTp = new TopicPartition(TOPIC_SAFEGUARD, 0);
        mc.assign(List.of(grantTp, safeguardTp));
        mc.updateBeginningOffsets(Map.of(grantTp, 0L, safeguardTp, 0L));
        return mc;
    }

    @Test
    void buildsFailSafeConsumerPropertiesAndDisabledLifecycleIsNoOp() {
        Properties props = ConsentEventsKafkaConsumer.buildConsumerProperties(
                "kafka:9092", "con-decision-projections", "latest");
        assertThat(props.getProperty(ConsumerConfig.BOOTSTRAP_SERVERS_CONFIG)).isEqualTo("kafka:9092");
        assertThat(props.getProperty(ConsumerConfig.GROUP_ID_CONFIG)).isEqualTo("con-decision-projections");
        assertThat(props.getProperty(ConsumerConfig.ENABLE_AUTO_COMMIT_CONFIG)).isEqualTo("false");
        assertThat(props.getProperty(ConsumerConfig.ISOLATION_LEVEL_CONFIG)).isEqualTo("read_committed");
        assertThat(props.getProperty(ConsumerConfig.AUTO_OFFSET_RESET_CONFIG)).isEqualTo("latest");

        Clock clk = Clock.fixed(FIXED_NOW, ZoneOffset.UTC);
        BoundedDecisionCache cache = new BoundedDecisionCache(100, clk);
        ConsentReadModelStore readModel = new ConsentReadModelStore(cache);
        PostgresRedisConsentStore store = new PostgresRedisConsentStore(readModel, "", "", "", false, "");

        ConsentEventsKafkaConsumer disabled = new ConsentEventsKafkaConsumer(
                store, new ObjectMapper(), "", "grp", TOPIC_GRANT, TOPIC_SAFEGUARD, 250L, "earliest", false);
        disabled.start();
        assertThat(disabled.isRunning()).isFalse();
        disabled.close();
    }

    @Test
    void consumesGrantAndSafeguardEventsUpdatesReadModelEvictsCacheAndLogsDecisionToKafka() {
        Clock clk = Clock.fixed(FIXED_NOW, ZoneOffset.UTC);
        BoundedDecisionCache cache = new BoundedDecisionCache(100, clk);
        ConsentReadModelStore readModel = new ConsentReadModelStore(cache);
        PostgresRedisConsentStore store = new PostgresRedisConsentStore(readModel, "", "", "", false, "");
        ObjectMapper om = new ObjectMapper();

        InMemoryOutboxRepository outboxRepo = new InMemoryOutboxRepository();
        List<OutboxEvent> publishedDecisions = new ArrayList<>();
        OutboxPublisher capturingPublisher = new OutboxPublisher() {
            @Override
            public PublishReceipt publish(OutboxEvent event) {
                publishedDecisions.add(event);
                return new PublishReceipt(0, publishedDecisions.size() - 1L);
            }

            @Override
            public Optional<PublishReceipt> findPublishedEvent(String topic, String partitionKey, UUID eventId) {
                return Optional.empty();
            }

            @Override
            public void resetSession() {
            }
        };
        try (AsyncDecisionAuditSink auditSink = new AsyncDecisionAuditSink(
                100, outboxRepo, om, true, DecisionLoggedEvent.TOPIC, 3);
             OutboxRelayService relay = new OutboxRelayService(
                     outboxRepo, capturingPublisher, clk, List.of("consent-decision"),
                     false, 100L, 10, 5L, 100L, 500L, "test-relay")) {
            ConsentDecisionService pdp = new ConsentDecisionService(readModel, cache, auditSink, clk, 60, 900);

            UUID safeguardId = UUID.randomUUID();
            UUID grantId = UUID.randomUUID();
            String sgJson = """
                    {
                      "eventId": "%s",
                      "tenantId": "%s",
                      "safeguardId": "%s",
                      "version": 1,
                      "hubId": "%s",
                      "destinationCountry": "DE",
                      "mechanism": "SCC",
                      "status": "ACTIVE",
                      "boardNotificationRef": "KVKK-BN-2026-01",
                      "effectiveFrom": "2026-12-01T00:00:00Z",
                      "expiresAt": "2027-12-01T00:00:00Z",
                      "occurredAt": "2026-12-12T00:00:00Z"
                    }
                    """.formatted(UUID.randomUUID(), TENANT, safeguardId, HUB);

            String grantJson = """
                    {
                      "eventId": "%s",
                      "eventType": "RoamingGrantActive",
                      "tenantId": "%s",
                      "grantId": "%s",
                      "mandateId": "mnd-kafka01",
                      "version": 1,
                      "driverRef": "%s",
                      "hubId": "%s",
                      "purposeCode": "%s",
                      "purposes": ["%s"],
                      "dataCategories": ["TOKEN_UID", "EMAID_CONTRACT_REF"],
                      "status": "ACTIVE",
                      "safeguardId": "%s",
                      "emaid": "DE-EMP-K0001",
                      "spendCapMinor": 25000,
                      "receiptJws": "hdr.pay.sig",
                      "grantedAt": "2026-12-11T00:00:00Z",
                      "expiresAt": "2027-12-11T00:00:00Z",
                      "updatedAt": "2026-12-12T00:00:00Z"
                    }
                    """.formatted(UUID.randomUUID(), TENANT, grantId, DRIVER, HUB, PURPOSE, PURPOSE, safeguardId);

            MockConsumer<String, String> mc = mockConsumerForTopics();
            mc.schedulePollTask(() -> {
                mc.addRecord(new ConsumerRecord<>(TOPIC_SAFEGUARD, 0, 0L, TENANT + ":" + HUB, sgJson));
                mc.addRecord(new ConsumerRecord<>(TOPIC_GRANT, 0, 0L, TENANT + ":" + grantId, grantJson));
            });

            ConsentEventsKafkaConsumer consumer = new ConsentEventsKafkaConsumer(
                    store, om, TOPIC_GRANT, TOPIC_SAFEGUARD, 100L, () -> mc);
            int processed = consumer.pollOnce(mc);
            assertThat(processed).isEqualTo(2);
            assertThat(consumer.processedSafeguards()).isEqualTo(1);
            assertThat(consumer.processedGrants()).isEqualTo(1);
            assertThat(mc.committed(Set.of(
                    new TopicPartition(TOPIC_SAFEGUARD, 0), new TopicPartition(TOPIC_GRANT, 0))))
                    .isNotEmpty();

            DecisionResponse allow = pdp.evaluate(new ConsentDecisionService.EvaluateCommand(
                    TENANT, DRIVER, HUB, PURPOSE, Set.of("TOKEN_UID"), "corr-1", null));
            assertThat(allow.outcome()).isEqualTo(DecisionOutcome.ALLOW);
            assertThat(pdp.evaluate(new ConsentDecisionService.EvaluateCommand(
                    TENANT, DRIVER, HUB, PURPOSE, Set.of("TOKEN_UID"), "corr-2", null)).cacheHit()).isTrue();

            relay.flush(TENANT, 10);
            assertThat(publishedDecisions).hasSize(2);
            assertThat(publishedDecisions.getFirst().topic()).isEqualTo(DecisionLoggedEvent.TOPIC);

            // Out-of-order older version (revoked=false, version=1 vs 1 active -> ignored for active, revoke wins)
            // First test REVOKED v2 evicts cache and preserves GrantRecord metadata.
            String revokedJson = """
                    {
                      "tenantId": "%s",
                      "grantId": "%s",
                      "version": 2,
                      "driverRef": "%s",
                      "hubId": "%s",
                      "purposeCode": "%s",
                      "dataCategories": ["TOKEN_UID"],
                      "status": "REVOKED",
                      "safeguardId": "%s",
                      "revokedAt": "2026-12-12T00:01:00Z",
                      "updatedAt": "2026-12-12T00:01:00Z"
                    }
                    """.formatted(TENANT, grantId, DRIVER, HUB, PURPOSE, safeguardId);
            String staleV1Json = """
                    {
                      "tenantId": "%s",
                      "grantId": "%s",
                      "version": 1,
                      "driverRef": "%s",
                      "hubId": "%s",
                      "purposeCode": "%s",
                      "dataCategories": ["TOKEN_UID"],
                      "status": "ACTIVE",
                      "safeguardId": "%s",
                      "updatedAt": "2026-12-12T00:02:00Z"
                    }
                    """.formatted(TENANT, grantId, DRIVER, HUB, PURPOSE, safeguardId);

            mc.schedulePollTask(() -> {
                mc.addRecord(new ConsumerRecord<>(TOPIC_GRANT, 0, 1L, TENANT + ":" + grantId, revokedJson));
                mc.addRecord(new ConsumerRecord<>(TOPIC_GRANT, 0, 2L, TENANT + ":" + grantId, staleV1Json));
            });
            consumer.pollOnce(mc);

            DecisionResponse denied = pdp.evaluate(new ConsentDecisionService.EvaluateCommand(
                    TENANT, DRIVER, HUB, PURPOSE, Set.of("TOKEN_UID"), "corr-3", null));
            assertThat(denied.outcome()).isEqualTo(DecisionOutcome.DENY);
            assertThat(denied.reasonCode()).isEqualTo(DecisionReasonCode.GRANT_REVOKED);
            Optional<PostgresRedisConsentStore.GrantRecord> persisted = store.findGrant(grantId);
            assertThat(persisted).isPresent();
            assertThat(persisted.get().emaid()).isEqualTo("DE-EMP-K0001");
            assertThat(persisted.get().spendCapMinor()).isEqualTo(25000L);
            assertThat(persisted.get().receiptJws()).isEqualTo("hdr.pay.sig");
            assertThat(persisted.get().projection().status()).isEqualTo(GrantStatus.REVOKED);

            // Re-activate grant v3 and then suspend safeguard v2 -> cache evicts to SAFEGUARD_INVALID.
            String activeV3 = revokedJson.replace("\"version\": 2", "\"version\": 3")
                    .replace("\"status\": \"REVOKED\"", "\"status\": \"ACTIVE\"");
            String suspendedSg = sgJson.replace("\"version\": 1", "\"version\": 2")
                    .replace("\"status\": \"ACTIVE\"", "\"status\": \"SUSPENDED\"");
            mc.schedulePollTask(() -> mc.addRecord(
                    new ConsumerRecord<>(TOPIC_GRANT, 0, 3L, TENANT + ":" + grantId, activeV3)));
            consumer.pollOnce(mc);
            assertThat(pdp.evaluate(new ConsentDecisionService.EvaluateCommand(
                    TENANT, DRIVER, HUB, PURPOSE, Set.of("TOKEN_UID"), "corr-4", null)).outcome())
                    .isEqualTo(DecisionOutcome.ALLOW);

            mc.schedulePollTask(() -> mc.addRecord(
                    new ConsumerRecord<>(TOPIC_SAFEGUARD, 0, 1L, TENANT + ":" + HUB, suspendedSg)));
            consumer.pollOnce(mc);
            DecisionResponse sgDenied = pdp.evaluate(new ConsentDecisionService.EvaluateCommand(
                    TENANT, DRIVER, HUB, PURPOSE, Set.of("TOKEN_UID"), "corr-5", null));
            assertThat(sgDenied.outcome()).isEqualTo(DecisionOutcome.DENY);
            assertThat(sgDenied.reasonCode()).isEqualTo(DecisionReasonCode.SAFEGUARD_SUSPENDED);
        }
    }

    @Test
    void commitsPoisonPillsAndLeavesOffsetsUncommittedOnTransientFailure() {
        Clock clk = Clock.fixed(FIXED_NOW, ZoneOffset.UTC);
        BoundedDecisionCache cache = new BoundedDecisionCache(100, clk);
        ConsentReadModelStore readModel = new ConsentReadModelStore(cache);
        ObjectMapper om = new ObjectMapper();

        PostgresRedisConsentStore store = new PostgresRedisConsentStore(readModel, "", "", "", false, "");
        UUID existingGrant = UUID.randomUUID();
        readModel.upsertGrant(new GrantProjection(
                existingGrant, TENANT, 1L, DRIVER, HUB, Set.of(PURPOSE), Set.of("TOKEN_UID"),
                GrantStatus.ACTIVE, UUID.randomUUID(), FIXED_NOW, FIXED_NOW.plusSeconds(3600), null, FIXED_NOW));

        MockConsumer<String, String> poisonMc = mockConsumerForTopics();
        String crossTenant = """
                {
                  "tenantId": "other-tenant",
                  "grantId": "%s",
                  "version": 2,
                  "driverRef": "%s",
                  "hubId": "%s",
                  "purposeCode": "%s",
                  "dataCategories": ["TOKEN_UID"],
                  "status": "REVOKED"
                }
                """.formatted(existingGrant, DRIVER, HUB, PURPOSE);
        poisonMc.schedulePollTask(() -> {
            poisonMc.addRecord(new ConsumerRecord<>(TOPIC_GRANT, 0, 0L, "k1", "{bad-json"));
            poisonMc.addRecord(new ConsumerRecord<>(TOPIC_GRANT, 0, 1L, "k2", "{\"tenantId\":\"t\"}"));
            poisonMc.addRecord(new ConsumerRecord<>(TOPIC_GRANT, 0, 2L, "k3", crossTenant));
        });

        ConsentEventsKafkaConsumer poisonConsumer = new ConsentEventsKafkaConsumer(
                store, om, TOPIC_GRANT, TOPIC_SAFEGUARD, 100L, () -> poisonMc);
        assertThat(poisonConsumer.pollOnce(poisonMc)).isEqualTo(3);
        assertThat(poisonConsumer.poisonPillCount()).isEqualTo(3);
        assertThat(poisonConsumer.transientFailureCount()).isZero();
        assertThat(poisonMc.committed(Set.of(new TopicPartition(TOPIC_GRANT, 0))).get(
                new TopicPartition(TOPIC_GRANT, 0)).offset()).isEqualTo(3L);

        PostgresRedisConsentStore failingStore = new PostgresRedisConsentStore(readModel, "", "", "", false, "") {
            @Override
            public SafeguardProjection saveSafeguard(SafeguardProjection safeguard) {
                throw new IllegalStateException("PostgreSQL connection dropped");
            }
        };
        MockConsumer<String, String> errMc = mockConsumerForTopics();
        String validSg = """
                {
                  "tenantId": "%s",
                  "safeguardId": "%s",
                  "version": 1,
                  "hubId": "%s",
                  "destinationCountry": "DE",
                  "mechanism": "SCC",
                  "status": "ACTIVE"
                }
                """.formatted(TENANT, UUID.randomUUID(), HUB);
        errMc.schedulePollTask(() -> errMc.addRecord(
                new ConsumerRecord<>(TOPIC_SAFEGUARD, 0, 0L, TENANT + ":" + HUB, validSg)));

        ConsentEventsKafkaConsumer transientConsumer = new ConsentEventsKafkaConsumer(
                failingStore, om, TOPIC_GRANT, TOPIC_SAFEGUARD, 100L, () -> errMc);
        assertThat(transientConsumer.pollOnce(errMc)).isEqualTo(1);
        assertThat(transientConsumer.transientFailureCount()).isEqualTo(1);
        assertThat(errMc.committed(Set.of(new TopicPartition(TOPIC_SAFEGUARD, 0)))).isEmpty();
    }
}
