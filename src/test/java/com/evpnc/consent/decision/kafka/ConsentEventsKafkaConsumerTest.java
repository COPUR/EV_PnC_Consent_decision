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
import com.evpnc.consent.decision.model.SafeguardStatus;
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
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicInteger;
import org.apache.kafka.clients.consumer.ConsumerConfig;
import org.apache.kafka.clients.consumer.ConsumerRecord;
import org.apache.kafka.clients.consumer.MockConsumer;
import org.apache.kafka.clients.consumer.OffsetResetStrategy;
import org.apache.kafka.common.KafkaException;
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
    void consumesGrantAndSafeguardEventsHandlesOutOfOrderAndSameVersionTiesAndLogsDecision() {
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
            assertThat(consumer.pollOnce(mc)).isEqualTo(2);
            assertThat(consumer.processedSafeguards()).isEqualTo(1);
            assertThat(consumer.processedGrants()).isEqualTo(1);

            // Same-version v1 tie: REVOKED beats ACTIVE, and subsequent v1 ACTIVE loses to REVOKED.
            String revokedV1Json = """
                    {
                      "tenantId": "%s",
                      "grantId": "%s",
                      "version": 1,
                      "driverRef": "%s",
                      "hubId": "%s",
                      "purposeCode": "%s",
                      "dataCategories": ["TOKEN_UID"],
                      "status": "REVOKED",
                      "safeguardId": "%s",
                      "revokedAt": "2026-12-12T00:00:30Z",
                      "updatedAt": "2026-12-12T00:00:30Z"
                    }
                    """.formatted(TENANT, grantId, DRIVER, HUB, PURPOSE, safeguardId);
            mc.schedulePollTask(() -> mc.addRecord(
                    new ConsumerRecord<>(TOPIC_GRANT, 0, 1L, TENANT + ":" + grantId, revokedV1Json)));
            consumer.pollOnce(mc);
            assertThat(pdp.evaluate(new ConsentDecisionService.EvaluateCommand(
                    TENANT, DRIVER, HUB, PURPOSE, Set.of("TOKEN_UID"), "corr-tie", null)).reasonCode())
                    .isEqualTo(DecisionReasonCode.GRANT_REVOKED);

            // Upgrade to v2 ACTIVE to test ALLOW + cache hit + decision-logged outbox binding.
            String activeV2Json = grantJson.replace("\"version\": 1", "\"version\": 2");
            mc.schedulePollTask(() -> mc.addRecord(
                    new ConsumerRecord<>(TOPIC_GRANT, 0, 2L, TENANT + ":" + grantId, activeV2Json)));
            consumer.pollOnce(mc);

            DecisionResponse allow = pdp.evaluate(new ConsentDecisionService.EvaluateCommand(
                    TENANT, DRIVER, HUB, PURPOSE, Set.of("TOKEN_UID"), "corr-1", null));
            assertThat(allow.outcome()).isEqualTo(DecisionOutcome.ALLOW);
            assertThat(pdp.evaluate(new ConsentDecisionService.EvaluateCommand(
                    TENANT, DRIVER, HUB, PURPOSE, Set.of("TOKEN_UID"), "corr-2", null)).cacheHit()).isTrue();

            relay.flush(TENANT, 10);
            assertThat(publishedDecisions).hasSize(3);
            assertThat(publishedDecisions.getFirst().topic()).isEqualTo(DecisionLoggedEvent.TOPIC);

            // Revoke v3 then replay stale v1 carrying DIFFERENT metadata -> v3 metadata must remain intact.
            String revokedV3Json = revokedV1Json.replace("\"version\": 1", "\"version\": 3");
            String staleV1WithConflictingMeta = """
                    {
                      "tenantId": "%s",
                      "grantId": "%s",
                      "mandateId": "mnd-stale",
                      "version": 1,
                      "driverRef": "%s",
                      "hubId": "%s",
                      "purposeCode": "%s",
                      "dataCategories": ["TOKEN_UID"],
                      "status": "ACTIVE",
                      "emaid": "STALE-EMAID-999",
                      "spendCapMinor": 1,
                      "receiptJws": "stale.header.sig",
                      "safeguardId": "%s",
                      "updatedAt": "2026-12-12T00:02:00Z"
                    }
                    """.formatted(TENANT, grantId, DRIVER, HUB, PURPOSE, safeguardId);

            mc.schedulePollTask(() -> {
                mc.addRecord(new ConsumerRecord<>(TOPIC_GRANT, 0, 3L, TENANT + ":" + grantId, revokedV3Json));
                mc.addRecord(new ConsumerRecord<>(TOPIC_GRANT, 0, 4L, TENANT + ":" + grantId,
                        staleV1WithConflictingMeta));
            });
            consumer.pollOnce(mc);

            DecisionResponse denied = pdp.evaluate(new ConsentDecisionService.EvaluateCommand(
                    TENANT, DRIVER, HUB, PURPOSE, Set.of("TOKEN_UID"), "corr-3", null));
            assertThat(denied.outcome()).isEqualTo(DecisionOutcome.DENY);
            assertThat(denied.reasonCode()).isEqualTo(DecisionReasonCode.GRANT_REVOKED);
            Optional<PostgresRedisConsentStore.GrantRecord> persisted = store.findGrant(grantId);
            assertThat(persisted).isPresent();
            assertThat(persisted.get().mandateId()).isEqualTo("mnd-kafka01");
            assertThat(persisted.get().emaid()).isEqualTo("DE-EMP-K0001");
            assertThat(persisted.get().spendCapMinor()).isEqualTo(25000L);
            assertThat(persisted.get().receiptJws()).isEqualTo("hdr.pay.sig");
            assertThat(persisted.get().projection().status()).isEqualTo(GrantStatus.REVOKED);

            // Re-activate grant v4 and test safeguard v1 same-version SUSPENDED tie + active replay blocked.
            String activeV4 = revokedV3Json.replace("\"version\": 3", "\"version\": 4")
                    .replace("\"status\": \"REVOKED\"", "\"status\": \"ACTIVE\"");
            String suspendedSgV1 = sgJson.replace("\"status\": \"ACTIVE\"", "\"status\": \"SUSPENDED\"");
            mc.schedulePollTask(() -> mc.addRecord(
                    new ConsumerRecord<>(TOPIC_GRANT, 0, 5L, TENANT + ":" + grantId, activeV4)));
            consumer.pollOnce(mc);
            assertThat(pdp.evaluate(new ConsentDecisionService.EvaluateCommand(
                    TENANT, DRIVER, HUB, PURPOSE, Set.of("TOKEN_UID"), "corr-4", null)).outcome())
                    .isEqualTo(DecisionOutcome.ALLOW);

            mc.schedulePollTask(() -> {
                mc.addRecord(new ConsumerRecord<>(TOPIC_SAFEGUARD, 0, 1L, TENANT + ":" + HUB, suspendedSgV1));
                mc.addRecord(new ConsumerRecord<>(TOPIC_SAFEGUARD, 0, 2L, TENANT + ":" + HUB, sgJson));
            });
            consumer.pollOnce(mc);
            DecisionResponse sgDenied = pdp.evaluate(new ConsentDecisionService.EvaluateCommand(
                    TENANT, DRIVER, HUB, PURPOSE, Set.of("TOKEN_UID"), "corr-5", null));
            assertThat(sgDenied.outcome()).isEqualTo(DecisionOutcome.DENY);
            assertThat(sgDenied.reasonCode()).isEqualTo(DecisionReasonCode.SAFEGUARD_SUSPENDED);
        }
    }

    @Test
    void commitsPoisonPillsAndRewindsAndRetriesOnTransientFailure() {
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
        String badTimestamp = """
                {
                  "tenantId": "%s",
                  "safeguardId": "%s",
                  "version": 1,
                  "hubId": "%s",
                  "destinationCountry": "DE",
                  "mechanism": "SCC",
                  "status": "ACTIVE",
                  "updatedAt": "not-an-iso-instant"
                }
                """.formatted(TENANT, UUID.randomUUID(), HUB);
        poisonMc.schedulePollTask(() -> {
            poisonMc.addRecord(new ConsumerRecord<>(TOPIC_GRANT, 0, 0L, "k1", "{bad-json"));
            poisonMc.addRecord(new ConsumerRecord<>(TOPIC_GRANT, 0, 1L, "k2", "{\"tenantId\":\"t\"}"));
            poisonMc.addRecord(new ConsumerRecord<>(TOPIC_GRANT, 0, 2L, "k3", crossTenant));
            poisonMc.addRecord(new ConsumerRecord<>(TOPIC_SAFEGUARD, 0, 0L, "k4", badTimestamp));
        });

        ConsentEventsKafkaConsumer poisonConsumer = new ConsentEventsKafkaConsumer(
                store, om, TOPIC_GRANT, TOPIC_SAFEGUARD, 100L, () -> poisonMc);
        assertThat(poisonConsumer.pollOnce(poisonMc)).isEqualTo(4);
        assertThat(poisonConsumer.poisonPillCount()).isEqualTo(4);
        assertThat(poisonConsumer.transientFailureCount()).isZero();
        assertThat(poisonMc.committed(Set.of(
                new TopicPartition(TOPIC_GRANT, 0), new TopicPartition(TOPIC_SAFEGUARD, 0))))
                .containsEntry(new TopicPartition(TOPIC_GRANT, 0),
                        new org.apache.kafka.clients.consumer.OffsetAndMetadata(3L))
                .containsEntry(new TopicPartition(TOPIC_SAFEGUARD, 0),
                        new org.apache.kafka.clients.consumer.OffsetAndMetadata(1L));

        AtomicBoolean failGrantSecondRecord = new AtomicBoolean(true);
        UUID g1 = UUID.randomUUID();
        UUID g2 = UUID.randomUUID();
        UUID g3 = UUID.randomUUID();
        PostgresRedisConsentStore flakyStore = new PostgresRedisConsentStore(readModel, "", "", "", false, "") {
            @Override
            public GrantRecord saveGrant(GrantRecord record) {
                if (failGrantSecondRecord.get() && g2.equals(record.projection().grantId())) {
                    throw new IllegalStateException("PostgreSQL connection dropped");
                }
                return super.saveGrant(record);
            }
        };

        MockConsumer<String, String> errMc = mockConsumerForTopics();
        String grant1 = """
                {"tenantId":"%s","grantId":"%s","version":1,"driverRef":"%s","hubId":"%s",
                 "purposeCode":"%s","dataCategories":["TOKEN_UID"],"status":"ACTIVE"}
                """.formatted(TENANT, g1, DRIVER, HUB, PURPOSE);
        String grant2 = grant1.replace(g1.toString(), g2.toString());
        String grant3 = grant1.replace(g1.toString(), g3.toString());

        errMc.schedulePollTask(() -> {
            errMc.addRecord(new ConsumerRecord<>(TOPIC_GRANT, 0, 0L, "g1", grant1));
            errMc.addRecord(new ConsumerRecord<>(TOPIC_GRANT, 0, 1L, "g2", grant2));
            errMc.addRecord(new ConsumerRecord<>(TOPIC_GRANT, 0, 2L, "g3", grant3));
        });

        TopicPartition grantTp = new TopicPartition(TOPIC_GRANT, 0);
        ConsentEventsKafkaConsumer retryingConsumer = new ConsentEventsKafkaConsumer(
                flakyStore, om, TOPIC_GRANT, TOPIC_SAFEGUARD, 100L, () -> errMc);
        retryingConsumer.pollOnce(errMc);
        assertThat(retryingConsumer.transientFailureCount()).isEqualTo(1);
        assertThat(retryingConsumer.processedGrants()).isEqualTo(1);
        assertThat(errMc.committed(Set.of(grantTp)))
                .containsEntry(grantTp, new org.apache.kafka.clients.consumer.OffsetAndMetadata(1L));
        assertThat(errMc.position(grantTp)).isEqualTo(1L);

        // Recovery: next poll redelivers grant offsets 1 and 2 and commits offset 3.
        failGrantSecondRecord.set(false);
        errMc.schedulePollTask(() -> {
            errMc.addRecord(new ConsumerRecord<>(TOPIC_GRANT, 0, 1L, "g2", grant2));
            errMc.addRecord(new ConsumerRecord<>(TOPIC_GRANT, 0, 2L, "g3", grant3));
        });
        retryingConsumer.pollOnce(errMc);
        assertThat(retryingConsumer.processedGrants()).isEqualTo(3);
        assertThat(errMc.committed(Set.of(grantTp)))
                .containsEntry(grantTp, new org.apache.kafka.clients.consumer.OffsetAndMetadata(3L));
    }

    @Test
    void startRecoversFromStartupErrorProcessesEventsAndCloseWakesCleanly() throws Exception {
        Clock clk = Clock.fixed(FIXED_NOW, ZoneOffset.UTC);
        BoundedDecisionCache cache = new BoundedDecisionCache(100, clk);
        ConsentReadModelStore readModel = new ConsentReadModelStore(cache);
        PostgresRedisConsentStore store = new PostgresRedisConsentStore(readModel, "", "", "", false, "");

        AtomicInteger attempts = new AtomicInteger();
        CountDownLatch safeguardApplied = new CountDownLatch(1);
        UUID sgId = UUID.randomUUID();
        String sgJson = """
                {"tenantId":"%s","safeguardId":"%s","version":1,"hubId":"%s",
                 "destinationCountry":"DE","mechanism":"SCC","status":"ACTIVE"}
                """.formatted(TENANT, sgId, HUB);

        ConsentEventsKafkaConsumer lifecycleConsumer = new ConsentEventsKafkaConsumer(
                store, new ObjectMapper(), TOPIC_GRANT, TOPIC_SAFEGUARD, 50L, () -> {
                    if (attempts.getAndIncrement() == 0) {
                        throw new KafkaException("broker starting up");
                    }
                    MockConsumer<String, String> mc = new MockConsumer<>(OffsetResetStrategy.EARLIEST);
                    mc.schedulePollTask(() -> {
                        TopicPartition sgTp = new TopicPartition(TOPIC_SAFEGUARD, 0);
                        mc.rebalance(List.of(sgTp));
                        mc.updateBeginningOffsets(Map.of(sgTp, 0L));
                        mc.addRecord(new ConsumerRecord<>(TOPIC_SAFEGUARD, 0, 0L, "sg", sgJson));
                    });
                    mc.schedulePollTask(safeguardApplied::countDown);
                    return mc;
                });

        lifecycleConsumer.start();
        assertThat(lifecycleConsumer.isRunning()).isTrue();
        assertThat(safeguardApplied.await(5, TimeUnit.SECONDS)).isTrue();
        assertThat(lifecycleConsumer.transientFailureCount()).isGreaterThanOrEqualTo(1);
        assertThat(lifecycleConsumer.processedSafeguards()).isEqualTo(1);
        Optional<SafeguardProjection> sg = readModel.findSafeguard(TENANT, HUB, sgId);
        assertThat(sg).isPresent();
        assertThat(sg.get().status()).isEqualTo(SafeguardStatus.ACTIVE);

        lifecycleConsumer.close();
        assertThat(lifecycleConsumer.isRunning()).isFalse();
    }
}
