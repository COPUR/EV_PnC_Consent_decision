package com.evpnc.consent.decision.config;

import com.evpnc.consent.decision.audit.AsyncDecisionAuditSink;
import com.evpnc.consent.decision.cache.BoundedDecisionCache;
import com.evpnc.consent.decision.cache.RedisL2DecisionCache;
import com.evpnc.consent.decision.kafka.ConsentEventsKafkaConsumer;
import com.evpnc.consent.decision.model.DecisionLoggedEvent;
import com.evpnc.consent.decision.outbox.InMemoryOutboxRepository;
import com.evpnc.consent.decision.outbox.KafkaOutboxPublisher;
import com.evpnc.consent.decision.outbox.OutboxPublisher;
import com.evpnc.consent.decision.outbox.OutboxRelayService;
import com.evpnc.consent.decision.outbox.OutboxRepository;
import com.evpnc.consent.decision.outbox.PostgresOutboxRepository;
import com.evpnc.consent.decision.persistence.PostgresRedisConsentStore;
import com.evpnc.consent.decision.pilot.InMemoryPilotComprehensionRepository;
import com.evpnc.consent.decision.pilot.PilotComprehensionConfig;
import com.evpnc.consent.decision.pilot.PilotComprehensionRepository;
import com.evpnc.consent.decision.pilot.PilotComprehensionService;
import com.evpnc.consent.decision.pilot.PostgresPilotComprehensionRepository;
import com.evpnc.consent.decision.projection.ConsentReadModelStore;
import com.evpnc.consent.decision.service.ConsentDecisionService;
import com.evpnc.consent.decision.shared.CommandIdempotencyCache;
import io.micrometer.core.instrument.MeterRegistry;
import io.micrometer.core.instrument.simple.SimpleMeterRegistry;
import java.time.Clock;
import java.util.Arrays;
import java.util.List;
import java.util.Optional;
import org.springframework.beans.factory.ObjectProvider;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import tools.jackson.databind.ObjectMapper;

/**
 * Spring configuration wiring the fail-closed PDP, cache, transactional outbox, and relay.
 */
@Configuration
public class DecisionConfiguration {

    @Bean
    public Clock decisionClock() {
        return Clock.systemUTC();
    }

    @Bean
    public BoundedDecisionCache boundedDecisionCache(
            @Value("${evpnc.decision.cache.max-entries:10000}") int maxEntries,
            Clock decisionClock) {
        return new BoundedDecisionCache(maxEntries, decisionClock);
    }

    @Bean
    public ConsentReadModelStore consentReadModelStore(BoundedDecisionCache cache) {
        return new ConsentReadModelStore(cache);
    }

    @Bean(destroyMethod = "close") public OutboxRepository outboxRepository(
            @Value("${evpnc.storage.database-url:}") String url,
            @Value("${evpnc.storage.database-user:}") String user,
            @Value("${evpnc.storage.database-password:}") String pass,
            @Value("${evpnc.storage.database-required:false}") boolean required) {
        if (url == null || url.isBlank()) {
            if (required) { throw new IllegalStateException("DATABASE_URL required"); }
            return new InMemoryOutboxRepository();
        }
        PostgresOutboxRepository repo = new PostgresOutboxRepository(url, user, pass);
        repo.initializeSchema();
        return repo;
    }

    @Bean(destroyMethod = "close") public AsyncDecisionAuditSink asyncDecisionAuditSink(
            @Value("${evpnc.decision.audit.max-buffered-events:10000}") int maxBuffered,
            @Value("${evpnc.decision.audit.sync-outbox:false}") boolean syncOutbox,
            @Value("${evpnc.kafka.topics.decision-logged:" + DecisionLoggedEvent.TOPIC + "}") String topic,
            @Value("${evpnc.outbox.max-attempts:0}") int maxAttempts,
            OutboxRepository repo, ObjectProvider<ObjectMapper> mapper) {
        return new AsyncDecisionAuditSink(maxBuffered, repo,
                mapper.getIfAvailable(ObjectMapper::new), syncOutbox, topic, maxAttempts);
    }

    @Bean(destroyMethod = "close") public OutboxPublisher outboxPublisher(
            @Value("${evpnc.kafka.bootstrap-servers:}") String bootstrap,
            @Value("${evpnc.kafka.client-id:con-decision-outbox}") String clientId,
            @Value("${evpnc.kafka.max-block-ms:800}") int mb, @Value("${evpnc.kafka.request-timeout-ms:700}") int rt,
            @Value("${evpnc.kafka.delivery-timeout-ms:1000}") int dt,
            @Value("${evpnc.kafka.socket-setup-timeout-ms:700}") int st, ObjectProvider<ObjectMapper> mapper) {
        return new KafkaOutboxPublisher(bootstrap, clientId, mb, rt, dt, st,
                mapper.getIfAvailable(ObjectMapper::new));
    }

    @Bean(destroyMethod = "close") public OutboxRelayService outboxRelayService(
            OutboxRepository repo, OutboxPublisher publisher, Clock clock,
            @Value("${evpnc.outbox.relay-producers:consent-decision}") String producersCsv,
            @Value("${evpnc.outbox.relay-enabled:false}") boolean relayEnabled,
            @Value("${evpnc.outbox.poll-interval-ms:500}") long pollMs,
            @Value("${evpnc.outbox.batch-size:20}") int batchSize,
            @Value("${evpnc.outbox.lease-seconds:10}") long leaseSec,
            @Value("${evpnc.outbox.retry-delay-ms:500}") long retryMs,
            @Value("${evpnc.outbox.max-retry-delay-ms:5000}") long maxRetryMs) {
        List<String> p = Arrays.stream(producersCsv.split(",")).map(String::trim).filter(s -> !s.isEmpty()).toList();
        return new OutboxRelayService(repo, publisher, clock,
                p.isEmpty() ? List.of(OutboxRepository.PRODUCER_DECISION) : p,
                relayEnabled, pollMs, batchSize, leaseSec, retryMs, maxRetryMs, null);
    }

    @Bean
    public CommandIdempotencyCache commandIdempotencyCache(
            @Value("${evpnc.decision.idempotency.enabled:true}") boolean enabled,
            @Value("${evpnc.decision.idempotency.max-entries:10000}") int maxEntries,
            @Value("${evpnc.decision.idempotency.ttl-seconds:3600}") long ttlSeconds,
            Clock decisionClock,
            ObjectProvider<MeterRegistry> meterRegistryProvider,
            ObjectProvider<PostgresRedisConsentStore> consentStoreProvider,
            ObjectProvider<ObjectMapper> mapperProvider) {
        return new CommandIdempotencyCache(
                enabled,
                maxEntries,
                ttlSeconds,
                decisionClock,
                meterRegistryProvider.getIfAvailable(SimpleMeterRegistry::new),
                consentStoreProvider.getIfAvailable(),
                mapperProvider.getIfAvailable(ObjectMapper::new));
    }

    @Bean
    public DecisionSloConfig decisionSloConfig(
            @Value("${evpnc.decision.cache.enabled:true}") boolean cacheEnabled,
            @Value("${evpnc.decision.slo.p95-budget-ms:50}") double p95BudgetMs,
            @Value("${evpnc.decision.slo.min-throughput-rps:1000}") int minThroughputRps) {
        return new DecisionSloConfig(cacheEnabled, p95BudgetMs, minThroughputRps);
    }

    @Bean
    public ConsentDecisionService consentDecisionService(
            ConsentReadModelStore readModelStore,
            BoundedDecisionCache cache,
            AsyncDecisionAuditSink auditSink,
            Clock decisionClock,
            ObjectProvider<PostgresRedisConsentStore> consentStoreProvider,
            ObjectProvider<MeterRegistry> meterRegistryProvider,
            DecisionSloConfig sloConfig,
            @Value("${evpnc.decision.cache.default-ttl-seconds:60}") int defaultTtlSeconds,
            @Value("${evpnc.decision.cache.max-ttl-seconds:900}") int maxTtlSeconds) {
        PostgresRedisConsentStore store = consentStoreProvider.getIfAvailable();
        ConsentDecisionService.RevocationMarkerLookup markerLookup = store == null
                ? (t, d, p) -> Optional.empty()
                : (t, d, p) -> store.findRedisRevocationMarker(t, d, p)
                        .map(m -> new ConsentDecisionService.RevocationMarker(
                                m.grantId(), m.version(), m.revokedAt()));
        return new ConsentDecisionService(
                readModelStore,
                cache,
                auditSink,
                decisionClock,
                defaultTtlSeconds,
                maxTtlSeconds,
                markerLookup,
                sloConfig.cacheEnabled(),
                meterRegistryProvider.getIfAvailable(SimpleMeterRegistry::new));
    }

    @Bean(initMethod = "start", destroyMethod = "close")
    public ConsentEventsKafkaConsumer consentEventsKafkaConsumer(
            PostgresRedisConsentStore consentStore,
            ObjectProvider<ObjectMapper> mapper,
            @Value("${evpnc.kafka.bootstrap-servers:}") String bootstrapServers,
            @Value("${evpnc.kafka.consumer.group-id:con-decision-projections}") String groupId,
            @Value("${evpnc.kafka.topics.grant-changed:ev.consent.grant-changed.v1}") String grantChangedTopic,
            @Value("${evpnc.kafka.topics.safeguard-changed:ev.consent.safeguard-changed.v1}")
            String safeguardChangedTopic,
            @Value("${evpnc.kafka.consumer.poll-timeout-ms:250}") long pollTimeoutMs,
            @Value("${evpnc.kafka.consumer.auto-offset-reset:earliest}") String autoOffsetReset,
            @Value("${evpnc.kafka.consumer.enabled:false}") boolean enabled) {
        return new ConsentEventsKafkaConsumer(
                consentStore,
                mapper.getIfAvailable(ObjectMapper::new),
                bootstrapServers,
                groupId,
                grantChangedTopic,
                safeguardChangedTopic,
                pollTimeoutMs,
                autoOffsetReset,
                enabled);
    }

    @Bean(initMethod = "start", destroyMethod = "close")
    public RedisL2DecisionCache redisL2DecisionCache(
            BoundedDecisionCache cache,
            ObjectProvider<ObjectMapper> mapper,
            Clock decisionClock,
            @Value("${evpnc.storage.redis-url:}") String redisUrl,
            @Value("${evpnc.decision.cache.l2.invalidation-channel:con:pdp:inv:v1}") String invalidationChannel,
            @Value("${evpnc.decision.cache.l2.timeout-ms:250}") int timeoutMs,
            @Value("${evpnc.decision.cache.max-ttl-seconds:900}") int maxTtlSeconds,
            @Value("${evpnc.decision.cache.l2.enabled:false}") boolean enabled) {
        RedisL2DecisionCache l2 = new RedisL2DecisionCache(
                cache,
                mapper.getIfAvailable(ObjectMapper::new),
                redisUrl,
                invalidationChannel,
                timeoutMs,
                maxTtlSeconds,
                enabled,
                decisionClock);
        cache.attachL2(l2);
        return l2;
    }

    @Bean
    public PilotComprehensionConfig pilotComprehensionConfig(
            @Value("${evpnc.pilot.comprehension.min-drivers:20}") int minDrivers,
            @Value("${evpnc.pilot.comprehension.min-accuracy-percent:80.0}") double minAccuracyPercent,
            @Value("${evpnc.pilot.comprehension.max-stored-runs:1000}") int maxStoredRuns) {
        return new PilotComprehensionConfig(minDrivers, minAccuracyPercent, maxStoredRuns);
    }

    @Bean(destroyMethod = "close")
    public PilotComprehensionRepository pilotComprehensionRepository(
            PilotComprehensionConfig config,
            @Value("${evpnc.storage.database-url:}") String url,
            @Value("${evpnc.storage.database-user:}") String user,
            @Value("${evpnc.storage.database-password:}") String pass,
            @Value("${evpnc.storage.database-required:false}") boolean required,
            @Value("${evpnc.app.env-profile:local}") String envProfile) {
        if (url == null || url.isBlank()) {
            boolean prodProfile = envProfile != null
                    && ("production".equalsIgnoreCase(envProfile.trim())
                            || "prod".equalsIgnoreCase(envProfile.trim()));
            if (required || prodProfile) {
                throw new IllegalStateException(
                        "DATABASE_URL is required for durable T-RC-16 pilot comprehension storage");
            }
            return new InMemoryPilotComprehensionRepository(config.maxStoredRuns());
        }
        PostgresPilotComprehensionRepository repo =
                createPostgresPilotComprehensionRepository(url, user, pass);
        repo.initializeSchema();
        return repo;
    }

    protected PostgresPilotComprehensionRepository createPostgresPilotComprehensionRepository(
            String url, String user, String pass) {
        return new PostgresPilotComprehensionRepository(url, user, pass);
    }

    @Bean
    public PilotComprehensionService pilotComprehensionService(
            PilotComprehensionConfig config,
            PilotComprehensionRepository repository,
            Clock decisionClock,
            ObjectProvider<MeterRegistry> meterRegistryProvider) {
        return new PilotComprehensionService(
                config,
                repository,
                decisionClock,
                meterRegistryProvider.getIfAvailable(SimpleMeterRegistry::new));
    }
}
