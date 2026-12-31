package com.evpnc.consent.decision.config;

import com.evpnc.consent.decision.audit.AsyncDecisionAuditSink;
import com.evpnc.consent.decision.audit.ImmutableRevocationAuditLedger;
import com.evpnc.consent.decision.audit.PostgresRevocationAuditStore;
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
import com.evpnc.consent.decision.projection.ConsentReadModelStore;
import com.evpnc.consent.decision.service.ConsentDecisionService;
import com.evpnc.consent.decision.service.PncConsentRevocationService;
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

    @Bean(destroyMethod = "close")
    public ImmutableRevocationAuditLedger immutableRevocationAuditLedger(
            @Value("${evpnc.audit.database-url:}") String auditUrl,
            @Value("${evpnc.audit.database-user:}") String auditUser,
            @Value("${evpnc.audit.database-password:}") String auditPass,
            @Value("${evpnc.audit.schema-init-enabled:true}") boolean schemaInitEnabled,
            @Value("${evpnc.storage.database-url:}") String storageUrl,
            @Value("${evpnc.storage.database-user:}") String storageUser,
            @Value("${evpnc.storage.database-password:}") String storagePass,
            @Value("${evpnc.storage.database-required:false}") boolean required,
            @Value("${evpnc.app.env-profile:local}") String envProfile) {
        String normAuditUrl = auditUrl == null ? "" : auditUrl.trim();
        String normAuditUser = auditUser == null ? "" : auditUser.trim();
        String normStorageUrl = storageUrl == null ? "" : storageUrl.trim();
        String normStorageUser = storageUser == null ? "" : storageUser.trim();
        boolean production = "production".equalsIgnoreCase(envProfile == null ? "" : envProfile.trim());

        String effectiveUrl = normAuditUrl.isEmpty() ? normStorageUrl : normAuditUrl;
        boolean useDedicatedCredentials = !normAuditUrl.isEmpty() || !normAuditUser.isEmpty();
        String effectiveUser = useDedicatedCredentials ? normAuditUser : normStorageUser;
        String effectivePass = useDedicatedCredentials
                ? (auditPass == null ? "" : auditPass)
                : (storagePass == null ? "" : storagePass);

        if (effectiveUrl.isEmpty()) {
            if (required || production) {
                throw new IllegalStateException("REVOCATION_AUDIT_DATABASE_URL or DATABASE_URL required");
            }
            return new ImmutableRevocationAuditLedger();
        }
        if (production) {
            boolean sameEndpoint = stripJdbcQuery(effectiveUrl).equalsIgnoreCase(stripJdbcQuery(normStorageUrl));
            boolean sameRole = effectiveUser.isEmpty() || effectiveUser.equalsIgnoreCase(normStorageUser);
            if (sameEndpoint && sameRole) {
                throw new IllegalStateException("Dedicated append-only REVOCATION_AUDIT_DATABASE_URL or distinct "
                        + "REVOCATION_AUDIT_DATABASE_USER is required when ENV_PROFILE=production");
            }
        }
        PostgresRevocationAuditStore store = new PostgresRevocationAuditStore(
                effectiveUrl, effectiveUser, effectivePass);
        if (schemaInitEnabled) {
            store.initializeSchema();
        }
        return new ImmutableRevocationAuditLedger(store);
    }

    private static String stripJdbcQuery(String url) {
        int queryIdx = url.indexOf('?');
        return queryIdx >= 0 ? url.substring(0, queryIdx) : url;
    }

    @Bean
    public PncConsentRevocationService pncConsentRevocationService(
            PostgresRedisConsentStore consentStore,
            ImmutableRevocationAuditLedger auditLedger,
            Clock decisionClock,
            @Value("${evpnc.decision.revocation.idempotency.max-entries:10000}") int maxEntries,
            @Value("${evpnc.decision.revocation.idempotency.ttl-seconds:3600}") long ttlSeconds,
            ObjectProvider<MeterRegistry> meterRegistryProvider,
            ObjectProvider<ObjectMapper> mapperProvider) {
        return new PncConsentRevocationService(
                consentStore,
                auditLedger,
                decisionClock,
                maxEntries,
                ttlSeconds,
                meterRegistryProvider.getIfAvailable(SimpleMeterRegistry::new),
                mapperProvider.getIfAvailable(ObjectMapper::new));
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
}
