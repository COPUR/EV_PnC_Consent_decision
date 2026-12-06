package com.evpnc.consent.decision.config;

import com.evpnc.consent.decision.audit.AsyncDecisionAuditSink;
import com.evpnc.consent.decision.cache.BoundedDecisionCache;
import com.evpnc.consent.decision.persistence.PostgresRedisConsentStore;
import com.evpnc.consent.decision.projection.ConsentReadModelStore;
import com.evpnc.consent.decision.service.ConsentDecisionService;
import java.time.Clock;
import java.util.Optional;
import org.springframework.beans.factory.ObjectProvider;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;

/**
 * Spring configuration wiring the fail-closed PDP, bounded TTL/LRU cache, and async audit sink.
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

    @Bean(destroyMethod = "close")
    public AsyncDecisionAuditSink asyncDecisionAuditSink(
            @Value("${evpnc.decision.audit.max-buffered-events:10000}") int maxBufferedEvents) {
        return new AsyncDecisionAuditSink(maxBufferedEvents);
    }

    @Bean
    public ConsentDecisionService consentDecisionService(
            ConsentReadModelStore readModelStore,
            BoundedDecisionCache cache,
            AsyncDecisionAuditSink auditSink,
            Clock decisionClock,
            ObjectProvider<PostgresRedisConsentStore> consentStoreProvider,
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
                markerLookup);
    }
}
