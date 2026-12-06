package com.evpnc.consent.decision.audit;

import com.evpnc.consent.decision.model.DecisionLoggedEvent;
import com.evpnc.consent.decision.outbox.DeterministicEventId;
import com.evpnc.consent.decision.outbox.OutboxEvent;
import com.evpnc.consent.decision.outbox.OutboxRepository;
import jakarta.annotation.PreDestroy;
import java.time.Duration;
import java.time.Instant;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.concurrent.ConcurrentLinkedDeque;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.RejectedExecutionException;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.TimeoutException;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicLong;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Autowired;
import tools.jackson.databind.ObjectMapper;

/** Ordered FIFO async audit sink persisting {@code ev.consent.decision-logged.v1} events to outbox. */
public class AsyncDecisionAuditSink implements DecisionAuditSink, AutoCloseable {
    private static final Logger log = LoggerFactory.getLogger(AsyncDecisionAuditSink.class);
    private final int maxBufferedEvents, maxAttempts;
    private final OutboxRepository outboxRepository;
    private final ObjectMapper objectMapper;
    private final boolean syncOutbox;
    private final String decisionLoggedTopic;
    private final ExecutorService executor;
    private final ConcurrentLinkedDeque<DecisionLoggedEvent> buffer = new ConcurrentLinkedDeque<>();
    private final AtomicInteger bufferedCount = new AtomicInteger();
    private final AtomicLong publishedCount = new AtomicLong();
    private final AtomicBoolean closed = new AtomicBoolean(false);

    public AsyncDecisionAuditSink(int maxBufferedEvents) {
        this(maxBufferedEvents, null, new ObjectMapper(), false, DecisionLoggedEvent.TOPIC, 0);
    }

    @Autowired public AsyncDecisionAuditSink(
            int maxBufferedEvents, OutboxRepository outboxRepository, ObjectMapper objectMapper,
            boolean syncOutbox, String decisionLoggedTopic, int maxAttempts) {
        if (maxBufferedEvents < 1) { throw new IllegalArgumentException("maxBufferedEvents must be >= 1"); }
        this.maxBufferedEvents = maxBufferedEvents; this.outboxRepository = outboxRepository;
        this.objectMapper = objectMapper != null ? objectMapper : new ObjectMapper();
        this.syncOutbox = syncOutbox;
        this.decisionLoggedTopic = (decisionLoggedTopic == null || decisionLoggedTopic.isBlank())
                ? DecisionLoggedEvent.TOPIC : decisionLoggedTopic.trim();
        this.maxAttempts = Math.max(0, maxAttempts);
        this.executor = Executors.newSingleThreadExecutor(
                Thread.ofVirtual().name("decision-audit-outbox-", 0).factory());
    }

    @Override public void publishAsync(DecisionLoggedEvent event) {
        Objects.requireNonNull(event, "event must not be null");
        if (closed.get()) { log.warn("Audit sink closed; skipping eventId={}", event.eventId()); return; }
        if (syncOutbox && outboxRepository != null) { persistToOutbox(event); }
        try { executor.execute(() -> record(event, !syncOutbox)); }
        catch (RejectedExecutionException ex) { log.warn("Audit executor rejected eventId={}", event.eventId(), ex); }
    }

    public boolean awaitPendingPersisted(Duration timeout) {
        Objects.requireNonNull(timeout, "timeout must not be null");
        if (closed.get()) { return true; }
        try {
            executor.submit(() -> { }).get(Math.max(50L, timeout.toMillis()), TimeUnit.MILLISECONDS);
            return true;
        } catch (InterruptedException ex) {
            Thread.currentThread().interrupt();
            return false;
        } catch (ExecutionException | TimeoutException | RejectedExecutionException ex) {
            log.warn("Timed out or failed awaiting pending audit outbox writes", ex);
            return false;
        }
    }

    private void record(DecisionLoggedEvent event, boolean writeOutbox) {
        buffer.addLast(event);
        int size = bufferedCount.incrementAndGet();
        while (size > maxBufferedEvents && buffer.pollFirst() != null) { size = bufferedCount.decrementAndGet(); }
        if (writeOutbox && outboxRepository != null) { persistToOutbox(event); }
        publishedCount.incrementAndGet();
        log.debug("Emitted {} ce_id={} decisionId={}", decisionLoggedTopic, event.eventId(), event.subject());
    }

    private void persistToOutbox(DecisionLoggedEvent ev) {
        try {
            DecisionLoggedEvent.DecisionPayload p = ev.payload();
            Map<String, Object> b = new LinkedHashMap<>();
            b.put("eventId", ev.eventId()); b.put("eventType", ev.eventType());
            b.put("eventVersion", ev.eventVersion()); b.put("specVersion", ev.specVersion());
            b.put("occurredAt", ev.occurredAt()); b.put("source", ev.source());
            b.put("subject", ev.subject()); b.put("dataClassification", ev.dataClassification());
            b.put("decisionId", p.decisionId()); b.put("tenantId", p.tenantId()); b.put("driverRef", p.driverRef());
            b.put("hubId", p.hubId()); b.put("purposeCode", p.purposeCode());
            b.put("requestedDataCategories", p.requestedDataCategories()); b.put("outcome", p.outcome().name());
            b.put("reasonCode", p.reasonCode().name()); b.put("reasonDetail", p.reasonDetail());
            b.put("ttlSeconds", p.ttlSeconds()); b.put("failClosed", p.failClosed()); b.put("grantId", p.grantId());
            b.put("safeguardId", p.safeguardId()); b.put("policyVersion", p.policyVersion());
            b.put("evaluatedAt", p.evaluatedAt()); b.put("expiresAt", p.expiresAt());
            b.put("correlationId", ev.correlationId()); b.put("sequenceNo", ev.sequenceNo());
            Instant at = ev.occurredAt() != null ? ev.occurredAt() : Instant.now();
            outboxRepository.insertIdempotent(OutboxEvent.pending(OutboxRepository.PRODUCER_DECISION, ev.tenantId(),
                    p.driverRef(), "CONSENT_DECISION", p.decisionId(), ev.eventId(), ev.eventType(),
                    decisionLoggedTopic, DeterministicEventId.decisionPartitionKey(ev.tenantId(), p.driverRef()),
                    objectMapper.writeValueAsString(b), objectMapper.writeValueAsString(ev.headers()),
                    ev.correlationId(), ev.headers().get("traceparent"), maxAttempts, at));
        } catch (RuntimeException ex) {
            log.error("Failed persisting decision-logged eventId={} to outbox", ev.eventId(), ex);
        }
    }

    @Override public List<DecisionLoggedEvent> recentEvents() { return List.copyOf(buffer); }
    @Override public long totalPublishedCount() { return publishedCount.get(); }
    public void clear() { buffer.clear(); bufferedCount.set(0); publishedCount.set(0); }

    @PreDestroy @Override public void close() {
        if (!closed.compareAndSet(false, true)) { return; }
        executor.shutdown();
        try { if (!executor.awaitTermination(5L, TimeUnit.SECONDS)) { executor.shutdownNow(); } }
        catch (InterruptedException ex) { Thread.currentThread().interrupt(); executor.shutdownNow(); }
    }
}
