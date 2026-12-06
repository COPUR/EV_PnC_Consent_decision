package com.evpnc.consent.decision.outbox;

import jakarta.annotation.PreDestroy;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.List;
import java.util.Objects;
import java.util.Optional;
import java.util.Set;
import java.util.UUID;
import java.util.concurrent.Executors;
import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicLong;
import java.util.concurrent.atomic.AtomicReference;
import java.util.concurrent.locks.ReentrantLock;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.boot.context.event.ApplicationReadyEvent;
import org.springframework.context.event.EventListener;

/** Single-flight transactional outbox relay with HoL preservation, fail-fast backoff, and restart recovery. */
public class OutboxRelayService implements AutoCloseable {

    private static final Logger log = LoggerFactory.getLogger(OutboxRelayService.class);
    private final OutboxRepository repository;
    private final OutboxPublisher publisher;
    private final Clock clock;
    private final List<String> producers;
    private final boolean relayEnabled;
    private final long pollIntervalMs, leaseSeconds, retryDelayMs, maxRetryDelayMs;
    private final int batchSize;
    private final String workerId;
    private final ReentrantLock lock = new ReentrantLock();
    private final AtomicBoolean abortBatch = new AtomicBoolean(false);
    private final AtomicLong generation = new AtomicLong(1L);
    private final AtomicReference<OutboxRelayState> state;
    private ScheduledExecutorService scheduler;

    public OutboxRelayService(OutboxRepository repository, OutboxPublisher publisher, Clock clock,
            List<String> producers, boolean relayEnabled, long pollIntervalMs, int batchSize,
            long leaseSeconds, long retryDelayMs, long maxRetryDelayMs, String workerId) {
        this.repository = Objects.requireNonNull(repository); this.publisher = Objects.requireNonNull(publisher);
        this.clock = Objects.requireNonNull(clock);
        this.producers = (producers == null || producers.isEmpty())
                ? List.of(OutboxRepository.PRODUCER_DECISION) : List.copyOf(producers);
        this.relayEnabled = relayEnabled; this.pollIntervalMs = Math.max(50L, pollIntervalMs);
        this.batchSize = Math.max(1, Math.min(500, batchSize)); this.leaseSeconds = Math.max(2L, leaseSeconds);
        this.retryDelayMs = Math.max(0L, retryDelayMs);
        this.maxRetryDelayMs = Math.max(this.retryDelayMs, maxRetryDelayMs);
        this.workerId = (workerId == null || workerId.isBlank())
                ? "decision-relay-" + UUID.randomUUID().toString().substring(0, 8) : workerId.trim();
        this.state = new AtomicReference<>(relayEnabled ? OutboxRelayState.RUNNING : OutboxRelayState.STOPPED);
    }

    @EventListener(ApplicationReadyEvent.class) public void onApplicationReady() {
        recoverOnStartup(); if (relayEnabled) { startScheduler(); }
    }
    public int recoverOnStartup() {
        lock.lock(); try { return repository.recoverInterruptedInFlight(producers, workerId, clock.instant()); }
        finally { lock.unlock(); }
    }
    public OutboxRelayState currentState() { return state.get(); }
    public long currentGeneration() { return generation.get(); }
    public OutboxRelayState pause() { state.set(OutboxRelayState.PAUSED); return state.get(); }
    public OutboxRelayState resume() {
        state.set(OutboxRelayState.RUNNING); if (relayEnabled) { startScheduler(); } return state.get();
    }
    public List<OutboxEvent> listEvents(String t, String tp, List<OutboxStatus> st, UUID id, String drv, int lim) {
        return repository.findEvents(t, producers, tp, st, id, drv, lim);
    }
    public OutboxRepository.OutboxStatusSummary getStatusSummary(String t, UUID id, String drv) {
        return repository.getStatusSummary(t, producers, id, drv);
    }
    public FlushResult flush(String tenantId, Integer maxEvents) {
        int effMax = (maxEvents != null && maxEvents > 0) ? Math.min(maxEvents, 500) : batchSize;
        lock.lock(); try { return flushLocked(tenantId, effMax, true); } finally { lock.unlock(); }
    }
    public RestartResult restart(String tenantId, boolean flushImmediately) {
        state.set(OutboxRelayState.RESTARTING); abortBatch.set(true); lock.lock();
        try {
            publisher.resetSession();
            int rec = repository.recoverInterruptedInFlight(producers, workerId, clock.instant());
            long gen = generation.incrementAndGet();
            abortBatch.set(false); state.set(OutboxRelayState.RUNNING);
            if (relayEnabled) { startScheduler(); }
            if (flushImmediately) {
                FlushResult fr = flushLocked(tenantId, batchSize, true);
                return new RestartResult(state.get(), gen, rec, fr.publishedCount(), fr.summary(), fr.events());
            }
            return new RestartResult(state.get(), gen, rec, 0, summaryFor(tenantId), List.of());
        } finally { lock.unlock(); }
    }

    public void pollOnce() {
        if (state.get() != OutboxRelayState.RUNNING || !lock.tryLock()) { return; }
        try {
            for (int r = 0; r < 10 && state.get() == OutboxRelayState.RUNNING && !abortBatch.get(); r++) {
                FlushResult res = flushLocked(null, batchSize, false);
                if (res.claimedCount() == 0 || res.failedCount() > 0) { break; }
            }
        } finally { lock.unlock(); }
    }

    private FlushResult flushLocked(String tenantId, int maxEvents, boolean ignoreBackoff) {
        abortBatch.set(false); int claimed = 0, published = 0, failed = 0;
        List<OutboxEvent> processed = new ArrayList<>();
        while (claimed < maxEvents && !abortBatch.get()) {
            Instant now = clock.instant();
            List<OutboxEvent> batch = repository.claimBatch(producers, maxEvents - claimed,
                    Duration.ofSeconds(leaseSeconds), workerId, UUID.randomUUID(), now, ignoreBackoff);
            if (batch.isEmpty()) { break; }
            claimed += batch.size();
            boolean outage = false; Instant retryAt = computeBackoff(1, now); Set<String> blocked = new HashSet<>();
            for (OutboxEvent row : batch) {
                String key = row.topic() + "|" + row.partitionKey();
                if (abortBatch.get() || outage || blocked.contains(key)) {
                    repository.releaseUnattemptedToPending(row.outboxId(), row.claimToken(), retryAt, clock.instant());
                    continue;
                }
                try {
                    Optional<OutboxPublisher.PublishReceipt> hit = row.attempts() > 1
                            ? publisher.findPublishedEvent(row.topic(), row.partitionKey(), row.eventId())
                            : Optional.empty();
                    OutboxPublisher.PublishReceipt rc = hit.orElseGet(() -> publisher.publish(row));
                    Instant pubNow = clock.instant();
                    repository.markPublished(row.outboxId(), row.claimToken(), pubNow, rc.partition(), rc.offset());
                    published++;
                    processed.add(row.withState(OutboxStatus.PUBLISHED, row.workerId(), null, row.claimedAt(), null,
                            row.attempts(), row.nextAttemptAt(), pubNow, rc.partition(), rc.offset(), null, pubNow));
                } catch (RuntimeException ex) {
                    Instant failNow = clock.instant(), nextAt = computeBackoff(row.attempts(), failNow);
                    String err = sanitizeError(ex);
                    repository.markFailed(row.outboxId(), row.claimToken(), err, nextAt, failNow);
                    failed++; blocked.add(key);
                    if (isBrokerOutage(ex)) { outage = true; retryAt = nextAt; }
                    OutboxStatus st = (row.maxAttempts() > 0 && row.attempts() >= row.maxAttempts())
                            ? OutboxStatus.DEAD_LETTER : OutboxStatus.FAILED;
                    processed.add(row.withState(st, row.workerId(), null, row.claimedAt(), null,
                            row.attempts(), nextAt, null, null, null, err, failNow));
                }
            }
            if (outage || failed > 0) { break; }
        }
        return new FlushResult(claimed, published, failed, List.copyOf(processed), summaryFor(tenantId));
    }

    private OutboxRepository.OutboxStatusSummary summaryFor(String t) {
        return t == null ? new OutboxRepository.OutboxStatusSummary(0, 0, 0, 0, 0)
                : repository.getStatusSummary(t, producers, null, null);
    }
    private Instant computeBackoff(int attempts, Instant now) {
        int exp = Math.min(4, Math.max(0, attempts - 1));
        return now.plusMillis(Math.min(maxRetryDelayMs, Math.max(retryDelayMs, retryDelayMs * (1L << exp))));
    }
    private static boolean isBrokerOutage(Throwable ex) {
        for (Throwable c = ex; c != null; c = c.getCause()) {
            if (c instanceof OutboxPublisher.OutboxPublishException ope && ope.isBrokerOutage()) { return true; }
        }
        return false;
    }
    private static String sanitizeError(Throwable ex) {
        String msg = ex.getMessage();
        for (Throwable c = ex; c != null; c = c.getCause()) {
            if (c.getMessage() != null && !c.getMessage().isBlank()) { msg = c.getMessage(); }
        }
        String raw = (msg == null || msg.isBlank()) ? ex.getClass().getSimpleName() : msg;
        String cleaned = raw.replaceAll("://[^/@\\s]+@", "://***@").replaceAll("\\s+", " ").trim();
        return cleaned.length() > 512 ? cleaned.substring(0, 512) : cleaned;
    }
    private synchronized void startScheduler() {
        if (scheduler != null && !scheduler.isShutdown()) { return; }
        scheduler = Executors.newSingleThreadScheduledExecutor(
                Thread.ofVirtual().name("decision-outbox-relay-", 0).factory());
        scheduler.scheduleWithFixedDelay(() -> {
            try { pollOnce(); } catch (RuntimeException ex) { log.warn("Outbox poll failed", ex); }
        }, pollIntervalMs, pollIntervalMs, TimeUnit.MILLISECONDS);
    }
    @PreDestroy @Override public synchronized void close() {
        state.set(OutboxRelayState.STOPPED); abortBatch.set(true);
        if (scheduler != null) {
            scheduler.shutdown();
            try { if (!scheduler.awaitTermination(3L, TimeUnit.SECONDS)) { scheduler.shutdownNow(); } }
            catch (InterruptedException ex) { Thread.currentThread().interrupt(); scheduler.shutdownNow(); }
        }
    }

    /** Outcome summary of one relay flush invocation. */
    public record FlushResult(int claimedCount, int publishedCount, int failedCount,
            List<OutboxEvent> events, OutboxRepository.OutboxStatusSummary summary) { }
    /** Outcome summary of an authenticated relay restart operation. */
    public record RestartResult(OutboxRelayState relayState, long generation, int recoveredCount,
            int publishedCount, OutboxRepository.OutboxStatusSummary summary, List<OutboxEvent> events) { }
}
