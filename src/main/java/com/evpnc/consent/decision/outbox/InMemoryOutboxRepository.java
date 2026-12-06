package com.evpnc.consent.decision.outbox;

import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.HashMap;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Objects;
import java.util.Set;
import java.util.UUID;
import java.util.concurrent.atomic.AtomicLong;

/** Thread-safe in-memory {@link OutboxRepository} used when {@code DATABASE_URL} is blank. */
public class InMemoryOutboxRepository implements OutboxRepository, AutoCloseable {

    private final Map<UUID, OutboxEvent> byId = new LinkedHashMap<>();
    private final Map<UUID, UUID> byEventId = new HashMap<>();
    private final AtomicLong seqGen = new AtomicLong(1L);

    @Override public synchronized OutboxEvent insertIdempotent(OutboxEvent ev) {
        Objects.requireNonNull(ev, "event must not be null");
        UUID existing = byEventId.get(ev.eventId());
        if (existing != null) { return byId.get(existing); }
        UUID outboxId = ev.outboxId() != null ? ev.outboxId() : UUID.randomUUID();
        long seq = ev.sequenceNo() > 0 ? ev.sequenceNo() : seqGen.getAndIncrement();
        Instant now = ev.createdAt() != null ? ev.createdAt() : Instant.now();
        OutboxEvent stored = new OutboxEvent(outboxId, seq, ev.producerService(),
                ev.tenantId().trim().toLowerCase(Locale.ROOT), ev.driverRef(), ev.aggregateType(),
                ev.aggregateId(), Math.max(1L, ev.aggregateVersion()), ev.eventId(), ev.eventType(),
                ev.topic(), ev.partitionKey(), ev.payloadJson(),
                ev.headersJson() != null ? ev.headersJson() : "{}", ev.correlationId(), ev.traceparent(),
                OutboxStatus.PENDING, null, null, null, null, 0, Math.max(0, ev.maxAttempts()),
                ev.nextAttemptAt() != null ? ev.nextAttemptAt() : now, null, null, null, null, now, now);
        byId.put(outboxId, stored); byEventId.put(stored.eventId(), outboxId);
        return stored;
    }

    @Override public synchronized List<OutboxEvent> claimBatch(List<String> producers, int batchSize,
            Duration leaseDuration, String workerId, UUID claimToken, Instant now, boolean ignoreBackoff) {
        if (batchSize <= 0 || producers == null || producers.isEmpty()) { return List.of(); }
        Set<String> pSet = new HashSet<>(producers), blocked = new HashSet<>();
        List<OutboxEvent> claimed = new ArrayList<>();
        List<OutboxEvent> sorted = byId.values().stream()
                .sorted(Comparator.comparingLong(OutboxEvent::sequenceNo)).toList();
        for (OutboxEvent r : sorted) {
            if (!r.status().isUnpublished() || !blocked.add(r.topic() + "|" + r.partitionKey())
                    || !pSet.contains(r.producerService())) { continue; }
            boolean due = (r.status() == OutboxStatus.PENDING || r.status() == OutboxStatus.FAILED)
                    && (ignoreBackoff || r.nextAttemptAt() == null || !r.nextAttemptAt().isAfter(now));
            boolean exp = r.status() == OutboxStatus.IN_FLIGHT
                    && (r.leaseExpiresAt() == null || !r.leaseExpiresAt().isAfter(now));
            if (due || exp) {
                OutboxEvent u = r.withState(OutboxStatus.IN_FLIGHT, workerId, claimToken, now, now.plus(leaseDuration),
                        r.attempts() + 1, r.nextAttemptAt(), r.publishedAt(), r.kafkaPartition(), r.kafkaOffset(),
                        r.lastError(), now);
                byId.put(r.outboxId(), u); claimed.add(u);
                if (claimed.size() >= batchSize) { break; }
            }
        }
        return List.copyOf(claimed);
    }

    @Override public synchronized boolean markPublished(UUID id, UUID token, Instant pubAt, int part, long offset) {
        OutboxEvent r = fencedGet(id, token);
        return r != null && byId.put(id, r.withState(OutboxStatus.PUBLISHED, r.workerId(), null, r.claimedAt(),
                null, r.attempts(), r.nextAttemptAt(), pubAt, part, offset, null, pubAt)) != null;
    }
    @Override public synchronized boolean markFailed(UUID id, UUID token, String err, Instant nextAt, Instant now) {
        OutboxEvent r = fencedGet(id, token);
        if (r == null) { return false; }
        boolean dead = r.maxAttempts() > 0 && r.attempts() >= r.maxAttempts();
        return byId.put(id, r.withState(dead ? OutboxStatus.DEAD_LETTER : OutboxStatus.FAILED, r.workerId(), null,
                r.claimedAt(), null, r.attempts(), dead ? now : nextAt, r.publishedAt(),
                r.kafkaPartition(), r.kafkaOffset(), err, now)) != null;
    }
    @Override public synchronized boolean releaseUnattemptedToPending(UUID id, UUID tok, Instant next, Instant now) {
        OutboxEvent r = fencedGet(id, tok);
        return r != null && byId.put(id, r.withState(OutboxStatus.PENDING, r.workerId(), null, r.claimedAt(),
                null, Math.max(0, r.attempts() - 1), next, r.publishedAt(),
                r.kafkaPartition(), r.kafkaOffset(), r.lastError(), now)) != null;
    }
    @Override public synchronized int recoverInterruptedInFlight(List<String> producers, String workerId, Instant now) {
        if (producers == null || producers.isEmpty()) { return 0; }
        Set<String> pSet = new HashSet<>(producers); int rec = 0;
        for (Map.Entry<UUID, OutboxEvent> e : byId.entrySet()) {
            OutboxEvent r = e.getValue();
            if (r.status() == OutboxStatus.IN_FLIGHT && pSet.contains(r.producerService())
                    && (Objects.equals(workerId, r.workerId())
                            || r.leaseExpiresAt() == null || !r.leaseExpiresAt().isAfter(now))) {
                e.setValue(r.withState(OutboxStatus.FAILED, r.workerId(), null, r.claimedAt(), null, r.attempts(), now,
                        r.publishedAt(), r.kafkaPartition(), r.kafkaOffset(), r.lastError(), now)); rec++;
            }
        }
        return rec;
    }
    @Override public synchronized List<OutboxEvent> findEvents(String tenantId, List<String> producers, String topic,
            List<OutboxStatus> statuses, UUID aggId, String driverRef, int limit) {
        String norm = tenantId.trim().toLowerCase(Locale.ROOT);
        Set<String> pSet = producers == null ? Set.of() : new HashSet<>(producers);
        Set<OutboxStatus> sSet = statuses == null ? Set.of() : new HashSet<>(statuses);
        return byId.values().stream().filter(e -> matches(e, norm, pSet, topic, sSet, aggId, driverRef))
                .sorted(Comparator.comparingLong(OutboxEvent::sequenceNo)).limit(Math.max(1, Math.min(500, limit)))
                .toList();
    }
    @Override public synchronized OutboxStatusSummary getStatusSummary(
            String tenantId, List<String> producers, UUID aggId, String driverRef) {
        String norm = tenantId.trim().toLowerCase(Locale.ROOT);
        Set<String> pSet = producers == null ? Set.of() : new HashSet<>(producers);
        long[] c = new long[5];
        byId.values().stream().filter(e -> matches(e, norm, pSet, null, Set.of(), aggId, driverRef))
                .forEach(e -> c[e.status().ordinal()]++);
        return new OutboxStatusSummary(c[0], c[1], c[3], c[4], c[2]);
    }
    private OutboxEvent fencedGet(UUID id, UUID token) {
        OutboxEvent r = byId.get(id);
        return (r != null && r.status() == OutboxStatus.IN_FLIGHT && Objects.equals(r.claimToken(), token)) ? r : null;
    }
    private static boolean matches(OutboxEvent e, String tenant, Set<String> prod, String topic,
            Set<OutboxStatus> statuses, UUID aggId, String driverRef) {
        return tenant.equals(e.tenantId()) && (prod.isEmpty() || prod.contains(e.producerService()))
                && (topic == null || topic.isBlank() || topic.trim().equals(e.topic()))
                && (statuses.isEmpty() || statuses.contains(e.status()))
                && (aggId == null || aggId.equals(e.aggregateId()))
                && (driverRef == null || driverRef.isBlank() || driverRef.trim().equals(e.driverRef()));
    }
    public synchronized void clear() { byId.clear(); byEventId.clear(); seqGen.set(1L); }
    @Override public void close() { /* No external resources. */ }
}
