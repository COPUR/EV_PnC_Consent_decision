package com.evpnc.consent.decision.outbox;

import java.time.Duration;
import java.time.Instant;
import java.util.List;
import java.util.UUID;

/** Persistence port for transactional outbox events and fenced relay state transitions. */
public interface OutboxRepository {
    String PRODUCER_DECISION = "consent-decision";

    OutboxEvent insertIdempotent(OutboxEvent event);

    default List<OutboxEvent> claimBatch(
            List<String> producers, int batchSize, Duration leaseDuration,
            String workerId, UUID claimToken, Instant now) {
        return claimBatch(producers, batchSize, leaseDuration, workerId, claimToken, now, false);
    }

    List<OutboxEvent> claimBatch(List<String> producers, int batchSize, Duration leaseDuration,
            String workerId, UUID claimToken, Instant now, boolean ignoreBackoff);

    boolean markPublished(UUID outboxId, UUID claimToken, Instant publishedAt, int partition, long offset);

    boolean markFailed(UUID outboxId, UUID claimToken, String lastError, Instant nextAttemptAt, Instant now);

    boolean releaseUnattemptedToPending(UUID outboxId, UUID claimToken, Instant nextAttemptAt, Instant now);

    int recoverInterruptedInFlight(List<String> producers, String workerId, Instant now);

    List<OutboxEvent> findEvents(String tenantId, List<String> producers, String topic,
            List<OutboxStatus> statuses, UUID aggregateId, String driverRef, int limit);

    OutboxStatusSummary getStatusSummary(String tenantId, List<String> producers, UUID aggregateId, String driverRef);

    /** Aggregated outbox counts for a tenant and optional driver or aggregate filter. */
    record OutboxStatusSummary(
            long pendingCount, long inFlightCount, long failedCount, long deadLetterCount, long publishedCount) {
        public long unpublishedCount() { return pendingCount + inFlightCount + failedCount; }
    }
}
