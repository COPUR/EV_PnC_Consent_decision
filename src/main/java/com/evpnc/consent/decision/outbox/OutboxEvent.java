package com.evpnc.consent.decision.outbox;

import java.time.Instant;
import java.util.UUID;

/** Immutable snapshot of a row in {@code public.consent_outbox_events}. */
public record OutboxEvent(
        UUID outboxId, long sequenceNo, String producerService, String tenantId, String driverRef,
        String aggregateType, UUID aggregateId, long aggregateVersion, UUID eventId, String eventType,
        String topic, String partitionKey, String payloadJson, String headersJson, String correlationId,
        String traceparent, OutboxStatus status, String workerId, UUID claimToken, Instant claimedAt,
        Instant leaseExpiresAt, int attempts, int maxAttempts, Instant nextAttemptAt, Instant publishedAt,
        Integer kafkaPartition, Long kafkaOffset, String lastError, Instant createdAt, Instant updatedAt) {

    public static OutboxEvent pending(
            String producer, String tenantId, String driverRef, String aggType, UUID aggId,
            UUID eventId, String eventType, String topic, String key, String payload, String headers,
            String corrId, String traceparent, int maxAttempts, Instant now) {
        return new OutboxEvent(UUID.randomUUID(), 0L, producer, tenantId, driverRef, aggType, aggId, 1L,
                eventId, eventType, topic, key, payload, headers, corrId, traceparent, OutboxStatus.PENDING,
                null, null, null, null, 0, Math.max(0, maxAttempts), now, null, null, null, null, now, now);
    }

    public OutboxEvent withState(
            OutboxStatus nextStatus, String nextWorkerId, UUID nextClaimToken, Instant nextClaimedAt,
            Instant nextLeaseExpiresAt, int nextAttempts, Instant nextAttemptAt, Instant nextPublishedAt,
            Integer nextPartition, Long nextOffset, String nextError, Instant nextUpdatedAt) {
        return new OutboxEvent(outboxId, sequenceNo, producerService, tenantId, driverRef, aggregateType,
                aggregateId, aggregateVersion, eventId, eventType, topic, partitionKey, payloadJson, headersJson,
                correlationId, traceparent, nextStatus, nextWorkerId, nextClaimToken, nextClaimedAt,
                nextLeaseExpiresAt, nextAttempts, maxAttempts, nextAttemptAt, nextPublishedAt,
                nextPartition, nextOffset, nextError, createdAt, nextUpdatedAt);
    }
}
