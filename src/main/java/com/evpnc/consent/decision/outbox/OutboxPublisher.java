package com.evpnc.consent.decision.outbox;

import java.util.Optional;
import java.util.UUID;

/** Port for publishing outbox events to Kafka and reconciling prior broker commits. */
public interface OutboxPublisher {
    PublishReceipt publish(OutboxEvent event);

    Optional<PublishReceipt> findPublishedEvent(String topic, String partitionKey, UUID eventId);

    void resetSession();

    /** Kafka partition and offset confirmation for a published outbox event. */
    record PublishReceipt(int partition, long offset) { }

    /** Exception thrown when Kafka publication fails or times out. */
    class OutboxPublishException extends RuntimeException {
        private final boolean brokerOutage;

        public OutboxPublishException(String message, Throwable cause, boolean brokerOutage) {
            super(message, cause);
            this.brokerOutage = brokerOutage;
        }

        public boolean isBrokerOutage() { return brokerOutage; }
    }
}
