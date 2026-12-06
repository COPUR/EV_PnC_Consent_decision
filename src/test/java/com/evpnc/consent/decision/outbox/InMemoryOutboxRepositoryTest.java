package com.evpnc.consent.decision.outbox;

import static org.assertj.core.api.Assertions.assertThat;

import java.time.Duration;
import java.time.Instant;
import java.util.List;
import java.util.UUID;
import org.junit.jupiter.api.Test;

class InMemoryOutboxRepositoryTest {

    @Test
    void enforcesIdempotencyHeadOfLineOrderFencingAndRecovery() {
        InMemoryOutboxRepository repo = new InMemoryOutboxRepository();
        Instant t0 = Instant.parse("2026-12-06T12:00:00Z");
        UUID dec1 = UUID.randomUUID(), tok1 = UUID.randomUUID(), tok2 = UUID.randomUUID(), tok3 = UUID.randomUUID();
        OutboxEvent e1 = ev(dec1, "drv-1", t0, 2);
        assertThat(repo.insertIdempotent(e1).sequenceNo()).isEqualTo(1L);
        assertThat(repo.insertIdempotent(e1).sequenceNo()).isEqualTo(1L);
        repo.insertIdempotent(ev(UUID.randomUUID(), "drv-1", t0, 2));
        OutboxEvent e3 = repo.insertIdempotent(ev(UUID.randomUUID(), "drv-2", t0, 1));
        List<String> prod = List.of(OutboxRepository.PRODUCER_DECISION);

        assertThat(repo.claimBatch(prod, 10, Duration.ofSeconds(10), "w1", tok1, t0, false))
                .extracting(OutboxEvent::eventId).containsExactly(e1.eventId(), e3.eventId());
        assertThat(repo.markPublished(e1.outboxId(), UUID.randomUUID(), t0, 0, 1L)).isFalse();
        assertThat(repo.markFailed(e1.outboxId(), tok1, "timeout", t0.plusSeconds(5), t0)).isTrue();
        assertThat(repo.releaseUnattemptedToPending(e3.outboxId(), tok1, t0, t0)).isTrue();
        assertThat(repo.findEvents("tr-01", prod, null, List.of(OutboxStatus.PENDING), null, "drv-2", 10)
                .getFirst().attempts()).isZero();
        assertThat(repo.claimBatch(prod, 10, Duration.ofSeconds(1),
                "w1", UUID.randomUUID(), t0.plusSeconds(1), false))
                .extracting(OutboxEvent::eventId).containsExactly(e3.eventId());
        assertThat(repo.claimBatch(prod, 10, Duration.ofSeconds(10), "w1", tok2, t0.plusSeconds(1), true))
                .extracting(OutboxEvent::eventId).containsExactly(e1.eventId());
        assertThat(repo.claimBatch(prod, 10, Duration.ofSeconds(10), "w1", tok3, t0.plusSeconds(3), false))
                .extracting(OutboxEvent::eventId).containsExactly(e3.eventId());
        assertThat(repo.markPublished(e1.outboxId(), tok2, t0.plusSeconds(2), 0, 10L)).isTrue();

        assertThat(repo.markFailed(e3.outboxId(), tok3, "fatal", t0.plusSeconds(3), t0.plusSeconds(3))).isTrue();
        repo.claimBatch(prod, 10, Duration.ofSeconds(5), "w2", UUID.randomUUID(), t0.plusSeconds(4), true);
        assertThat(repo.recoverInterruptedInFlight(prod, "other", t0.plusSeconds(5))).isZero();
        assertThat(repo.recoverInterruptedInFlight(prod, "w2", t0.plusSeconds(5))).isEqualTo(1);

        OutboxRepository.OutboxStatusSummary sum = repo.getStatusSummary("tr-01", prod, null, null);
        assertThat(sum.publishedCount() + sum.deadLetterCount() + sum.failedCount()).isEqualTo(3L);
        assertThat(repo.findEvents("tr-01", prod, "ev.consent.decision-logged.v1",
                List.of(OutboxStatus.PUBLISHED), dec1, "drv-1", 10)).hasSize(1);
        repo.clear();
        assertThat(repo.getStatusSummary("tr-01", prod, null, null).publishedCount()).isZero();
        repo.close();
    }

    private static OutboxEvent ev(UUID decisionId, String driverRef, Instant now, int maxAttempts) {
        return OutboxEvent.pending(OutboxRepository.PRODUCER_DECISION, "tr-01", driverRef, "CONSENT_DECISION",
                decisionId, DeterministicEventId.forDecisionLogged("tr-01", decisionId), "DecisionLogged",
                "ev.consent.decision-logged.v1", DeterministicEventId.decisionPartitionKey("tr-01", driverRef),
                "{}", "{}", "corr-1", "00-abc-def-01", maxAttempts, now);
    }
}
