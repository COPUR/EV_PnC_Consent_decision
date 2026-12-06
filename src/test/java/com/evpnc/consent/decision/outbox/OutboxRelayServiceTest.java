package com.evpnc.consent.decision.outbox;

import static org.assertj.core.api.Assertions.assertThat;

import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.ArrayList;
import java.util.List;
import java.util.Optional;
import java.util.UUID;
import java.util.concurrent.atomic.AtomicInteger;
import org.junit.jupiter.api.Test;

class OutboxRelayServiceTest {

    @Test void enforcesOutageBackoffHolOrderTailDedupAndRestartSafety() {
        InMemoryOutboxRepository repo = new InMemoryOutboxRepository();
        Instant now = Instant.parse("2026-12-06T12:00:00Z");
        OutboxEvent e1 = repo.insertIdempotent(event(UUID.randomUUID(), "drv-s3", 0, now));
        OutboxEvent e2 = repo.insertIdempotent(event(UUID.randomUUID(), "drv-s3", 0, now));
        AtomicInteger mode = new AtomicInteger(1), resets = new AtomicInteger();
        List<UUID> sent = new ArrayList<>();
        OutboxPublisher stubPub = new OutboxPublisher() {
            @Override public PublishReceipt publish(OutboxEvent ev) {
                if (mode.get() == 1) { throw new OutboxPublishException("kafka://u:p@broker:9092 paused", null, true); }
                if (mode.get() == 2) { throw new IllegalStateException("fatal mapping error"); }
                sent.add(ev.eventId()); return new PublishReceipt(0, sent.size());
            }
            @Override public Optional<PublishReceipt> findPublishedEvent(String t, String k, UUID id) {
                return mode.get() == 3 ? Optional.of(new PublishReceipt(0, 99L)) : Optional.empty();
            }
            @Override public void resetSession() { resets.incrementAndGet(); }
        };

        OutboxRelayService relay = new OutboxRelayService(repo, stubPub, Clock.fixed(now, ZoneOffset.UTC),
                List.of("consent-decision"), false, 500L, 20, 10L, 500L, 5000L, "w1");
        relay.onApplicationReady(); assertThat(relay.currentState()).isEqualTo(OutboxRelayState.STOPPED);
        assertThat(relay.resume()).isEqualTo(OutboxRelayState.RUNNING);
        relay.pollOnce();
        var mid = relay.getStatusSummary("tr-01", null, "drv-s3");
        assertThat(mid.failedCount()).isEqualTo(1L); assertThat(mid.pendingCount()).isEqualTo(1L);
        assertThat(relay.listEvents("tr-01", null, List.of(), null, "drv-s3", 10).getFirst().lastError())
                .contains("://***@");

        mode.set(2); repo.insertIdempotent(event(UUID.randomUUID(), "drv-dlq", 1, now));
        assertThat(relay.flush("tr-01", null).failedCount()).isGreaterThanOrEqualTo(1);
        assertThat(repo.getStatusSummary("tr-01", List.of("consent-decision"), null, "drv-dlq")
                .deadLetterCount()).isEqualTo(1L);

        mode.set(0); assertThat(relay.flush("tr-01", null).publishedCount()).isEqualTo(2);
        assertThat(sent).containsExactly(e1.eventId(), e2.eventId());

        OutboxEvent e3 = repo.insertIdempotent(event(UUID.randomUUID(), "drv-s2", 0, now));
        repo.insertIdempotent(event(UUID.randomUUID(), "drv-s2", 0, now));
        assertThat(relay.pause()).isEqualTo(OutboxRelayState.PAUSED); relay.pollOnce();
        assertThat(relay.flush("tr-01", 1).publishedCount()).isEqualTo(1);
        repo.claimBatch(List.of("consent-decision"), 1, Duration.ofSeconds(10), "w1", UUID.randomUUID(), now, true);
        mode.set(3);
        var restarted = relay.restart("tr-01", true);
        assertThat(restarted.generation()).isEqualTo(2L); assertThat(restarted.recoveredCount()).isEqualTo(1);
        assertThat(restarted.publishedCount()).isEqualTo(1); assertThat(resets.get()).isEqualTo(1);
        assertThat(sent).containsExactly(e1.eventId(), e2.eventId(), e3.eventId());
        assertThat(relay.restart("tr-01", false).generation()).isEqualTo(3L);
        relay.close();

        OutboxRelayService bg = new OutboxRelayService(repo, stubPub, Clock.fixed(now, ZoneOffset.UTC),
                null, true, 50L, 10, 10L, 100L, 500L, null);
        bg.onApplicationReady(); bg.close();
        assertThat(bg.currentState()).isEqualTo(OutboxRelayState.STOPPED);
    }

    private static OutboxEvent event(UUID decisionId, String driverRef, int maxAttempts, Instant now) {
        return OutboxEvent.pending("consent-decision", "tr-01", driverRef, "CONSENT_DECISION", decisionId,
                DeterministicEventId.forDecisionLogged("tr-01", decisionId), "DecisionLogged",
                "ev.consent.decision-logged.v1", DeterministicEventId.decisionPartitionKey("tr-01", driverRef),
                "{}", "{}", "corr-1", "00-11-22-01", maxAttempts, now);
    }
}
