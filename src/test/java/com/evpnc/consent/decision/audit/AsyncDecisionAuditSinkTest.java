package com.evpnc.consent.decision.audit;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import com.evpnc.consent.decision.model.DecisionLoggedEvent;
import com.evpnc.consent.decision.model.DecisionOutcome;
import com.evpnc.consent.decision.model.DecisionReasonCode;
import com.evpnc.consent.decision.model.DecisionResponse;
import com.evpnc.consent.decision.outbox.InMemoryOutboxRepository;
import com.evpnc.consent.decision.outbox.OutboxEvent;
import com.evpnc.consent.decision.outbox.OutboxRepository;
import java.time.Duration;
import java.time.Instant;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.UUID;
import org.junit.jupiter.api.Test;
import tools.jackson.databind.ObjectMapper;

class AsyncDecisionAuditSinkTest {

    @Test
    void persistsFifoOrderedOutboxEventsWithFlatPayloadAndDrainsOnClose() throws Exception {
        assertThatThrownBy(() -> new AsyncDecisionAuditSink(0)).isInstanceOf(IllegalArgumentException.class);
        InMemoryOutboxRepository repo = new InMemoryOutboxRepository();
        ObjectMapper mapper = new ObjectMapper();
        AsyncDecisionAuditSink sink = new AsyncDecisionAuditSink(2, repo, mapper, false, DecisionLoggedEvent.TOPIC, 0);
        Instant now = Instant.parse("2026-12-06T12:00:00Z");
        DecisionLoggedEvent e1 = DecisionLoggedEvent.fromDecision(
                decision("hubject", "c1", now, UUID.randomUUID()), "");
        assertThat(e1.headers().get("traceparent")).doesNotContain("00000000000000000000000000000000");
        assertThat(e1.headers().get("mandateid")).startsWith("mnd-");
        DecisionLoggedEvent e2 = DecisionLoggedEvent.fromDecision(
                decision("gireve", "c2", now.plusMillis(5), null), "00-11-22-01");
        assertThat(e2.headers().get("mandateid")).isEqualTo("none");

        sink.publishAsync(e1); sink.publishAsync(e2);
        sink.publishAsync(DecisionLoggedEvent.fromDecision(decision("hubject", "c3", now.plusMillis(10), null), null));
        assertThat(sink.awaitPendingPersisted(Duration.ofSeconds(3))).isTrue();
        assertThat(sink.recentEvents()).hasSize(2);
        assertThat(sink.totalPublishedCount()).isEqualTo(3L);

        List<OutboxEvent> rows = repo.findEvents("tr-01", List.of(OutboxRepository.PRODUCER_DECISION),
                null, List.of(), null, "drv-fifo", 10);
        assertThat(rows).hasSize(3);
        assertThat(rows.get(0).sequenceNo()).isLessThan(rows.get(1).sequenceNo());
        Map<?, ?> body = mapper.readValue(rows.get(0).payloadJson(), Map.class);
        assertThat(body.get("driverRef")).isEqualTo("drv-fifo");
        assertThat(body.get("hubId")).isEqualTo("hubject");
        assertThat(body.get("outcome")).isEqualTo("DENY");

        sink.close(); sink.publishAsync(e1);
        assertThat(sink.awaitPendingPersisted(Duration.ofSeconds(1))).isTrue();
        AsyncDecisionAuditSink sync = new AsyncDecisionAuditSink(10, repo, mapper, true, DecisionLoggedEvent.TOPIC, 0);
        sync.publishAsync(DecisionLoggedEvent.fromDecision(decision("hubject", "c4", now, null), null));
        assertThat(repo.getStatusSummary("tr-01", List.of("consent-decision"), null, "drv-fifo")
                .pendingCount()).isEqualTo(4L);
        sync.close();
    }

    private static DecisionResponse decision(String hubId, String corrId, Instant now, UUID grantId) {
        return new DecisionResponse(UUID.randomUUID(), "tr-01", "drv-fifo", hubId, "CHARGING-AUTHORISATION",
                Set.of("EMAID"), DecisionOutcome.DENY, DecisionReasonCode.GRANT_REVOKED, "revoked",
                0, true, false, now, now, grantId, null, "v1.0.0", corrId);
    }
}
