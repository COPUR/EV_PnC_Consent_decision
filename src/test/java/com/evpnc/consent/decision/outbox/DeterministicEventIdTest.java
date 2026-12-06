package com.evpnc.consent.decision.outbox;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.util.UUID;
import org.junit.jupiter.api.Test;

class DeterministicEventIdTest {

    @Test
    void derivesDeterministicRfc9562UuidV8AndValidatesInputs() {
        UUID did = UUID.fromString("11111111-2222-3333-4444-555555555555");
        UUID first = DeterministicEventId.forDecisionLogged("TR-EMSP-01", did);
        assertThat(first).isEqualTo(DeterministicEventId.forDecisionLogged("tr-emsp-01", did));
        assertThat(first.version()).isEqualTo(8);
        assertThat(first.variant()).isEqualTo(2);
        assertThat(DeterministicEventId.decisionPartitionKey(" TR-EMSP-01 ", " drv-1 ")).isEqualTo("tr-emsp-01:drv-1");
        assertThatThrownBy(() -> DeterministicEventId.fromCanonical(" ")).isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> DeterministicEventId.forDecisionLogged("", did))
                .isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> DeterministicEventId.forDecisionLogged("t1", null))
                .isInstanceOf(NullPointerException.class);
        assertThatThrownBy(() -> DeterministicEventId.decisionPartitionKey("t1", " "))
                .isInstanceOf(IllegalArgumentException.class);
    }
}
