package com.evpnc.consent.decision.projection;

import static org.assertj.core.api.Assertions.assertThat;

import com.evpnc.consent.decision.cache.BoundedDecisionCache;
import com.evpnc.consent.decision.model.DecisionOutcome;
import com.evpnc.consent.decision.model.DecisionReasonCode;
import com.evpnc.consent.decision.model.DecisionResponse;
import com.evpnc.consent.decision.model.GrantProjection;
import com.evpnc.consent.decision.model.GrantStatus;
import java.time.Clock;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.Set;
import java.util.UUID;
import org.junit.jupiter.api.Test;

class ConsentReadModelStoreTest {

    @Test
    void defaultsRevokedAtAndEvictsAllHubsOnRevocationWithNormalizedKeysAndEpochFencing() {
        Instant now = Instant.parse("2026-12-06T08:00:00Z");
        Clock clock = Clock.fixed(now, ZoneOffset.UTC);
        BoundedDecisionCache cache = new BoundedDecisionCache(10, clock);
        ConsentReadModelStore store = new ConsentReadModelStore(cache);

        UUID gHubject = UUID.randomUUID();
        UUID gGireve = UUID.randomUUID();
        UUID sgHubject = UUID.randomUUID();
        UUID sgGireve = UUID.randomUUID();

        // Compact constructor defaults revokedAt when REVOKED and revokedAt == null.
        GrantProjection revokedNoTs = new GrantProjection(
                UUID.randomUUID(), "TR-EV", 2L, "drv_1", "HUBJECT",
                Set.of("charging-authorisation"), Set.of("emaid"), GrantStatus.REVOKED,
                sgHubject, now.minusSeconds(60), now.plusSeconds(3600), null, now);
        assertThat(revokedNoTs.revokedAt()).isEqualTo(now);
        assertThat(revokedNoTs.tenantId()).isEqualTo("tr-ev");
        assertThat(revokedNoTs.hubId()).isEqualTo("hubject");
        assertThat(revokedNoTs.purposes()).containsExactly("CHARGING-AUTHORISATION");

        store.clear();
        long initialEpoch = cache.currentEpoch();

        store.upsertGrant(new GrantProjection(
                gHubject, "tr-ev", 1L, "drv_2", "hubject",
                Set.of("CHARGING-AUTHORISATION"), Set.of("EMAID"), GrantStatus.ACTIVE,
                sgHubject, now.minusSeconds(30), now.plusSeconds(3600), null, now.minusSeconds(30)));
        store.upsertGrant(new GrantProjection(
                gGireve, "tr-ev", 1L, "drv_2", "gireve",
                Set.of("CHARGING-AUTHORISATION"), Set.of("EMAID"), GrantStatus.ACTIVE,
                sgGireve, now.minusSeconds(30), now.plusSeconds(3600), null, now.minusSeconds(30)));

        long evalStartEpoch = cache.currentEpoch();
        assertThat(evalStartEpoch).isGreaterThan(initialEpoch);

        DecisionResponse allowGireve = new DecisionResponse(
                UUID.randomUUID(), "tr-ev", "drv_2", "gireve", "CHARGING-AUTHORISATION",
                Set.of("EMAID"), DecisionOutcome.ALLOW, DecisionReasonCode.GRANT_AND_SAFEGUARD_VALID,
                "ok", 60, false, false, now, now.plusSeconds(60), gGireve, sgGireve, "v1.0.0", "c1");
        assertThat(cache.put(allowGireve, evalStartEpoch)).isTrue();
        assertThat(cache.get("TR-EV", "drv_2", "GIREVE", "charging-authorisation", Set.of("emaid"))).isPresent();

        // Revoke hubject grant -> cross-hub cache for gireve is immediately evicted and epoch advances.
        store.upsertGrant(new GrantProjection(
                gHubject, "tr-ev", 2L, "drv_2", "hubject",
                Set.of("CHARGING-AUTHORISATION"), Set.of("EMAID"), GrantStatus.REVOKED,
                sgHubject, now.minusSeconds(30), now.plusSeconds(3600), now, now));

        assertThat(cache.get("tr-ev", "drv_2", "gireve", "CHARGING-AUTHORISATION", Set.of("EMAID"))).isEmpty();
        assertThat(cache.put(allowGireve, evalStartEpoch)).isFalse();
        assertThat(store.findLatestRevocationForDriverPurpose("TR-EV", "drv_2", "charging-authorisation"))
                .isPresent()
                .get()
                .extracting(GrantProjection::grantId)
                .isEqualTo(gHubject);

        // Unnormalized invalidateDriver removes any remaining cached entries for the driver.
        cache.put(allowGireve);
        assertThat(cache.size()).isEqualTo(1);
        cache.invalidateDriver("TR-EV", "drv_2");
        assertThat(cache.size()).isZero();
    }
}
