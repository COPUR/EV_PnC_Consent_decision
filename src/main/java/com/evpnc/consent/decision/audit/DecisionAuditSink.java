package com.evpnc.consent.decision.audit;

import com.evpnc.consent.decision.model.DecisionLoggedEvent;
import java.util.List;

/**
 * Port for asynchronous emission of PDP decision audit events ({@code ev.consent.decision-logged.v1}).
 */
public interface DecisionAuditSink {

    void publishAsync(DecisionLoggedEvent event);

    List<DecisionLoggedEvent> recentEvents();

    long totalPublishedCount();
}
