package com.evpnc.consent.decision.pilot;

import java.util.List;
import java.util.Optional;
import java.util.UUID;

/**
 * Append-only persistence port for CON-19 pilot readiness comprehension test evidence ({@code T-RC-16}).
 * Implementations must never overwrite or delete persisted compliance runs.
 */
public interface PilotComprehensionRepository extends AutoCloseable {

    ComprehensionTestResult save(ComprehensionTestResult result);

    Optional<ComprehensionTestResult> findById(UUID runId);

    List<ComprehensionTestResult> findByTenant(String tenantId, int limit);

    @Override
    void close();
}
