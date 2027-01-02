package com.evpnc.consent.decision.pilot;

import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.UUID;

/**
 * Thread-safe bounded in-memory {@link PilotComprehensionRepository} used strictly in local/test
 * profiles when {@code DATABASE_URL} is blank and {@code DATABASE_REQUIRED=false}.
 */
public class InMemoryPilotComprehensionRepository implements PilotComprehensionRepository {

    private final Map<UUID, ComprehensionTestResult> runs;

    public InMemoryPilotComprehensionRepository(int maxStoredRuns) {
        if (maxStoredRuns < 1) {
            throw new IllegalArgumentException("maxStoredRuns must be at least 1");
        }
        this.runs = new LinkedHashMap<>(Math.min(64, maxStoredRuns), 0.75f, false) {
            @Override
            protected boolean removeEldestEntry(Map.Entry<UUID, ComprehensionTestResult> eldest) {
                return size() > maxStoredRuns;
            }
        };
    }

    @Override
    public synchronized ComprehensionTestResult save(ComprehensionTestResult result) {
        Objects.requireNonNull(result, "result must not be null");
        if (runs.containsKey(result.runId())) {
            throw new IllegalStateException(
                    "Pilot comprehension run already exists (append-only): " + result.runId());
        }
        runs.put(result.runId(), result);
        return result;
    }

    @Override
    public synchronized Optional<ComprehensionTestResult> findById(UUID runId) {
        Objects.requireNonNull(runId, "runId must not be null");
        return Optional.ofNullable(runs.get(runId));
    }

    @Override
    public synchronized List<ComprehensionTestResult> findByTenant(String tenantId, int limit) {
        Objects.requireNonNull(tenantId, "tenantId must not be null");
        String normalizedTenant = tenantId.trim().toLowerCase(Locale.ROOT);
        int effectiveLimit = Math.max(1, Math.min(limit, 1000));
        return runs.values().stream()
                .filter(r -> normalizedTenant.equals(r.tenantId()))
                .limit(effectiveLimit)
                .toList();
    }

    /**
     * Resets in-memory test state between isolated unit or MockMvc tests.
     */
    public synchronized void clear() {
        runs.clear();
    }

    @Override
    public void close() {
        // No external resources.
    }
}
