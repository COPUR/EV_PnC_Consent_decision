package com.evpnc.consent.decision.pilot;

/**
 * Twelve-Factor configuration for CON-19 driver consent comprehension pilot readiness gate (T-RC-16).
 */
public record PilotComprehensionConfig(
        int minDrivers,
        double minAccuracyPercent,
        int maxStoredRuns) {

    public PilotComprehensionConfig {
        if (minDrivers < 1) {
            throw new IllegalArgumentException("minDrivers must be at least 1");
        }
        if (Double.isNaN(minAccuracyPercent) || minAccuracyPercent <= 0.0 || minAccuracyPercent > 100.0) {
            throw new IllegalArgumentException("minAccuracyPercent must be in (0, 100]");
        }
        if (maxStoredRuns < 1) {
            throw new IllegalArgumentException("maxStoredRuns must be at least 1");
        }
    }
}
