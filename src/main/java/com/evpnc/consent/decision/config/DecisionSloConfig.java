package com.evpnc.consent.decision.config;

/**
 * Env-driven Scale Layer 1 SLO budgets and emergency cache kill-switch configuration
 * ({@code RC-NFR-001}: {@code p95 <= 50 ms}, {@code >= 1,000 rps}).
 */
public record DecisionSloConfig(
        boolean cacheEnabled,
        double p95BudgetMs,
        int minThroughputRps) {

    public DecisionSloConfig {
        if (Double.isNaN(p95BudgetMs) || Double.isInfinite(p95BudgetMs) || p95BudgetMs <= 0.0d) {
            throw new IllegalArgumentException("p95BudgetMs must be > 0");
        }
        if (minThroughputRps < 1) {
            throw new IllegalArgumentException("minThroughputRps must be >= 1");
        }
    }
}
