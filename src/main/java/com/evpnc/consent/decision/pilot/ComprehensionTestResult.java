package com.evpnc.consent.decision.pilot;

import java.time.Instant;
import java.util.UUID;

/**
 * Scored result of a pilot readiness driver consent comprehension test (CON-19 / T-RC-16).
 */
public record ComprehensionTestResult(
        UUID runId,
        String tenantId,
        String cohortId,
        String noticeVersion,
        String evidenceCode,
        String workflowId,
        int driverCount,
        int totalQuestions,
        int correctAnswers,
        double accuracyPercent,
        double dataSharedAccuracyPercent,
        double recipientPartyAccuracyPercent,
        double requiredThresholdPercent,
        int requiredMinDrivers,
        ComprehensionGateStatus gateStatus,
        Instant recordedAt) {
}
