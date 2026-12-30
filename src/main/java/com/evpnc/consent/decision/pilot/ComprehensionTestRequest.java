package com.evpnc.consent.decision.pilot;

import java.util.List;

/**
 * Request payload for recording a pilot readiness driver consent comprehension test run (CON-19 / T-RC-16).
 */
public record ComprehensionTestRequest(
        String cohortId,
        String noticeVersion,
        List<DriverComprehensionSubmission> submissions) {
}
