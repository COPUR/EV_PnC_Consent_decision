package com.evpnc.consent.decision.pilot;

import java.util.List;

/**
 * Comprehension test submission for a single pseudonymous EV driver (no PII).
 */
public record DriverComprehensionSubmission(
        String driverRef,
        List<DriverComprehensionAnswer> answers) {
}
