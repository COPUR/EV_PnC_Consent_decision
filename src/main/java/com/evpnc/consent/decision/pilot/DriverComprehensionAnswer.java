package com.evpnc.consent.decision.pilot;

/**
 * Single scored comprehension question answer for a pseudonymous driver.
 */
public record DriverComprehensionAnswer(
        String questionId,
        ComprehensionQuestionCategory category,
        boolean correct) {
}
