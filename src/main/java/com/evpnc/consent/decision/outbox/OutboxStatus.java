package com.evpnc.consent.decision.outbox;

import java.util.ArrayList;
import java.util.List;
import java.util.Locale;

/** Lifecycle states of an outbox event row in {@code public.consent_outbox_events}. */
public enum OutboxStatus {
    PENDING, IN_FLIGHT, PUBLISHED, FAILED, DEAD_LETTER;

    public boolean isUnpublished() {
        return this == PENDING || this == IN_FLIGHT || this == FAILED;
    }

    public static List<OutboxStatus> parseFilter(String raw) {
        if (raw == null || raw.isBlank()) {
            return List.of();
        }
        List<OutboxStatus> parsed = new ArrayList<>();
        for (String token : raw.split(",")) {
            String norm = token.trim().toUpperCase(Locale.ROOT);
            if (!norm.isEmpty()) {
                parsed.add("FAILED_RETRYABLE".equals(norm) ? FAILED : OutboxStatus.valueOf(norm));
            }
        }
        return List.copyOf(parsed);
    }
}
