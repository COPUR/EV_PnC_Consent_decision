package com.evpnc.consent.decision.outbox;

import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.Locale;
import java.util.Objects;
import java.util.UUID;

/** Deterministic UTF-8 SHA-256 to RFC 9562 UUIDv8 derivation (zero MD5, zero PII in keys). */
public final class DeterministicEventId {
    private DeterministicEventId() { }

    public static UUID fromCanonical(String canonicalInput) {
        String input = requireTrimmed(canonicalInput, "canonicalInput");
        try {
            byte[] hash = MessageDigest.getInstance("SHA-256").digest(input.getBytes(StandardCharsets.UTF_8));
            hash[6] = (byte) ((hash[6] & 0x0F) | 0x80);
            hash[8] = (byte) ((hash[8] & 0x3F) | 0x80);
            return new UUID(ByteBuffer.wrap(hash, 0, 8).getLong(), ByteBuffer.wrap(hash, 8, 8).getLong());
        } catch (NoSuchAlgorithmException ex) {
            throw new IllegalStateException("SHA-256 MessageDigest unavailable", ex);
        }
    }

    public static UUID forDecisionLogged(String tenantId, UUID decisionId) {
        String normTenant = requireTrimmed(tenantId, "tenantId").toLowerCase(Locale.ROOT);
        UUID id = Objects.requireNonNull(decisionId, "decisionId must not be null");
        String canonical = "ev.consent.decision-logged.v1|" + normTenant + "|"
                + id.toString().toLowerCase(Locale.ROOT);
        return fromCanonical(canonical);
    }

    public static String decisionPartitionKey(String tenantId, String driverRef) {
        return requireTrimmed(tenantId, "tenantId").toLowerCase(Locale.ROOT)
                + ":" + requireTrimmed(driverRef, "driverRef");
    }

    private static String requireTrimmed(String raw, String field) {
        if (raw == null || raw.isBlank()) {
            throw new IllegalArgumentException(field + " must not be blank");
        }
        return raw.trim();
    }
}
