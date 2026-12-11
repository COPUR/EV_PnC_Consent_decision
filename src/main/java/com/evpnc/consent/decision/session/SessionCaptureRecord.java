package com.evpnc.consent.decision.session;

import java.time.Instant;
import java.util.UUID;

/**
 * Immutable snapshot of a consented charging session including pre-authorisation hold,
 * capture/release settlement amounts, CDR reference, and single-invoice tracking.
 */
public record SessionCaptureRecord(
        UUID sessionId,
        String tenantId,
        UUID grantId,
        UUID decisionId,
        String decisionOutcome,
        String reasonCode,
        String driverRef,
        String hubId,
        String emaid,
        String currency,
        long preAuthorizedAmountMinor,
        long capturedAmountMinor,
        long releasedAmountMinor,
        SessionCaptureState state,
        String cdrId,
        String invoiceRef,
        int invoiceCount,
        String receiptJws,
        String declineReason,
        String correlationId,
        Instant createdAt,
        Instant updatedAt) {

    public SessionCaptureRecord withCaptured(
            long finalCapturedAmountMinor,
            long finalReleasedAmountMinor,
            String settledCdrId,
            String issuedInvoiceRef,
            String nextCorrelationId,
            Instant now) {
        return new SessionCaptureRecord(
                sessionId,
                tenantId,
                grantId,
                decisionId,
                decisionOutcome,
                reasonCode,
                driverRef,
                hubId,
                emaid,
                currency,
                preAuthorizedAmountMinor,
                finalCapturedAmountMinor,
                finalReleasedAmountMinor,
                SessionCaptureState.CAPTURED,
                settledCdrId,
                issuedInvoiceRef,
                1,
                receiptJws,
                null,
                nextCorrelationId,
                createdAt,
                now);
    }

    public SessionCaptureRecord withReleased(
            String settledCdrId,
            String reason,
            String nextCorrelationId,
            Instant now) {
        return new SessionCaptureRecord(
                sessionId,
                tenantId,
                grantId,
                decisionId,
                decisionOutcome,
                reasonCode,
                driverRef,
                hubId,
                emaid,
                currency,
                preAuthorizedAmountMinor,
                0L,
                preAuthorizedAmountMinor,
                SessionCaptureState.RELEASED,
                settledCdrId,
                null,
                0,
                receiptJws,
                reason,
                nextCorrelationId,
                createdAt,
                now);
    }
}
