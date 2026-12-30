package com.evpnc.consent.decision.fapi2;

import java.util.Objects;
import org.springframework.http.HttpStatus;

/**
 * Fail-closed domain exception for the FAPI 2.0 Mock Mobility Consent Service.
 */
public class MockMobilityConsentException extends RuntimeException {

    private final HttpStatus status;
    private final String code;

    public MockMobilityConsentException(HttpStatus status, String code, String message) {
        super(Objects.requireNonNull(message, "message must not be null"));
        this.status = Objects.requireNonNull(status, "status must not be null");
        this.code = Objects.requireNonNull(code, "code must not be null");
    }

    public HttpStatus status() {
        return status;
    }

    public String code() {
        return code;
    }
}
