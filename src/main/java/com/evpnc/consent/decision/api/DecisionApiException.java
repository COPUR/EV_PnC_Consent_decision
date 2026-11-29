package com.evpnc.consent.decision.api;

import org.springframework.http.HttpStatus;

/**
 * HTTP boundary exception mapped to RFC 9457 {@link org.springframework.http.ProblemDetail}.
 */
public class DecisionApiException extends RuntimeException {

    private final HttpStatus status;
    private final String code;

    public DecisionApiException(HttpStatus status, String code, String message) {
        super(message);
        this.status = status;
        this.code = code;
    }

    public HttpStatus status() {
        return status;
    }

    public String code() {
        return code;
    }
}
