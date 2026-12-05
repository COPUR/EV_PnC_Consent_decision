package com.evpnc.consent.decision.web;

import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import java.io.IOException;
import java.security.SecureRandom;
import java.util.UUID;
import org.springframework.stereotype.Component;
import org.springframework.web.filter.OncePerRequestFilter;

/**
 * Propagates X-Request-ID and W3C traceparent headers on every PDP response
 * and attaches RFC 8594 Deprecation/Sunset headers on legacy /api/v1/ alias paths.
 */
@Component
public class ApiObservabilityAndSunsetFilter extends OncePerRequestFilter {

    public static final String REQUEST_ID_HEADER = "X-Request-ID";
    public static final String TRACEPARENT_HEADER = "traceparent";
    public static final String SUNSET_DATE = "Wed, 30 Jun 2027 23:59:59 GMT";
    private static final SecureRandom RNG = new SecureRandom();

    @Override
    protected void doFilterInternal(
            HttpServletRequest request,
            HttpServletResponse response,
            FilterChain filterChain) throws ServletException, IOException {
        String reqId = request.getHeader(REQUEST_ID_HEADER);
        if (reqId == null || reqId.isBlank()) {
            reqId = UUID.randomUUID().toString();
        }
        String traceparent = request.getHeader(TRACEPARENT_HEADER);
        if (traceparent == null || traceparent.isBlank()) {
            traceparent = nextTraceparent();
        }
        response.setHeader(REQUEST_ID_HEADER, reqId);
        response.setHeader(TRACEPARENT_HEADER, traceparent);

        String uri = request.getRequestURI();
        if (uri != null && uri.startsWith("/api/v1/")) {
            response.setHeader("Deprecation", "true");
            response.setHeader("Sunset", SUNSET_DATE);
            response.addHeader("Link", "</v1/decisions/evaluate>; rel=\"sunset\"");
        }
        filterChain.doFilter(request, response);
    }

    private static String nextTraceparent() {
        byte[] trace = new byte[16];
        byte[] span = new byte[8];
        RNG.nextBytes(trace);
        RNG.nextBytes(span);
        return "00-" + toHex(trace) + "-" + toHex(span) + "-01";
    }

    private static String toHex(byte[] data) {
        StringBuilder sb = new StringBuilder(data.length * 2);
        for (byte b : data) {
            sb.append(Character.forDigit((b >> 4) & 0xF, 16));
            sb.append(Character.forDigit(b & 0xF, 16));
        }
        return sb.toString();
    }
}
