package com.evpnc.consent.decision.web;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import org.junit.jupiter.api.Test;
import org.springframework.mock.web.MockFilterChain;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.mock.web.MockHttpServletResponse;

class ApiObservabilityAndSunsetFilterTest {

    private final ApiObservabilityAndSunsetFilter filter = new ApiObservabilityAndSunsetFilter();

    @Test
    void attachesCorrelationAndRfc8594SunsetOnLegacyAlias() throws Exception {
        MockHttpServletRequest req = new MockHttpServletRequest("POST", "/api/v1/decisions/evaluate");
        MockHttpServletResponse res = new MockHttpServletResponse();
        filter.doFilter(req, res, new MockFilterChain());

        assertEquals("true", res.getHeader("Deprecation"));
        assertEquals(ApiObservabilityAndSunsetFilter.SUNSET_DATE, res.getHeader("Sunset"));
        assertTrue(res.getHeader("Link").contains("</v1/decisions/evaluate>; rel=\"sunset\""));
        assertNotNull(res.getHeader("X-Request-ID"));
        assertTrue(res.getHeader("traceparent").startsWith("00-"));
    }

    @Test
    void preservesCallerHeadersWithoutSunsetOnCanonicalPath() throws Exception {
        MockHttpServletRequest req = new MockHttpServletRequest("POST", "/v1/decisions/evaluate");
        req.addHeader("X-Request-ID", "pdp-req-1");
        MockHttpServletResponse res = new MockHttpServletResponse();
        filter.doFilter(req, res, new MockFilterChain());

        assertNull(res.getHeader("Deprecation"));
        assertEquals("pdp-req-1", res.getHeader("X-Request-ID"));
    }
}
