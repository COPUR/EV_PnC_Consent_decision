package com.evpnc.consent.decision.api;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.content;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.header;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import com.evpnc.consent.decision.auth.LocalOidcIssuerService;
import com.sun.net.httpserver.HttpServer;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.time.Clock;
import java.util.concurrent.atomic.AtomicReference;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc;
import org.springframework.http.MediaType;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.setup.MockMvcBuilders;

/**
 * Tests for {@link OperatorCommerceProxyController} covering Bearer JWT & tenant enforcement,
 * SSRF/path guards, fail-closed 503 states, header/query forwarding, and error passthrough.
 */
@SpringBootTest
@AutoConfigureMockMvc
class OperatorCommerceProxyControllerTest {

    private static final String TENANT = "tr-evpnc-emsp-01";

    @Autowired
    private MockMvc mockMvc;

    @Autowired
    private LocalOidcIssuerService localIssuerService;

    @Test
    void rejectsUnauthenticatedAndDpopAndTenantMismatchAndFailsClosedWhenUnconfigured() throws Exception {
        for (String path : new String[] {"/v1/operator/payments", "/v1/operator/invoices"}) {
            mockMvc.perform(get(path).header("X-Tenant-Id", TENANT))
                    .andExpect(status().isUnauthorized())
                    .andExpect(header().string("WWW-Authenticate",
                            org.hamcrest.Matchers.containsString("Bearer")));
        }
        mockMvc.perform(post("/v1/operator/payments/authorize")
                        .header("Authorization", "DPoP fake-proof")
                        .header("X-Tenant-Id", TENANT)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{}"))
                .andExpect(status().isUnauthorized())
                .andExpect(header().string("WWW-Authenticate",
                        org.hamcrest.Matchers.containsString("Bearer")));

        LocalOidcIssuerService.TokenResponse token = localIssuerService.authenticateAndIssue(
                        "operator", "local-dev-operator-pass", TENANT, "http://localhost")
                .orElseThrow();
        assertThat(token.scope().split("\\s+")).contains(
                "payments:read", "payments:write", "invoices:read", "invoices:write");

        mockMvc.perform(get("/v1/operator/payments")
                        .header("Authorization", "Bearer " + token.accessToken())
                        .header("X-Tenant-Id", "other-tenant"))
                .andExpect(status().isForbidden())
                .andExpect(jsonPath("$.code").value("TENANT_MISMATCH"));

        mockMvc.perform(post("/v1/operator/payments/authorize")
                        .header("Authorization", "Bearer " + token.accessToken())
                        .header("X-Tenant-Id", TENANT)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{}"))
                .andExpect(status().isServiceUnavailable())
                .andExpect(jsonPath("$.code").value("PAYMENTS_NOT_CONFIGURED"));

        mockMvc.perform(get("/v1/operator/invoices")
                        .header("Authorization", "Bearer " + token.accessToken())
                        .header("X-Tenant-Id", TENANT))
                .andExpect(status().isServiceUnavailable())
                .andExpect(jsonPath("$.code").value("INVOICING_NOT_CONFIGURED"));
    }

    @Test
    void validatesBaseUrlsAgainstNonHttpSchemesAndInvalidUris() {
        assertThatThrownBy(() -> new OperatorCommerceProxyController("ftp://127.0.0.1:8080", "", 2000L, 2000L))
                .isInstanceOf(IllegalStateException.class);
        assertThatThrownBy(() -> new OperatorCommerceProxyController("", "http://", 2000L, 2000L))
                .isInstanceOf(IllegalStateException.class);
        assertThatThrownBy(() -> new OperatorCommerceProxyController("not a valid uri", "", 2000L, 2000L))
                .isInstanceOf(IllegalStateException.class);
    }

    @Test
    void forwardsPaymentsAndInvoicingRoutesAndPreservesErrorsAndBlocksRedirects() throws Exception {
        AtomicReference<String> lastMethod = new AtomicReference<>();
        AtomicReference<String> lastPathAndQuery = new AtomicReference<>();
        AtomicReference<String> lastAuth = new AtomicReference<>();
        AtomicReference<String> lastTenant = new AtomicReference<>();
        AtomicReference<String> lastIdem = new AtomicReference<>();
        AtomicReference<String> lastCorr = new AtomicReference<>();
        AtomicReference<String> lastTrace = new AtomicReference<>();
        AtomicReference<String> lastBody = new AtomicReference<>();

        HttpServer server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        server.createContext("/", exchange -> {
            lastMethod.set(exchange.getRequestMethod());
            String rawQuery = exchange.getRequestURI().getRawQuery();
            String path = exchange.getRequestURI().getRawPath();
            lastPathAndQuery.set(path + (rawQuery != null ? "?" + rawQuery : ""));
            lastAuth.set(exchange.getRequestHeaders().getFirst("Authorization"));
            lastTenant.set(exchange.getRequestHeaders().getFirst("X-Tenant-Id"));
            lastIdem.set(exchange.getRequestHeaders().getFirst("Idempotency-Key"));
            lastCorr.set(exchange.getRequestHeaders().getFirst("X-Correlation-Id"));
            lastTrace.set(exchange.getRequestHeaders().getFirst("traceparent"));
            lastBody.set(new String(exchange.getRequestBody().readAllBytes(), StandardCharsets.UTF_8));

            int statusCode = 200;
            String contentType = "application/json";
            String resp = "[]";
            if ("/v1/payments/authorize".equals(path)) {
                statusCode = 201;
                exchange.getResponseHeaders().add("Location", "/v1/payments/pay-1");
                exchange.getResponseHeaders().add("ETag", "\"v1\"");
                resp = "{\"paymentId\":\"pay-1\",\"state\":\"AUTHORIZED\"}";
            } else if ("/v1/payments/cdrs".equals(path) && lastBody.get().contains("EXCEED")) {
                statusCode = 422;
                contentType = "application/problem+json";
                resp = "{\"code\":\"SPEND_CAP_EXCEEDED\",\"detail\":\"Daily cap exceeded\"}";
            } else if ("/v1/payments/cdrs".equals(path)) {
                resp = "{\"paymentId\":\"pay-1\",\"state\":\"CAPTURED\",\"attemptCount\":1}";
            } else if ("/v1/payments/pay-redirect".equals(path)) {
                statusCode = 302;
                exchange.getResponseHeaders().add("Location", "http://169.254.169.254/latest/meta-data/");
                resp = "";
            } else if ("/v1/payments/pay-missing".equals(path) || "/v1/invoices/pay-missing".equals(path)) {
                statusCode = 404;
                resp = "{\"code\":\"NOT_FOUND\"}";
            } else if ("/v1/payments/drivers/d-1/spend".equals(path)) {
                resp = "{\"driverRef\":\"d-1\",\"spentMinor\":39000,\"currency\":\"TRY\"}";
            } else if (path.startsWith("/v1/payments/outbox/relay/") || path.startsWith("/v1/invoices/outbox/relay/")) {
                resp = "{\"unpublishedCount\":0}";
            } else if ("/v1/invoices".equals(path) && rawQuery != null && rawQuery.contains("empty")) {
                resp = "[]";
            } else if ("/v1/invoices".equals(path)) {
                resp = "[{\"invoiceId\":\"GIB-pay-1\",\"paymentId\":\"pay-1\",\"state\":\"ISSUED\"}]";
            } else if ("/v1/invoices/pay-1".equals(path)) {
                resp = "{\"invoiceId\":\"GIB-pay-1\",\"paymentId\":\"pay-1\",\"state\":\"ISSUED\"}";
            }
            byte[] bytes = resp.getBytes(StandardCharsets.UTF_8);
            exchange.getResponseHeaders().add("Content-Type", contentType);
            exchange.getResponseHeaders().add("X-Correlation-Id", "corr-upstream");
            exchange.sendResponseHeaders(statusCode, bytes.length);
            exchange.getResponseBody().write(bytes);
            exchange.close();
        });
        server.start();
        String baseUrl = "http://127.0.0.1:" + server.getAddress().getPort() + "/";
        OperatorCommerceProxyController controller = new OperatorCommerceProxyController(
                baseUrl, baseUrl, 2000L, 2000L);
        MockMvc standalone = MockMvcBuilders.standaloneSetup(controller)
                .setControllerAdvice(new DecisionExceptionHandler(Clock.systemUTC()))
                .build();

        try {
            standalone.perform(post("/v1/operator/payments/authorize")
                            .header("Authorization", "Bearer tok-1")
                            .header("X-Tenant-Id", TENANT)
                            .header("Idempotency-Key", "idem-1")
                            .header("X-Correlation-Id", "corr-1")
                            .header("traceparent", "00-abc-def-01")
                            .contentType(MediaType.APPLICATION_JSON)
                            .content("{\"driverRef\":\"d-1\"}"))
                    .andExpect(status().isCreated())
                    .andExpect(header().string("Location", "/v1/payments/pay-1"))
                    .andExpect(header().string("ETag", "\"v1\""))
                    .andExpect(header().string("X-Correlation-Id", "corr-upstream"))
                    .andExpect(jsonPath("$.paymentId").value("pay-1"));
            assertThat(lastMethod.get()).isEqualTo("POST");
            assertThat(lastPathAndQuery.get()).isEqualTo("/v1/payments/authorize");
            assertThat(lastAuth.get()).isEqualTo("Bearer tok-1");
            assertThat(lastTenant.get()).isEqualTo(TENANT);
            assertThat(lastIdem.get()).isEqualTo("idem-1");
            assertThat(lastCorr.get()).isEqualTo("corr-1");
            assertThat(lastTrace.get()).isEqualTo("00-abc-def-01");

            standalone.perform(post("/v1/operator/payments/cdrs")
                            .header("X-Tenant-Id", TENANT)
                            .contentType(MediaType.APPLICATION_JSON)
                            .content("{\"paymentId\":\"pay-1\",\"cdrId\":\"CDR-1\"}"))
                    .andExpect(status().isOk())
                    .andExpect(jsonPath("$.state").value("CAPTURED"));
            standalone.perform(post("/v1/operator/payments/cdrs")
                            .header("X-Tenant-Id", TENANT)
                            .contentType(MediaType.APPLICATION_JSON)
                            .content("{\"cdrId\":\"EXCEED\"}"))
                    .andExpect(status().is(422))
                    .andExpect(jsonPath("$.code").value("SPEND_CAP_EXCEEDED"));

            standalone.perform(get("/v1/operator/payments")
                            .header("X-Tenant-Id", TENANT)
                            .param("driverRef", "d 1")
                            .param("cdrId", "CDR-1"))
                    .andExpect(status().isOk());
            assertThat(lastPathAndQuery.get()).isEqualTo("/v1/payments?driverRef=d+1&cdrId=CDR-1");

            standalone.perform(get("/v1/operator/payments/pay-missing").header("X-Tenant-Id", TENANT))
                    .andExpect(status().isNotFound()).andExpect(jsonPath("$.code").value("NOT_FOUND"));
            standalone.perform(get("/v1/operator/payments/pay-redirect").header("X-Tenant-Id", TENANT))
                    .andExpect(status().isFound());
            standalone.perform(get("/v1/operator/payments/..").header("X-Tenant-Id", TENANT))
                    .andExpect(status().isBadRequest()).andExpect(jsonPath("$.code").value("INVALID_PATH_PARAMETER"));

            standalone.perform(get("/v1/operator/payments/drivers/d-1/spend")
                            .header("X-Tenant-Id", TENANT).param("date", "2026-12-07"))
                    .andExpect(status().isOk()).andExpect(jsonPath("$.spentMinor").value(39000));
            assertThat(lastPathAndQuery.get()).isEqualTo("/v1/payments/drivers/d-1/spend?date=2026-12-07");

            standalone.perform(get("/v1/operator/payments/outbox/events")
                            .header("X-Tenant-Id", TENANT).param("topic", "t").param("status", "PENDING")
                            .param("aggregateId", "pay-1").param("driverRef", "d-1").param("limit", "10"))
                    .andExpect(status().isOk());
            standalone.perform(get("/v1/operator/payments/outbox/status")
                            .header("X-Tenant-Id", TENANT).param("driverRef", "d-1"))
                    .andExpect(status().isOk());

            standalone.perform(get("/v1/operator/invoices")
                            .header("X-Tenant-Id", TENANT).param("driverRef", "empty"))
                    .andExpect(status().isOk()).andExpect(content().json("[]"));
            standalone.perform(get("/v1/operator/invoices")
                            .header("X-Tenant-Id", TENANT)
                            .param("driverRef", "d-1").param("cdrId", "CDR-1").param("paymentId", "pay-1"))
                    .andExpect(status().isOk()).andExpect(jsonPath("$[0].invoiceId").value("GIB-pay-1"));
            standalone.perform(get("/v1/operator/invoices/pay-1").header("X-Tenant-Id", TENANT))
                    .andExpect(status().isOk()).andExpect(jsonPath("$.invoiceId").value("GIB-pay-1"));
            standalone.perform(get("/v1/operator/invoices/pay-missing").header("X-Tenant-Id", TENANT))
                    .andExpect(status().isNotFound());
            standalone.perform(get("/v1/operator/invoices/outbox/events")
                            .header("X-Tenant-Id", TENANT).param("limit", "25"))
                    .andExpect(status().isOk());
            standalone.perform(get("/v1/operator/invoices/outbox/status")
                            .header("X-Tenant-Id", TENANT).param("aggregateId", "pay-1"))
                    .andExpect(status().isOk());

            for (String action : new String[] {"pause", "resume", "flush", "run-once", "restart"}) {
                standalone.perform(post("/v1/operator/payments/outbox/relay/" + action)
                                .header("X-Tenant-Id", TENANT)).andExpect(status().isOk());
                assertThat(lastPathAndQuery.get()).isEqualTo("run-once".equals(action)
                        ? "/v1/payments/outbox/relay/flush" : "/v1/payments/outbox/relay/" + action);
                standalone.perform(post("/v1/operator/invoices/outbox/relay/" + action)
                                .header("X-Tenant-Id", TENANT)).andExpect(status().isOk());
                assertThat(lastPathAndQuery.get()).isEqualTo("run-once".equals(action)
                        ? "/v1/invoices/outbox/relay/flush" : "/v1/invoices/outbox/relay/" + action);
            }
            standalone.perform(post("/v1/operator/payments/outbox/relay/bogus").header("X-Tenant-Id", TENANT))
                    .andExpect(status().isNotFound()).andExpect(jsonPath("$.code").value("UNKNOWN_RELAY_ACTION"));
            standalone.perform(get("/v1/operator/payments/drivers/drv:01/spend")
                            .header("X-Tenant-Id", TENANT).param("currency", "EUR"))
                    .andExpect(status().isOk());
            assertThat(lastPathAndQuery.get()).isEqualTo("/v1/payments/drivers/drv:01/spend?currency=EUR");
            standalone.perform(get("/v1/operator/payments").header("X-Tenant-Id", "  "))
                    .andExpect(status().isBadRequest()).andExpect(jsonPath("$.code").value("TENANT_HEADER_BLANK"));
        } finally {
            server.stop(0);
        }

        standalone.perform(get("/v1/operator/payments").header("X-Tenant-Id", TENANT))
                .andExpect(status().isServiceUnavailable())
                .andExpect(jsonPath("$.code").value("PAYMENTS_UNREACHABLE"));
        standalone.perform(get("/v1/operator/invoices").header("X-Tenant-Id", TENANT))
                .andExpect(status().isServiceUnavailable())
                .andExpect(jsonPath("$.code").value("INVOICING_UNREACHABLE"));
        controller.close();
    }
}
