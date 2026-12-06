package com.evpnc.consent.decision.api;

import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.header;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import com.evpnc.consent.decision.auth.LocalOidcIssuerService;
import com.sun.net.httpserver.HttpServer;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.time.Clock;
import java.util.UUID;
import java.util.concurrent.atomic.AtomicReference;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc;
import org.springframework.http.MediaType;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.setup.MockMvcBuilders;

/**
 * Tests for {@link OperatorRegistryProxyController} covering Bearer auth, fail-closed 503 states,
 * header forwarding, query parameter passthrough, and upstream status/body preservation.
 */
@SpringBootTest
@AutoConfigureMockMvc
class OperatorRegistryProxyControllerTest {

    private static final String TENANT = "tr-evpnc-emsp-01";

    @Autowired
    private MockMvc mockMvc;

    @Autowired
    private LocalOidcIssuerService localIssuerService;

    @Test
    void rejectsUnauthenticatedAndFailsClosedWhenRegistryBaseUrlIsBlank() throws Exception {
        mockMvc.perform(post("/v1/operator/grants")
                        .header("X-Tenant-Id", TENANT)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{}"))
                .andExpect(status().isUnauthorized())
                .andExpect(header().string("WWW-Authenticate", org.hamcrest.Matchers.containsString("Bearer")));

        String jwt = localIssuerService.authenticateAndIssue(
                "operator", "local-dev-operator-pass", TENANT, "http://localhost")
                .orElseThrow()
                .accessToken();

        mockMvc.perform(post("/v1/operator/grants")
                        .header("Authorization", "Bearer " + jwt)
                        .header("X-Tenant-Id", TENANT)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{}"))
                .andExpect(status().isServiceUnavailable())
                .andExpect(jsonPath("$.code").value("REGISTRY_NOT_CONFIGURED"));

        mockMvc.perform(get("/v1/operator/propagation/tasks")
                        .header("Authorization", "Bearer " + jwt)
                        .header("X-Tenant-Id", TENANT))
                .andExpect(status().isServiceUnavailable())
                .andExpect(jsonPath("$.code").value("REGISTRY_NOT_CONFIGURED"));

        // Default partner webhook receiver is also fail-closed (disabled).
        mockMvc.perform(post("/v1/partner-webhooks/hubject/revocations")
                        .header("Authorization", "Bearer " + jwt)
                        .header("X-Tenant-Id", TENANT)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"grantId\":\"" + UUID.randomUUID() + "\"}"))
                .andExpect(status().isServiceUnavailable())
                .andExpect(jsonPath("$.code").value("PARTNER_RECEIVER_DISABLED"));
    }

    @Test
    void forwardsAllFiveRoutesWithHeadersAndPassesThroughStatusAndErrors() throws Exception {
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
            String query = exchange.getRequestURI().getRawQuery();
            lastPathAndQuery.set(exchange.getRequestURI().getRawPath()
                    + (query != null ? "?" + query : ""));
            lastAuth.set(exchange.getRequestHeaders().getFirst("Authorization"));
            lastTenant.set(exchange.getRequestHeaders().getFirst("X-Tenant-Id"));
            lastIdem.set(exchange.getRequestHeaders().getFirst("Idempotency-Key"));
            lastCorr.set(exchange.getRequestHeaders().getFirst("X-Correlation-Id"));
            lastTrace.set(exchange.getRequestHeaders().getFirst("traceparent"));
            lastBody.set(new String(exchange.getRequestBody().readAllBytes(), StandardCharsets.UTF_8));

            byte[] resp;
            int statusCode;
            if (exchange.getRequestURI().getRawPath().endsWith("/dispatch")) {
                statusCode = 200;
                resp = "{\"processedCount\":2,\"deliveredCount\":1}".getBytes(StandardCharsets.UTF_8);
            } else if (exchange.getRequestURI().getRawPath().contains("/grants/00000000-0000-0000-0000-000000000099")) {
                statusCode = 404;
                resp = "{\"code\":\"GRANT_NOT_FOUND\"}".getBytes(StandardCharsets.UTF_8);
            } else if ("POST".equals(exchange.getRequestMethod())
                    && "/v1/grants".equals(exchange.getRequestURI().getRawPath())) {
                statusCode = 201;
                exchange.getResponseHeaders().add("Location", "/v1/grants/123");
                exchange.getResponseHeaders().add("ETag", "\"v1\"");
                resp = "{\"grantId\":\"11111111-1111-1111-1111-111111111111\"}".getBytes(StandardCharsets.UTF_8);
            } else {
                statusCode = 200;
                resp = "[]".getBytes(StandardCharsets.UTF_8);
            }
            exchange.getResponseHeaders().add("Content-Type", "application/json");
            exchange.getResponseHeaders().add("X-Correlation-Id", "corr-upstream");
            exchange.sendResponseHeaders(statusCode, resp.length);
            exchange.getResponseBody().write(resp);
            exchange.close();
        });
        server.start();
        int port = server.getAddress().getPort();

        OperatorRegistryProxyController controller = new OperatorRegistryProxyController(
                "http://127.0.0.1:" + port + "/", 2000L);
        MockMvc standalone = MockMvcBuilders.standaloneSetup(controller)
                .setControllerAdvice(new DecisionExceptionHandler(Clock.systemUTC()))
                .build();

        try {
            // 1. POST /v1/operator/grants
            standalone.perform(post("/v1/operator/grants")
                            .header("Authorization", "Bearer tok-1")
                            .header("X-Tenant-Id", TENANT)
                            .header("Idempotency-Key", "idem-1")
                            .header("X-Correlation-Id", "corr-1")
                            .header("traceparent", "00-abc-def-01")
                            .contentType(MediaType.APPLICATION_JSON)
                            .content("{\"driverRef\":\"drv_1\"}"))
                    .andExpect(status().isCreated())
                    .andExpect(header().string("Location", "/v1/grants/123"))
                    .andExpect(header().string("ETag", "\"v1\""))
                    .andExpect(header().string("X-Correlation-Id", "corr-upstream"))
                    .andExpect(jsonPath("$.grantId").value("11111111-1111-1111-1111-111111111111"));

            assertThat(lastMethod.get()).isEqualTo("POST");
            assertThat(lastPathAndQuery.get()).isEqualTo("/v1/grants");
            assertThat(lastAuth.get()).isEqualTo("Bearer tok-1");
            assertThat(lastTenant.get()).isEqualTo(TENANT);
            assertThat(lastIdem.get()).isEqualTo("idem-1");
            assertThat(lastCorr.get()).isEqualTo("corr-1");
            assertThat(lastTrace.get()).isEqualTo("00-abc-def-01");
            assertThat(lastBody.get()).contains("drv_1");

            // 2. GET /v1/operator/grants
            standalone.perform(get("/v1/operator/grants")
                            .header("Authorization", "Bearer tok-1")
                            .header("X-Tenant-Id", TENANT)
                            .param("driverRef", "drv 1")
                            .param("hubId", "hubject"))
                    .andExpect(status().isOk());
            assertThat(lastPathAndQuery.get()).isEqualTo("/v1/grants?driverRef=drv+1&hubId=hubject");

            // 3. POST /v1/operator/grants/{grantId}/revoke (404 passthrough + bad UUID check)
            standalone.perform(post("/v1/operator/grants/00000000-0000-0000-0000-000000000099/revoke")
                            .header("X-Tenant-Id", TENANT)
                            .contentType(MediaType.APPLICATION_JSON)
                            .content("{\"reasonCode\":\"USER_WITHDREW_CONSENT\"}"))
                    .andExpect(status().isNotFound())
                    .andExpect(jsonPath("$.code").value("GRANT_NOT_FOUND"));

            standalone.perform(post("/v1/operator/grants/not-a-uuid/revoke")
                            .header("X-Tenant-Id", TENANT))
                    .andExpect(status().isBadRequest())
                    .andExpect(jsonPath("$.code").value("INVALID_GRANT_ID"));

            // 4. GET /v1/operator/propagation/tasks
            standalone.perform(get("/v1/operator/propagation/tasks")
                            .header("X-Tenant-Id", TENANT)
                            .param("hubId", "gireve")
                            .param("status", "ESCALATED"))
                    .andExpect(status().isOk());
            assertThat(lastPathAndQuery.get()).isEqualTo("/v1/propagation/tasks?hubId=gireve&status=ESCALATED");

            // 5. POST /v1/operator/propagation/dispatch
            standalone.perform(post("/v1/operator/propagation/dispatch")
                            .header("X-Tenant-Id", TENANT))
                    .andExpect(status().isOk())
                    .andExpect(jsonPath("$.processedCount").value(2));
            assertThat(lastBody.get()).isEqualTo("{}");

            // Blank X-Tenant-Id -> 400
            standalone.perform(get("/v1/operator/grants")
                            .header("X-Tenant-Id", "   "))
                    .andExpect(status().isBadRequest())
                    .andExpect(jsonPath("$.code").value("TENANT_HEADER_BLANK"));

            // 6. Outbox proxy routes: events, status, pause, resume, flush, run-once, restart, unknown
            standalone.perform(get("/v1/operator/outbox/events").header("Authorization", "Bearer tok-1")
                            .header("X-Tenant-Id", TENANT).param("driverRef", "drv_1").param("limit", "25"))
                    .andExpect(status().isOk());
            assertThat(lastPathAndQuery.get()).contains("/v1/outbox/events?").contains("limit=25");

            standalone.perform(get("/v1/operator/outbox/status").header("X-Tenant-Id", TENANT)
                            .param("driverRef", "drv_1")).andExpect(status().isOk());
            assertThat(lastPathAndQuery.get()).isEqualTo("/v1/outbox/status?driverRef=drv_1");

            for (String action : new String[] {"pause", "resume", "flush", "run-once", "restart"}) {
                standalone.perform(post("/v1/operator/outbox/relay/" + action)
                                .header("Authorization", "Bearer tok-1").header("X-Tenant-Id", TENANT)
                                .contentType(MediaType.APPLICATION_JSON).content("{}")).andExpect(status().isOk());
                assertThat(lastPathAndQuery.get()).isEqualTo("run-once".equals(action)
                        ? "/v1/outbox/relay/flush" : "/v1/outbox/relay/" + action);
            }
            standalone.perform(post("/v1/operator/outbox/relay/bogus").header("X-Tenant-Id", TENANT))
                    .andExpect(status().isNotFound()).andExpect(jsonPath("$.code").value("UNKNOWN_RELAY_ACTION"));
        } finally {
            server.stop(0);
        }

        // Closed port -> 503 REGISTRY_UNREACHABLE
        standalone.perform(post("/v1/operator/propagation/dispatch")
                        .header("X-Tenant-Id", TENANT)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{}"))
                .andExpect(status().isServiceUnavailable())
                .andExpect(jsonPath("$.code").value("REGISTRY_UNREACHABLE"));

        controller.close();
    }
}
