package com.evpnc.consent.decision.outbox;

import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.header;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import com.evpnc.consent.decision.audit.AsyncDecisionAuditSink;
import com.evpnc.consent.decision.auth.LocalOidcIssuerService;
import com.evpnc.consent.decision.projection.ConsentReadModelStore;
import org.hamcrest.Matchers;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc;
import org.springframework.http.MediaType;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.ResultActions;
import org.springframework.test.web.servlet.request.MockHttpServletRequestBuilder;

@SpringBootTest @AutoConfigureMockMvc
class DecisionOutboxControllerTest {

    private static final String TENANT = "tr-evpnc-emsp-01";
    @Autowired private MockMvc mockMvc;
    @Autowired private LocalOidcIssuerService issuerService;
    @Autowired private ConsentReadModelStore readModelStore;
    @Autowired private AsyncDecisionAuditSink auditSink;
    @Autowired private OutboxRepository outboxRepository;

    private ResultActions authed(MockHttpServletRequestBuilder req, String jwt) throws Exception {
        return mockMvc.perform(req.header("Authorization", "Bearer " + jwt).header("X-Tenant-Id", TENANT));
    }

    @Test void enforcesAuthValidationAndServesDecisionOutboxEndpoints() throws Exception {
        readModelStore.clear(); auditSink.clear();
        if (outboxRepository instanceof InMemoryOutboxRepository mem) { mem.clear(); }
        String jwt = issuerService.authenticateAndIssue("operator", "local-dev-operator-pass", TENANT,
                "http://localhost").orElseThrow().accessToken();

        mockMvc.perform(get("/v1/outbox/status").header("X-Tenant-Id", TENANT)).andExpect(status().isUnauthorized())
                .andExpect(header().string("WWW-Authenticate", Matchers.containsString("Bearer")));
        mockMvc.perform(get("/v1/outbox/status").header("Authorization", "Bearer " + jwt)
                .header("X-Tenant-Id", "other")).andExpect(status().isForbidden());

        for (String h : new String[] {"hubject", "gireve"}) {
            authed(post("/v1/decisions/evaluate").contentType(MediaType.APPLICATION_JSON).content("{\"driverRef\":"
                    + "\"drv_ctrl\",\"hubId\":\"" + h + "\",\"purposeCode\":\"CHARGING-AUTHORISATION\","
                    + "\"requestedDataCategories\":[\"EMAID_CONTRACT_REF\"]}"), jwt).andExpect(status().isOk());
        }
        authed(get("/v1/outbox/status").param("driverRef", "drv_ctrl"), jwt).andExpect(status().isOk())
                .andExpect(jsonPath("$.service").value("decision")).andExpect(jsonPath("$.unpublishedCount").value(2));
        assertThat(authed(get("/v1/outbox/events").param("driverRef", "drv_ctrl")
                .param("status", "PENDING,FAILED_RETRYABLE"), jwt).andExpect(status().isOk())
                .andExpect(jsonPath("$.length()").value(2)).andReturn().getResponse().getContentAsString())
                .contains("drv_ctrl");

        authed(post("/v1/outbox/relay/pause"), jwt).andExpect(jsonPath("$.relayState").value("PAUSED"));
        authed(post("/v1/outbox/relay/resume"), jwt).andExpect(jsonPath("$.relayState").value("RUNNING"));
        authed(post("/v1/outbox/relay/flush").contentType(MediaType.APPLICATION_JSON).content("{\"maxEvents\":1}"), jwt)
                .andExpect(jsonPath("$.claimedCount").value(1));
        authed(post("/v1/outbox/relay/run-once"), jwt).andExpect(jsonPath("$.claimedCount").value(1));
        authed(post("/v1/outbox/relay/restart").contentType(MediaType.APPLICATION_JSON)
                .content("{\"flushImmediately\":false}"), jwt).andExpect(jsonPath("$.generation").isNumber());

        authed(get("/v1/outbox/events").param("status", "BOGUS"), jwt).andExpect(status().isBadRequest())
                .andExpect(jsonPath("$.code").value("INVALID_OUTBOX_STATUS"));
        authed(get("/v1/outbox/status").param("aggregateId", "bad"), jwt).andExpect(status().isBadRequest())
                .andExpect(jsonPath("$.code").value("INVALID_UUID"));
        authed(post("/v1/outbox/relay/flush").contentType(MediaType.APPLICATION_JSON).content("{bad"), jwt)
                .andExpect(status().isBadRequest()).andExpect(jsonPath("$.code").value("INVALID_JSON"));
        authed(post("/v1/outbox/relay/flush").contentType(MediaType.APPLICATION_JSON)
                .content("{\"maxEvents\":\"nan\"}"), jwt).andExpect(status().isBadRequest())
                .andExpect(jsonPath("$.code").value("INVALID_PARAMETER"));
        mockMvc.perform(get("/v1/outbox/status").header("Authorization", "Bearer " + jwt).header("X-Tenant-Id", " "))
                .andExpect(status().isBadRequest()).andExpect(jsonPath("$.code").value("TENANT_HEADER_BLANK"));
    }
}
