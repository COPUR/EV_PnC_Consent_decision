package com.evpnc.consent.decision.api;

import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import com.evpnc.consent.decision.audit.AsyncDecisionAuditSink;
import com.evpnc.consent.decision.auth.LocalOidcIssuerService;
import com.evpnc.consent.decision.model.DecisionEvaluationRequest;
import com.evpnc.consent.decision.model.DecisionOutcome;
import com.evpnc.consent.decision.model.DecisionReasonCode;
import com.evpnc.consent.decision.model.DecisionResponse;
import com.evpnc.consent.decision.projection.ConsentReadModelStore;
import java.io.IOException;
import java.io.InputStream;
import java.lang.reflect.RecordComponent;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Instant;
import java.util.Arrays;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.UUID;
import java.util.stream.Collectors;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.beans.factory.annotation.Qualifier;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc;
import org.springframework.core.io.ClassPathResource;
import org.springframework.http.MediaType;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.web.bind.annotation.RequestMethod;
import org.springframework.web.servlet.mvc.method.RequestMappingInfo;
import org.springframework.web.servlet.mvc.method.annotation.RequestMappingHandlerMapping;
import org.yaml.snakeyaml.Yaml;

/**
 * Contract test preventing OpenAPI path or schema drift between {@code consent-v1.yaml}
 * and {@link DecisionController} ({@code EV-GAP-01}).
 */
@SpringBootTest
@AutoConfigureMockMvc
class OpenApiContractDriftTest {

    @Autowired
    @Qualifier("requestMappingHandlerMapping")
    private RequestMappingHandlerMapping handlerMapping;

    @Autowired
    private MockMvc mockMvc;

    @Autowired
    private ConsentReadModelStore readModelStore;

    @Autowired
    private AsyncDecisionAuditSink auditSink;

    @Autowired
    private LocalOidcIssuerService localIssuerService;

    private String bearerToken;

    @BeforeEach
    void reset() {
        readModelStore.clear();
        auditSink.clear();
        bearerToken = localIssuerService.authenticateAndIssue(
                "operator", "local-dev-operator-pass", "tr-evpnc-emsp-01", "http://localhost")
                .orElseThrow()
                .accessToken();
    }

    @Test
    @SuppressWarnings("unchecked")
    void registeredControllerPathsAndDtosMatchConsentOpenApiSpec() throws IOException {
        Map<String, Object> spec = loadOpenApiSpec();
        assertThat(spec.get("openapi")).asString().startsWith("3.1.");

        Map<String, Object> paths = (Map<String, Object>) spec.get("paths");
        assertThat(paths).containsKey("/v1/decisions/evaluate");
        Map<String, Object> evaluatePath = (Map<String, Object>) paths.get("/v1/decisions/evaluate");
        assertThat(evaluatePath).containsKey("post");
        Map<String, Object> postOp = (Map<String, Object>) evaluatePath.get("post");
        assertThat(postOp.get("operationId")).isEqualTo("evaluateConsentDecision");

        Set<String> registeredPostPaths = handlerMapping.getHandlerMethods().entrySet().stream()
                .filter(e -> e.getValue().getBeanType().equals(DecisionController.class))
                .filter(e -> e.getKey().getMethodsCondition().getMethods().contains(RequestMethod.POST))
                .map(Map.Entry::getKey)
                .flatMap(info -> extractPatterns(info).stream())
                .collect(Collectors.toSet());

        assertThat(registeredPostPaths)
                .as("DecisionController must expose canonical OpenAPI /v1/decisions/evaluate")
                .contains("/v1/decisions/evaluate");
        assertThat(registeredPostPaths)
                .as("DecisionController retains backward-compatible /v1/decisions:evaluate alias")
                .contains("/v1/decisions:evaluate");

        Map<String, Object> components = (Map<String, Object>) spec.get("components");
        Map<String, Object> schemas = (Map<String, Object>) components.get("schemas");

        Map<String, Object> reqSchema = (Map<String, Object>) schemas.get("DecisionEvaluateRequest");
        List<String> requiredReqFields = (List<String>) reqSchema.get("required");
        Map<String, Class<?>> reqFieldTypes = recordComponentTypes(DecisionEvaluationRequest.class);
        assertThat(reqFieldTypes.keySet()).containsAll(requiredReqFields);
        assertThat(reqFieldTypes.get("driverRef")).isEqualTo(String.class);
        assertThat(reqFieldTypes.get("hubId")).isEqualTo(String.class);
        assertThat(reqFieldTypes.get("purposeCode")).isEqualTo(String.class);
        assertThat(reqFieldTypes.get("requestedDataCategories")).isEqualTo(Set.class);

        Map<String, Object> respSchema = (Map<String, Object>) schemas.get("DecisionResponse");
        List<String> requiredRespFields = (List<String>) respSchema.get("required");
        Map<String, Object> respProperties = (Map<String, Object>) respSchema.get("properties");
        Map<String, Class<?>> respFieldTypes = recordComponentTypes(DecisionResponse.class);
        assertThat(respFieldTypes.keySet()).containsAll(requiredRespFields);
        assertThat(respFieldTypes.keySet()).containsAll(respProperties.keySet());
        assertThat(respFieldTypes.get("decisionId")).isEqualTo(UUID.class);
        assertThat(respFieldTypes.get("grantId")).isEqualTo(UUID.class);
        assertThat(respFieldTypes.get("safeguardId")).isEqualTo(UUID.class);
        assertThat(respFieldTypes.get("ttlSeconds")).isEqualTo(int.class);
        assertThat(respFieldTypes.get("failClosed")).isEqualTo(boolean.class);
        assertThat(respFieldTypes.get("evaluatedAt")).isEqualTo(Instant.class);
        assertThat(respFieldTypes.get("expiresAt")).isEqualTo(Instant.class);
        assertThat(respFieldTypes.get("outcome")).isEqualTo(DecisionOutcome.class);
        assertThat(respFieldTypes.get("reasonCode")).isEqualTo(DecisionReasonCode.class);
        assertThat(respFieldTypes.get("requestedDataCategories")).isEqualTo(Set.class);
    }

    private static Map<String, Class<?>> recordComponentTypes(Class<? extends Record> recordType) {
        return Arrays.stream(recordType.getRecordComponents())
                .collect(Collectors.toMap(RecordComponent::getName, RecordComponent::getType));
    }

    @Test
    void canonicalAndBackwardCompatiblePathsBothEvaluateFailClosed() throws Exception {
        String body = """
                {
                  "driverRef": "drv_contract_001",
                  "hubId": "hubject",
                  "purposeCode": "ROAMING_TOKEN_SYNC",
                  "requestedDataCategories": ["TOKEN_UID"],
                  "correlationId": "corr-openapi-parity-01"
                }
                """;

        for (String path : List.of("/v1/decisions/evaluate", "/v1/decisions:evaluate")) {
            mockMvc.perform(post(path)
                            .header("Authorization", "Bearer " + bearerToken)
                            .header("X-Tenant-Id", "tr-evpnc-emsp-01")
                            .contentType(MediaType.APPLICATION_JSON)
                            .content(body))
                    .andExpect(status().isOk())
                    .andExpect(jsonPath("$.outcome").value("DENY"))
                    .andExpect(jsonPath("$.failClosed").value(true))
                    .andExpect(jsonPath("$.reasonCode").value("NO_ACTIVE_GRANT"));
        }
    }

    private static Set<String> extractPatterns(RequestMappingInfo info) {
        if (info.getPathPatternsCondition() != null) {
            return info.getPathPatternsCondition().getPatternValues();
        }
        return Set.of();
    }

    private static Map<String, Object> loadOpenApiSpec() throws IOException {
        Yaml yaml = new Yaml();
        String configured = System.getProperty("evpnc.contracts.dir");
        if (configured != null && !configured.isBlank()) {
            Path external = Path.of(configured).resolve("openapi/consent-v1.yaml");
            if (Files.isRegularFile(external)) {
                return yaml.load(Files.readString(external, StandardCharsets.UTF_8));
            }
        }
        ClassPathResource resource = new ClassPathResource("contracts/consent-v1.yaml");
        try (InputStream in = resource.getInputStream()) {
            return yaml.load(in);
        }
    }
}
