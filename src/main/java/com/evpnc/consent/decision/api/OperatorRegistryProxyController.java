package com.evpnc.consent.decision.api;

import jakarta.annotation.PreDestroy;
import jakarta.servlet.http.HttpServletRequest;
import java.io.IOException;
import java.net.URI;
import java.net.URLEncoder;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.Objects;
import java.util.UUID;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestHeader;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

/**
 * Same-origin Operator UI reverse proxy forwarding grant and propagation requests
 * to {@code EV_PnC_Consent_registry} while preserving {@link BearerJwtAuthFilter} enforcement.
 */
@RestController
@RequestMapping("/v1/operator")
public class OperatorRegistryProxyController {

    private static final String HEADER_IDEMPOTENCY_KEY = "Idempotency-Key";

    private final String registryBaseUrl;
    private final long timeoutMs;
    private final HttpClient httpClient;

    @Autowired
    public OperatorRegistryProxyController(
            @Value("${evpnc.registry.base-url:}") String registryBaseUrl,
            @Value("${evpnc.registry.timeout-ms:8000}") long timeoutMs) {
        String trimmed = registryBaseUrl == null ? "" : registryBaseUrl.trim();
        while (trimmed.endsWith("/")) {
            trimmed = trimmed.substring(0, trimmed.length() - 1);
        }
        this.registryBaseUrl = trimmed;
        this.timeoutMs = Math.max(500L, Math.min(30_000L, timeoutMs));
        this.httpClient = HttpClient.newBuilder()
                .connectTimeout(Duration.ofMillis(this.timeoutMs))
                .followRedirects(HttpClient.Redirect.NEVER)
                .build();
    }

    @PreDestroy
    public void close() {
        httpClient.close();
    }

    @PostMapping("/grants")
    public ResponseEntity<String> createGrant(
            @RequestHeader(DecisionController.HEADER_TENANT_ID) String tenantId,
            @RequestBody(required = false) String body,
            HttpServletRequest request) {
        return forward("POST", "/v1/grants", null, tenantId, body, request);
    }

    @GetMapping("/grants")
    public ResponseEntity<String> listGrants(
            @RequestHeader(DecisionController.HEADER_TENANT_ID) String tenantId,
            @RequestParam(required = false) String driverRef,
            @RequestParam(required = false) String hubId,
            HttpServletRequest request) {
        List<String> params = new ArrayList<>();
        addQueryParam(params, "driverRef", driverRef);
        addQueryParam(params, "hubId", hubId);
        return forward("GET", "/v1/grants", params, tenantId, null, request);
    }

    @PostMapping("/grants/{grantId}/revoke")
    public ResponseEntity<String> revokeGrant(
            @RequestHeader(DecisionController.HEADER_TENANT_ID) String tenantId,
            @PathVariable String grantId,
            @RequestBody(required = false) String body,
            HttpServletRequest request) {
        UUID parsedId = parseUuid(grantId);
        return forward("POST", "/v1/grants/" + parsedId + "/revoke", null, tenantId, body, request);
    }

    @GetMapping("/propagation/tasks")
    public ResponseEntity<String> listPropagationTasks(
            @RequestHeader(DecisionController.HEADER_TENANT_ID) String tenantId,
            @RequestParam(required = false) String hubId,
            @RequestParam(required = false) String status,
            @RequestParam(required = false) String grantId,
            HttpServletRequest request) {
        List<String> params = new ArrayList<>();
        addQueryParam(params, "hubId", hubId);
        addQueryParam(params, "status", status);
        addQueryParam(params, "grantId", grantId);
        return forward("GET", "/v1/propagation/tasks", params, tenantId, null, request);
    }

    @PostMapping("/propagation/dispatch")
    public ResponseEntity<String> dispatchPropagation(
            @RequestHeader(DecisionController.HEADER_TENANT_ID) String tenantId,
            @RequestBody(required = false) String body,
            HttpServletRequest request) {
        return forward("POST", "/v1/propagation/dispatch", null, tenantId, body, request);
    }

    @GetMapping("/outbox/events")
    public ResponseEntity<String> listOutboxEvents(@RequestHeader(DecisionController.HEADER_TENANT_ID) String tenantId,
            @RequestParam(required = false) String topic, @RequestParam(required = false) String status,
            @RequestParam(required = false) String aggregateId, @RequestParam(required = false) String driverRef,
            @RequestParam(required = false) Integer limit, HttpServletRequest request) {
        List<String> p = new ArrayList<>();
        addQueryParam(p, "topic", topic); addQueryParam(p, "status", status);
        addQueryParam(p, "aggregateId", aggregateId); addQueryParam(p, "driverRef", driverRef);
        if (limit != null) { addQueryParam(p, "limit", Integer.toString(limit)); }
        return forward("GET", "/v1/outbox/events", p, tenantId, null, request);
    }

    @GetMapping("/outbox/status")
    public ResponseEntity<String> getOutboxStatus(@RequestHeader(DecisionController.HEADER_TENANT_ID) String tenantId,
            @RequestParam(required = false) String driverRef, @RequestParam(required = false) String aggregateId,
            HttpServletRequest request) {
        List<String> p = new ArrayList<>();
        addQueryParam(p, "driverRef", driverRef); addQueryParam(p, "aggregateId", aggregateId);
        return forward("GET", "/v1/outbox/status", p, tenantId, null, request);
    }

    @PostMapping("/outbox/relay/{action}")
    public ResponseEntity<String> controlOutboxRelay(
            @RequestHeader(DecisionController.HEADER_TENANT_ID) String tenantId, @PathVariable String action,
            @RequestBody(required = false) String body, HttpServletRequest request) {
        String target = switch (action) {
            case "pause", "resume", "flush", "restart" -> action; case "run-once" -> "flush";
            default -> throw new DecisionApiException(
                    HttpStatus.NOT_FOUND, "UNKNOWN_RELAY_ACTION", "Unsupported outbox relay action: " + action);
        };
        return forward("POST", "/v1/outbox/relay/" + target, null, tenantId, body, request);
    }

    private ResponseEntity<String> forward(
            String method,
            String path,
            List<String> queryParams,
            String tenantId,
            String body,
            HttpServletRequest request) {
        if (tenantId == null || tenantId.isBlank()) {
            throw new DecisionApiException(
                    HttpStatus.BAD_REQUEST,
                    "TENANT_HEADER_BLANK",
                    "X-Tenant-Id header must not be blank");
        }
        if (registryBaseUrl.isBlank()) {
            throw new DecisionApiException(
                    HttpStatus.SERVICE_UNAVAILABLE,
                    "REGISTRY_NOT_CONFIGURED",
                    "CON_REGISTRY_BASE_URL is not configured");
        }

        StringBuilder targetUrl = new StringBuilder(registryBaseUrl).append(path);
        if (queryParams != null && !queryParams.isEmpty()) {
            targetUrl.append('?').append(String.join("&", queryParams));
        }

        HttpRequest.Builder reqBuilder = HttpRequest.newBuilder(URI.create(targetUrl.toString()))
                .timeout(Duration.ofMillis(timeoutMs))
                .header(DecisionController.HEADER_TENANT_ID, tenantId.trim())
                .header(HttpHeaders.ACCEPT, MediaType.APPLICATION_JSON_VALUE);

        copyHeaderIfPresent(request, reqBuilder, HttpHeaders.AUTHORIZATION);
        copyHeaderIfPresent(request, reqBuilder, HEADER_IDEMPOTENCY_KEY);
        copyHeaderIfPresent(request, reqBuilder, DecisionController.HEADER_CORRELATION_ID);
        copyHeaderIfPresent(request, reqBuilder, DecisionController.HEADER_TRACEPARENT);

        if ("POST".equals(method)) {
            String effectiveBody = (body == null || body.isBlank()) ? "{}" : body;
            reqBuilder.header(HttpHeaders.CONTENT_TYPE, MediaType.APPLICATION_JSON_VALUE);
            reqBuilder.POST(HttpRequest.BodyPublishers.ofString(effectiveBody, StandardCharsets.UTF_8));
        } else {
            reqBuilder.GET();
        }

        HttpResponse<String> response;
        try {
            response = httpClient.send(reqBuilder.build(), HttpResponse.BodyHandlers.ofString(StandardCharsets.UTF_8));
        } catch (InterruptedException ex) {
            Thread.currentThread().interrupt();
            throw new DecisionApiException(
                    HttpStatus.SERVICE_UNAVAILABLE,
                    "REGISTRY_UNREACHABLE",
                    "Consent registry service request was interrupted");
        } catch (IOException | IllegalArgumentException ex) {
            throw new DecisionApiException(
                    HttpStatus.SERVICE_UNAVAILABLE,
                    "REGISTRY_UNREACHABLE",
                    "Consent registry service is unreachable");
        }

        HttpHeaders responseHeaders = new HttpHeaders();
        String contentType = response.headers()
                .firstValue(HttpHeaders.CONTENT_TYPE)
                .filter(v -> !v.isBlank())
                .orElse(MediaType.APPLICATION_JSON_VALUE);
        responseHeaders.set(HttpHeaders.CONTENT_TYPE, contentType);
        copyResponseHeader(response, responseHeaders, HttpHeaders.LOCATION);
        copyResponseHeader(response, responseHeaders, HttpHeaders.ETAG);
        copyResponseHeader(response, responseHeaders, DecisionController.HEADER_CORRELATION_ID);

        String responseBody = Objects.requireNonNullElse(response.body(), "");
        return ResponseEntity.status(response.statusCode())
                .headers(responseHeaders)
                .body(responseBody);
    }

    private static void copyHeaderIfPresent(
            HttpServletRequest request,
            HttpRequest.Builder builder,
            String headerName) {
        if (request == null) {
            return;
        }
        String value = request.getHeader(headerName);
        if (value != null && !value.isBlank()) {
            builder.header(headerName, value.trim());
        }
    }

    private static void copyResponseHeader(
            HttpResponse<String> upstream,
            HttpHeaders target,
            String headerName) {
        upstream.headers().firstValue(headerName)
                .filter(v -> !v.isBlank())
                .ifPresent(v -> target.set(headerName, v));
    }

    private static void addQueryParam(List<String> params, String name, String value) {
        if (value != null && !value.isBlank()) {
            params.add(name + "=" + URLEncoder.encode(value.trim(), StandardCharsets.UTF_8));
        }
    }

    private static UUID parseUuid(String raw) {
        if (raw == null || raw.isBlank()) {
            throw new DecisionApiException(
                    HttpStatus.BAD_REQUEST, "INVALID_GRANT_ID", "grantId must not be blank");
        }
        try {
            return UUID.fromString(raw.trim());
        } catch (IllegalArgumentException ex) {
            throw new DecisionApiException(
                    HttpStatus.BAD_REQUEST, "INVALID_GRANT_ID", "grantId must be a valid UUID");
        }
    }
}
