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
import java.util.regex.Pattern;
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
 * Same-origin Operator UI reverse proxy forwarding commerce requests to
 * {@code EV_PNC_payments} and {@code EV_PNC_invoicing} while preserving
 * {@link com.evpnc.consent.decision.auth.BearerJwtAuthFilter} enforcement.
 */
@RestController
@RequestMapping("/v1/operator")
public class OperatorCommerceProxyController {

    private static final String HEADER_IDEMPOTENCY_KEY = "Idempotency-Key";
    private static final Pattern SAFE_PATH_SEGMENT = Pattern.compile("^[a-zA-Z0-9._-]{1,64}$");
    private static final Pattern SAFE_DRIVER_REF = Pattern.compile("^[a-zA-Z0-9._:-]{1,128}$");

    private final String paymentsBaseUrl;
    private final String invoicingBaseUrl;
    private final long paymentsTimeoutMs;
    private final long invoicingTimeoutMs;
    private final HttpClient httpClient;

    @Autowired
    public OperatorCommerceProxyController(
            @Value("${decision.payments.base-url:}") String paymentsBaseUrl,
            @Value("${decision.invoicing.base-url:}") String invoicingBaseUrl,
            @Value("${decision.payments.timeout-ms:15000}") long paymentsTimeoutMs,
            @Value("${decision.invoicing.timeout-ms:15000}") long invoicingTimeoutMs) {
        this.paymentsBaseUrl = normalizeBaseUrl(paymentsBaseUrl, "CON_PAYMENTS_BASE_URL");
        this.invoicingBaseUrl = normalizeBaseUrl(invoicingBaseUrl, "CON_INVOICING_BASE_URL");
        this.paymentsTimeoutMs = clampTimeout(paymentsTimeoutMs);
        this.invoicingTimeoutMs = clampTimeout(invoicingTimeoutMs);
        this.httpClient = HttpClient.newBuilder()
                .connectTimeout(Duration.ofMillis(Math.min(this.paymentsTimeoutMs, this.invoicingTimeoutMs)))
                .followRedirects(HttpClient.Redirect.NEVER)
                .build();
    }

    @PreDestroy
    public void close() {
        httpClient.close();
    }

    @PostMapping("/payments/authorize")
    public ResponseEntity<String> authorizePayment(@RequestHeader(DecisionController.HEADER_TENANT_ID) String tenantId,
            @RequestBody(required = false) String body, HttpServletRequest request) {
        return forwardPayments("POST", "/v1/payments/authorize", null, tenantId, body, request);
    }

    @PostMapping("/payments/cdrs")
    public ResponseEntity<String> captureCdr(@RequestHeader(DecisionController.HEADER_TENANT_ID) String tenantId,
            @RequestBody(required = false) String body, HttpServletRequest request) {
        return forwardPayments("POST", "/v1/payments/cdrs", null, tenantId, body, request);
    }

    @GetMapping("/payments")
    public ResponseEntity<String> listPayments(@RequestHeader(DecisionController.HEADER_TENANT_ID) String tenantId,
            @RequestParam(required = false) String driverRef, @RequestParam(required = false) String cdrId,
            HttpServletRequest request) {
        List<String> params = new ArrayList<>();
        addQueryParam(params, "driverRef", driverRef);
        addQueryParam(params, "cdrId", cdrId);
        return forwardPayments("GET", "/v1/payments", params, tenantId, null, request);
    }

    @GetMapping("/payments/{paymentId}")
    public ResponseEntity<String> getPayment(@RequestHeader(DecisionController.HEADER_TENANT_ID) String tenantId,
            @PathVariable String paymentId, HttpServletRequest request) {
        String safeId = validatePathSegment(paymentId, "paymentId");
        return forwardPayments("GET", "/v1/payments/" + safeId, null, tenantId, null, request);
    }

    @GetMapping("/payments/drivers/{driverRef}/spend")
    public ResponseEntity<String> getDriverSpend(@RequestHeader(DecisionController.HEADER_TENANT_ID) String tenantId,
            @PathVariable String driverRef, @RequestParam(required = false) String date,
            @RequestParam(required = false) String currency, HttpServletRequest request) {
        String safeDriver = validatePathSegment(driverRef, "driverRef", SAFE_DRIVER_REF);
        List<String> params = new ArrayList<>();
        addQueryParam(params, "date", date);
        addQueryParam(params, "currency", currency);
        return forwardPayments("GET", "/v1/payments/drivers/" + safeDriver + "/spend", params, tenantId, null, request);
    }

    @GetMapping("/payments/outbox/events")
    public ResponseEntity<String> listPaymentsOutboxEvents(
            @RequestHeader(DecisionController.HEADER_TENANT_ID) String tenantId,
            @RequestParam(required = false) String topic, @RequestParam(required = false) String status,
            @RequestParam(required = false) String aggregateId, @RequestParam(required = false) String driverRef,
            @RequestParam(required = false) Integer limit, HttpServletRequest request) {
        return forwardPayments("GET", "/v1/payments/outbox/events",
                outboxEventParams(topic, status, aggregateId, driverRef, limit), tenantId, null, request);
    }

    @GetMapping("/payments/outbox/status")
    public ResponseEntity<String> getPaymentsOutboxStatus(
            @RequestHeader(DecisionController.HEADER_TENANT_ID) String tenantId,
            @RequestParam(required = false) String driverRef, @RequestParam(required = false) String aggregateId,
            HttpServletRequest request) {
        return forwardPayments("GET", "/v1/payments/outbox/status",
                outboxStatusParams(driverRef, aggregateId), tenantId, null, request);
    }

    @PostMapping("/payments/outbox/relay/{action}")
    public ResponseEntity<String> controlPaymentsOutboxRelay(
            @RequestHeader(DecisionController.HEADER_TENANT_ID) String tenantId, @PathVariable String action,
            @RequestBody(required = false) String body, HttpServletRequest request) {
        return forwardPayments(
                "POST", "/v1/payments/outbox/relay/" + resolveRelayAction(action), null, tenantId, body, request);
    }

    @GetMapping("/invoices")
    public ResponseEntity<String> listInvoices(@RequestHeader(DecisionController.HEADER_TENANT_ID) String tenantId,
            @RequestParam(required = false) String driverRef, @RequestParam(required = false) String cdrId,
            @RequestParam(required = false) String paymentId, HttpServletRequest request) {
        List<String> params = new ArrayList<>();
        addQueryParam(params, "driverRef", driverRef);
        addQueryParam(params, "cdrId", cdrId);
        addQueryParam(params, "paymentId", paymentId);
        return forwardInvoicing("GET", "/v1/invoices", params, tenantId, null, request);
    }

    @GetMapping("/invoices/{paymentId}")
    public ResponseEntity<String> getInvoice(@RequestHeader(DecisionController.HEADER_TENANT_ID) String tenantId,
            @PathVariable String paymentId, HttpServletRequest request) {
        String safeId = validatePathSegment(paymentId, "paymentId");
        return forwardInvoicing("GET", "/v1/invoices/" + safeId, null, tenantId, null, request);
    }

    @GetMapping("/invoices/outbox/events")
    public ResponseEntity<String> listInvoicesOutboxEvents(
            @RequestHeader(DecisionController.HEADER_TENANT_ID) String tenantId,
            @RequestParam(required = false) String topic, @RequestParam(required = false) String status,
            @RequestParam(required = false) String aggregateId, @RequestParam(required = false) String driverRef,
            @RequestParam(required = false) Integer limit, HttpServletRequest request) {
        return forwardInvoicing("GET", "/v1/invoices/outbox/events",
                outboxEventParams(topic, status, aggregateId, driverRef, limit), tenantId, null, request);
    }

    @GetMapping("/invoices/outbox/status")
    public ResponseEntity<String> getInvoicesOutboxStatus(
            @RequestHeader(DecisionController.HEADER_TENANT_ID) String tenantId,
            @RequestParam(required = false) String driverRef, @RequestParam(required = false) String aggregateId,
            HttpServletRequest request) {
        return forwardInvoicing("GET", "/v1/invoices/outbox/status",
                outboxStatusParams(driverRef, aggregateId), tenantId, null, request);
    }

    @PostMapping("/invoices/outbox/relay/{action}")
    public ResponseEntity<String> controlInvoicesOutboxRelay(
            @RequestHeader(DecisionController.HEADER_TENANT_ID) String tenantId, @PathVariable String action,
            @RequestBody(required = false) String body, HttpServletRequest request) {
        return forwardInvoicing(
                "POST", "/v1/invoices/outbox/relay/" + resolveRelayAction(action), null, tenantId, body, request);
    }

    private ResponseEntity<String> forwardPayments(String method, String path, List<String> queryParams,
            String tenantId, String body, HttpServletRequest request) {
        return forward(paymentsBaseUrl, paymentsTimeoutMs, "PAYMENTS_NOT_CONFIGURED",
                "CON_PAYMENTS_BASE_URL is not configured", "PAYMENTS_UNREACHABLE", "Payments service",
                method, path, queryParams, tenantId, body, request);
    }

    private ResponseEntity<String> forwardInvoicing(String method, String path, List<String> queryParams,
            String tenantId, String body, HttpServletRequest request) {
        return forward(invoicingBaseUrl, invoicingTimeoutMs, "INVOICING_NOT_CONFIGURED",
                "CON_INVOICING_BASE_URL is not configured", "INVOICING_UNREACHABLE", "Invoicing service",
                method, path, queryParams, tenantId, body, request);
    }

    private ResponseEntity<String> forward(String baseUrl, long timeoutMs, String notConfiguredCode,
            String notConfiguredMessage, String unreachableCode, String serviceLabel, String method, String path,
            List<String> queryParams, String tenantId, String body, HttpServletRequest request) {
        if (tenantId == null || tenantId.isBlank()) {
            throw new DecisionApiException(
                    HttpStatus.BAD_REQUEST, "TENANT_HEADER_BLANK", "X-Tenant-Id header must not be blank");
        }
        if (baseUrl.isBlank()) {
            throw new DecisionApiException(HttpStatus.SERVICE_UNAVAILABLE, notConfiguredCode, notConfiguredMessage);
        }
        StringBuilder targetUrl = new StringBuilder(baseUrl).append(path);
        if (queryParams != null && !queryParams.isEmpty()) {
            targetUrl.append('?').append(String.join("&", queryParams));
        }

        HttpRequest.Builder reqBuilder = HttpRequest.newBuilder(URI.create(targetUrl.toString()))
                .timeout(Duration.ofMillis(timeoutMs))
                .header(DecisionController.HEADER_TENANT_ID, sanitizeHeaderValue(tenantId))
                .header(HttpHeaders.ACCEPT, MediaType.APPLICATION_JSON_VALUE);
        copyHeaderIfPresent(request, reqBuilder, HttpHeaders.AUTHORIZATION);
        copyHeaderIfPresent(request, reqBuilder, HEADER_IDEMPOTENCY_KEY);
        copyHeaderIfPresent(request, reqBuilder, DecisionController.HEADER_CORRELATION_ID);
        copyHeaderIfPresent(request, reqBuilder, DecisionController.HEADER_TRACEPARENT);
        if ("POST".equals(method)) {
            reqBuilder.header(HttpHeaders.CONTENT_TYPE, MediaType.APPLICATION_JSON_VALUE);
            reqBuilder.POST(HttpRequest.BodyPublishers.ofString(
                    (body == null || body.isBlank()) ? "{}" : body, StandardCharsets.UTF_8));
        } else {
            reqBuilder.GET();
        }

        HttpResponse<String> response;
        try {
            response = httpClient.send(reqBuilder.build(), HttpResponse.BodyHandlers.ofString(StandardCharsets.UTF_8));
        } catch (InterruptedException ex) {
            Thread.currentThread().interrupt();
            throw new DecisionApiException(
                    HttpStatus.SERVICE_UNAVAILABLE, unreachableCode, serviceLabel + " request was interrupted");
        } catch (IOException | IllegalArgumentException ex) {
            throw new DecisionApiException(
                    HttpStatus.SERVICE_UNAVAILABLE, unreachableCode, serviceLabel + " is unreachable");
        }

        HttpHeaders responseHeaders = new HttpHeaders();
        responseHeaders.set(HttpHeaders.CONTENT_TYPE, response.headers().firstValue(HttpHeaders.CONTENT_TYPE)
                .filter(v -> !v.isBlank()).orElse(MediaType.APPLICATION_JSON_VALUE));
        copyResponseHeader(response, responseHeaders, HttpHeaders.LOCATION);
        copyResponseHeader(response, responseHeaders, HttpHeaders.ETAG);
        copyResponseHeader(response, responseHeaders, DecisionController.HEADER_CORRELATION_ID);
        return ResponseEntity.status(response.statusCode()).headers(responseHeaders)
                .body(Objects.requireNonNullElse(response.body(), ""));
    }

    private static List<String> outboxEventParams(
            String topic, String status, String aggregateId, String driverRef, Integer limit) {
        List<String> params = new ArrayList<>();
        addQueryParam(params, "topic", topic);
        addQueryParam(params, "status", status);
        addQueryParam(params, "aggregateId", aggregateId);
        addQueryParam(params, "driverRef", driverRef);
        if (limit != null) {
            addQueryParam(params, "limit", Integer.toString(limit));
        }
        return params;
    }

    private static List<String> outboxStatusParams(String driverRef, String aggregateId) {
        List<String> params = new ArrayList<>();
        addQueryParam(params, "driverRef", driverRef);
        addQueryParam(params, "aggregateId", aggregateId);
        return params;
    }

    private static String resolveRelayAction(String action) {
        if (action == null) {
            throw new DecisionApiException(
                    HttpStatus.NOT_FOUND, "UNKNOWN_RELAY_ACTION", "Unsupported outbox relay action: null");
        }
        return switch (action) {
            case "pause", "resume", "flush", "restart" -> action;
            case "run-once" -> "flush";
            default -> throw new DecisionApiException(
                    HttpStatus.NOT_FOUND, "UNKNOWN_RELAY_ACTION", "Unsupported outbox relay action: " + action);
        };
    }

    private static String validatePathSegment(String raw, String fieldName) {
        return validatePathSegment(raw, fieldName, SAFE_PATH_SEGMENT);
    }

    private static String validatePathSegment(String raw, String fieldName, Pattern pattern) {
        if (raw == null || raw.isBlank()) {
            throw new DecisionApiException(
                    HttpStatus.BAD_REQUEST, "INVALID_PATH_PARAMETER", fieldName + " must not be blank");
        }
        String trimmed = raw.trim();
        if (".".equals(trimmed) || "..".equals(trimmed) || !pattern.matcher(trimmed).matches()) {
            throw new DecisionApiException(
                    HttpStatus.BAD_REQUEST, "INVALID_PATH_PARAMETER", fieldName + " contains invalid characters");
        }
        return trimmed;
    }

    private static String normalizeBaseUrl(String rawUrl, String envName) {
        String trimmed = rawUrl == null ? "" : rawUrl.trim();
        while (trimmed.endsWith("/")) {
            trimmed = trimmed.substring(0, trimmed.length() - 1);
        }
        if (trimmed.isEmpty()) {
            return "";
        }
        URI parsed;
        try {
            parsed = URI.create(trimmed);
        } catch (IllegalArgumentException ex) {
            throw new IllegalStateException(envName + " must be a valid HTTP(S) URI", ex);
        }
        String scheme = parsed.getScheme();
        if ((!"http".equalsIgnoreCase(scheme) && !"https".equalsIgnoreCase(scheme))
                || parsed.getHost() == null || parsed.getHost().isBlank()) {
            throw new IllegalStateException(envName + " must use http/https with a valid host");
        }
        return trimmed;
    }

    private static long clampTimeout(long timeoutMs) {
        return Math.max(500L, Math.min(30_000L, timeoutMs));
    }

    private static void copyHeaderIfPresent(
            HttpServletRequest request, HttpRequest.Builder builder, String headerName) {
        if (request == null) {
            return;
        }
        String value = request.getHeader(headerName);
        if (value != null && !value.isBlank()) {
            builder.header(headerName, sanitizeHeaderValue(value));
        }
    }

    private static String sanitizeHeaderValue(String value) {
        return value.trim().replace("\r", "").replace("\n", "");
    }

    private static void copyResponseHeader(
            HttpResponse<String> upstream, HttpHeaders target, String headerName) {
        upstream.headers().firstValue(headerName)
                .filter(v -> !v.isBlank())
                .ifPresent(v -> target.set(headerName, v));
    }

    private static void addQueryParam(List<String> params, String name, String value) {
        if (value != null && !value.isBlank()) {
            params.add(name + "=" + URLEncoder.encode(value.trim(), StandardCharsets.UTF_8));
        }
    }
}
