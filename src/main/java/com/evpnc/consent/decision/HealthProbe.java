package com.evpnc.consent.decision;

import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.time.Duration;

/**
 * Minimal shell-free readiness probe for distroless Java 25 containers.
 */
public final class HealthProbe {

    private static final Duration TIMEOUT = Duration.ofSeconds(2);

    private HealthProbe() {
    }

    public static void main(String[] args) {
        String rawPort = System.getenv("SERVER_PORT");
        int port = parsePort(rawPort);
        URI uri = URI.create("http://127.0.0.1:" + port + "/actuator/health/readiness");
        System.exit(probe(uri) ? 0 : 1);
    }

    public static int parsePort(String rawPort) {
        if (rawPort == null || rawPort.isBlank()) {
            return 8080;
        }
        try {
            int parsed = Integer.parseInt(rawPort.trim());
            return (parsed >= 1 && parsed <= 65535) ? parsed : 8080;
        } catch (NumberFormatException ex) {
            return 8080;
        }
    }

    public static boolean probe(URI uri) {
        try {
            HttpClient client = HttpClient.newBuilder().connectTimeout(TIMEOUT).build();
            HttpRequest req = HttpRequest.newBuilder(uri).timeout(TIMEOUT).GET().build();
            HttpResponse<String> resp = client.send(req, HttpResponse.BodyHandlers.ofString());
            return resp.statusCode() == 200
                    && resp.body() != null
                    && resp.body().contains("\"UP\"");
        } catch (Exception ex) {
            return false;
        }
    }
}
