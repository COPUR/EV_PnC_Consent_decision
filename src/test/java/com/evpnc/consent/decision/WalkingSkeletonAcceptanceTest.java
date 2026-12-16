package com.evpnc.consent.decision;

import static org.assertj.core.api.Assertions.assertThat;

import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import org.junit.jupiter.api.Test;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.test.web.server.LocalServerPort;

/**
 * Acceptance test verifying CON-4 walking-skeleton criteria: README ownership/run/test/DORA baseline
 * and fail-closed HTTP smoke behavior.
 */
@SpringBootTest(webEnvironment = SpringBootTest.WebEnvironment.RANDOM_PORT)
class WalkingSkeletonAcceptanceTest {

    @LocalServerPort
    private int port;

    @Test
    void readmeDocumentsOwnershipRunTestAndDoraBaseline() throws Exception {
        String readme = Files.readString(Path.of("README.md"), StandardCharsets.UTF_8);
        assertThat(readme).contains("CON Consent");
        assertThat(readme).contains("./deploy/start.sh");
        assertThat(readme).contains("./gradlew clean check --no-daemon");
        assertThat(readme).contains("## DORA Baseline");
        assertThat(readme).contains("2026-10-27T20:44:26Z");
    }

    @Test
    void decisionEndpointFailsClosedWhenUnauthenticated() throws Exception {
        try (HttpClient client = HttpClient.newHttpClient()) {
            HttpRequest req = HttpRequest.newBuilder(
                            URI.create("http://localhost:" + port + "/v1/decisions/evaluate"))
                    .header("Content-Type", "application/json")
                    .POST(HttpRequest.BodyPublishers.ofString("{}"))
                    .build();
            HttpResponse<String> resp = client.send(req, HttpResponse.BodyHandlers.ofString());
            assertThat(resp.statusCode()).isEqualTo(401);
        }
    }
}
