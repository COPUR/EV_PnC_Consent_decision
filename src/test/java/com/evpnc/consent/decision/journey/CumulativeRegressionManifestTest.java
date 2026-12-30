package com.evpnc.consent.decision.journey;

import static org.assertj.core.api.Assertions.assertThat;

import io.cucumber.core.cli.Main;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.HexFormat;
import java.util.List;
import org.junit.jupiter.api.Test;

/**
 * Verifies cumulative MVP-2 regression manifest integrity, inherited MVP-1 journeys,
 * and locked EV-J2-REVOKE evaluator checksums on CI runs.
 */
class CumulativeRegressionManifestTest {

    @Test
    void manifestAndLockedGraderAndInheritedJourneysArePresent()
            throws IOException, NoSuchAlgorithmException {
        Path manifest = Path.of("regression/MVP-2.manifest");
        assertThat(Files.exists(manifest)).isTrue();
        String body = Files.readString(manifest, StandardCharsets.UTF_8);

        for (String required : List.of(
                "EV-J1",
                "CON-P0-PLAYWRIGHT",
                "CON-P0-JAVA",
                "EV-J2-REVOKE",
                "DecisionApiIntegrationTest | PASS",
                "OpenApiContractDriftTest | PASS",
                "SecurityAndOriginUnitTest | PASS",
                "ConP0JourneyTest | PASS",
                "DecisionThroughputTest | PASS",
                "PostgresRedisConsentStoreTest | PASS",
                "ConsentDecisionServiceTest | PASS",
                "OperatorRegistryProxyControllerTest | PASS",
                "PartnerWebhookReceiverControllerTest | PASS")) {
            assertThat(body).contains(required);
        }
        assertThat(body).doesNotContain("| FAIL").doesNotContain("| SKIP");

        assertThat(Files.exists(Path.of("e2e/con-p0-journey.mjs"))).isTrue();
        assertThat(Files.exists(Path.of("e2e/ev-j2-revoke.feature"))).isTrue();
        assertThat(Files.exists(Path.of("e2e/ev-j2-revoke-journey.mjs"))).isTrue();

        Path shaFile = Path.of(".eval.sha256");
        assertThat(Files.exists(shaFile)).isTrue();
        List<String> checksumLines = Files.readAllLines(shaFile, StandardCharsets.UTF_8).stream()
                .filter(line -> !line.isBlank())
                .toList();
        assertThat(checksumLines).hasSize(2);
        MessageDigest digest = MessageDigest.getInstance("SHA-256");
        for (String entry : checksumLines) {
            String[] parts = entry.trim().split("\\s+", 2);
            assertThat(parts).hasSize(2);
            byte[] bytes = Files.readAllBytes(Path.of(parts[1].trim()));
            String actualHash = HexFormat.of().formatHex(digest.digest(bytes));
            assertThat(actualHash).isEqualTo(parts[0].trim());
        }
    }

    @Test
    void mvp3ManifestAndLockedOutboxGraderAreValid() throws IOException, NoSuchAlgorithmException {
        String body = Files.readString(Path.of("regression/MVP-3.manifest"), StandardCharsets.UTF_8);
        for (String req : List.of("[mvp]", "[mvp2]", "[mvp3]", "EV-J1", "EV-J2-REVOKE", "EV-J3-OUTBOX",
                "EV-J3-GHERKIN", "DeterministicEventIdTest | PASS", "InMemoryOutboxRepositoryTest | PASS",
                "PostgresOutboxRepositoryTest | PASS", "KafkaOutboxPublisherTest | PASS",
                "OutboxRelayServiceTest | PASS", "DecisionOutboxControllerTest | PASS",
                "AsyncDecisionAuditSinkTest | PASS", "CumulativeRegressionManifestTest | PASS")) {
            assertThat(body).contains(req);
        }
        assertThat(body).doesNotContain("| FAIL").doesNotContain("| SKIP");
        assertThat(Files.readString(Path.of("e2e/05_ev_j3_outbox.feature"), StandardCharsets.UTF_8))
                .contains("@mvp", "@mvp3", "@EV-J3-OUTBOX", "@mvp-v0.3");
        assertThat(Files.exists(Path.of("e2e/ev-j3-outbox-journey.mjs"))).isTrue();
        List<String> lines = Files.readAllLines(Path.of("e2e/mvp3.eval.sha256"), StandardCharsets.UTF_8)
                .stream().filter(line -> !line.isBlank()).toList();
        assertThat(lines).hasSizeGreaterThanOrEqualTo(2);
        MessageDigest digest = MessageDigest.getInstance("SHA-256");
        for (String entry : lines) {
            String[] parts = entry.trim().split("\\s+", 2);
            assertThat(parts).hasSize(2);
            assertThat(HexFormat.of().formatHex(digest.digest(Files.readAllBytes(Path.of(parts[1].trim())))))
                    .isEqualTo(parts[0].trim());
        }
    }

    @Test
    void mvp4ManifestAndLockedCaptureGraderAreValid() throws IOException, NoSuchAlgorithmException {
        String body = Files.readString(Path.of("regression/MVP-4.manifest"), StandardCharsets.UTF_8);
        for (String req : List.of("[mvp]", "[mvp2]", "[mvp3]", "[mvp4]", "EV-J1", "EV-J2-REVOKE",
                "EV-J3-OUTBOX", "EV-J4-CAPTURE", "EV-J4-GHERKIN",
                "OperatorRegistryProxyControllerTest | PASS",
                "OperatorCommerceProxyControllerTest | PASS",
                "CumulativeRegressionManifestTest | PASS")) {
            assertThat(body).contains(req);
        }
        assertThat(body).doesNotContain("| FAIL").doesNotContain("| SKIP");
        assertThat(Files.readString(Path.of("e2e/06_ev_j4_capture.feature"), StandardCharsets.UTF_8))
                .contains("@mvp", "@mvp4", "@EV-J4-CAPTURE", "@mvp-v0.4");
        assertThat(Files.exists(Path.of("e2e/ev-j4-capture-journey.mjs"))).isTrue();
        List<String> lines = Files.readAllLines(Path.of("e2e/mvp4.eval.sha256"), StandardCharsets.UTF_8)
                .stream().filter(line -> !line.isBlank()).toList();
        assertThat(lines).hasSizeGreaterThanOrEqualTo(2);
        MessageDigest digest = MessageDigest.getInstance("SHA-256");
        for (String entry : lines) {
            String[] parts = entry.trim().split("\\s+", 2);
            assertThat(parts).hasSize(2);
            assertThat(HexFormat.of().formatHex(digest.digest(Files.readAllBytes(Path.of(parts[1].trim())))))
                    .isEqualTo(parts[0].trim());
        }
    }

    @Test
    void executesAllConGherkinFeaturesViaCucumberJvm() {
        String[] args = new String[] {
            "--glue", "com.evpnc.consent.decision.bdd",
            "e2e/ev-j2-revoke.feature",
            "e2e/05_ev_j3_outbox.feature",
            "e2e/06_ev_j4_capture.feature",
            "evpnc/12_con_gherkin_runner_ci.feature"
        };
        byte exitCode = Main.run(args, Thread.currentThread().getContextClassLoader());
        assertThat(exitCode).isZero();
    }
}
