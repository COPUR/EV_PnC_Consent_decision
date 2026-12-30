package com.evpnc.consent.decision.ci;

import static org.assertj.core.api.Assertions.assertThat;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.HexFormat;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.Test;
import org.yaml.snakeyaml.Yaml;

/**
 * CON-77 governance and CI verification for PR #24 rework (CON-52):
 * free self-hosted copur-free CI runners, least-privilege Gate B workflow pins,
 * Java 25 LTS build/runtime, locked test integrity, and manifest traceability.
 */
class Con52CiGovernanceTest {

    private static final String LEAST_PRIV_INFRA_SHA = "d186d8f0c64fd3395df8309cd0c882dc2bcec641";
    private static final String LOCKED_TEST_SHA256 =
            "54114842b3129bcaf5fb29200d39c21015682af74177fe670b70f10f490b62df";

    @Test
    void ciWorkflowUsesFreeRunnerJava25AndEnforcesCoverageSummary() throws IOException {
        String ci = readUtf8(".github/workflows/ci.yml");
        assertThat(ci)
                .contains("runs-on: [self-hosted, linux, copur-free]")
                .contains("java-version: \"25\"")
                .contains("./gradlew clean check --no-daemon")
                .contains("jacocoTestReport.xml")
                .contains("GITHUB_STEP_SUMMARY")
                .contains(">= 85.0")
                .doesNotContain("ubuntu-latest")
                .doesNotContain("java-version: \"26\"")
                .doesNotContain("--dry-run");
    }

    @Test
    void reviewAndAuditorWorkflowsUseLeastPrivilegePinsAndFreeRunner() throws IOException {
        String review = readUtf8(".github/workflows/review.yml");
        assertThat(review)
                .contains("ci-reviewer.yml@" + LEAST_PRIV_INFRA_SHA)
                .contains("reviewer-ref: " + LEAST_PRIV_INFRA_SHA)
                .contains("runner: copur-free")
                .contains("req-id-pattern: \"RC-[0-9]+\"")
                .doesNotContain("actions: write")
                .doesNotContain("ubuntu-latest");

        String auditor = readUtf8(".github/workflows/auditor.yml");
        assertThat(auditor)
                .contains("ci-auditor.yml@" + LEAST_PRIV_INFRA_SHA)
                .contains("auditor-ref: " + LEAST_PRIV_INFRA_SHA)
                .contains("ci-approver.yml@" + LEAST_PRIV_INFRA_SHA)
                .contains("approver-ref: " + LEAST_PRIV_INFRA_SHA)
                .contains("forbid-python: true")
                .contains("trusted-authors: \"COPUR,linux-agent-host-pilot[bot]\"")
                .contains("runner: copur-free")
                .contains("required-checks: \"review / verdict\"")
                .doesNotContain("ubuntu-latest");
    }

    @Test
    @SuppressWarnings("unchecked")
    void buildDockerfileLockedTestAndManifestsAreValid()
            throws IOException, NoSuchAlgorithmException {
        String buildGradle = readUtf8("build.gradle");
        assertThat(buildGradle)
                .contains("JavaLanguageVersion.of(25)")
                .contains("options.release.set(25)")
                .contains("minimum = 0.85")
                .contains("io.cucumber:cucumber-java:7.20.1")
                .contains("io.cucumber:cucumber-junit-platform-engine:7.20.1")
                .doesNotContain("JavaLanguageVersion.of(26)")
                .doesNotContain("--dry-run");

        String dockerfile = readUtf8("Dockerfile");
        assertThat(dockerfile)
                .contains("eclipse-temurin:25-jdk-alpine")
                .contains("gcr.io/distroless/java25-debian12:nonroot")
                .contains("USER nonroot:nonroot")
                .doesNotContain("eclipse-temurin:26");

        Path lockedTest = Path.of(
                "src/test/java/com/evpnc/consent/decision/locked/ConGherkinRunnerLockedTest.java");
        byte[] lockedBytes = Files.readAllBytes(lockedTest);
        String actualHash = HexFormat.of().formatHex(
                MessageDigest.getInstance("SHA-256").digest(lockedBytes));
        assertThat(actualHash).isEqualTo(LOCKED_TEST_SHA256);

        Map<String, Object> apiManifest = new Yaml().load(readUtf8("api-manifest.yaml"));
        Map<String, Object> metadata = (Map<String, Object>) apiManifest.get("metadata");
        assertThat((List<String>) metadata.get("cards")).contains("CON-39", "CON-52", "CON-77");

        String regressionManifest = readUtf8("regression/MVP-4.manifest");
        assertThat(regressionManifest)
                .contains("ConGherkinCucumberRunnerTest | PASS")
                .contains("ConGherkinRunnerLockedTest | PASS")
                .contains("Con52CiGovernanceTest | PASS")
                .contains("EvJourneyManifestAndIdempotencyIntegrationTest | PASS")
                .contains("WalkingSkeletonAcceptanceTest | PASS")
                .doesNotContain("| FAIL")
                .doesNotContain("| SKIP");
    }

    private static String readUtf8(String relativePath) throws IOException {
        Path path = Path.of(relativePath);
        assertThat(Files.exists(path)).as("Expected file %s to exist", relativePath).isTrue();
        return Files.readString(path, StandardCharsets.UTF_8);
    }
}
