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
 * CON-81 governance and CI verification for PR #30 rework (CON-54):
 * free self-hosted copur-free CI runners, least-privilege Gate B workflow pins,
 * Java 25 LTS build/distroless runtime, locked test integrity, and manifests.
 */
class Con54CiGovernanceTest {

    private static final String LEAST_PRIV_INFRA_SHA = "d186d8f0c64fd3395df8309cd0c882dc2bcec641";
    private static final String LOCKED_TEST_SHA256 =
            "4b1e4474a775dd0c8c358feb01b0313a67106bf659a653fb8935a5edb20fe2db";
    private static final String STALE_JAVA26_DIGEST =
            "7cc9b8649a735f80bb5216e135306c4b9ab428db2893d770c4516f469fa08623";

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
                .doesNotContain("java-version: \"26\"");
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
                .doesNotContain("JavaLanguageVersion.of(26)");

        String dockerfile = readUtf8("Dockerfile");
        assertThat(dockerfile)
                .contains("FROM eclipse-temurin:25-jdk-alpine AS builder")
                .contains("FROM gcr.io/distroless/java25-debian12:nonroot")
                .contains("USER nonroot:nonroot")
                .doesNotContain("eclipse-temurin:26")
                .doesNotContain(STALE_JAVA26_DIGEST);

        Path lockedTest = Path.of(
                "src/test/java/com/evpnc/consent/decision/journey/GoldenPrinciplesAdditionsLockedTest.java");
        String actualHash = HexFormat.of().formatHex(
                MessageDigest.getInstance("SHA-256").digest(Files.readAllBytes(lockedTest)));
        assertThat(actualHash).isEqualTo(LOCKED_TEST_SHA256);

        Map<String, Object> apiManifest = new Yaml().load(readUtf8("api-manifest.yaml"));
        Map<String, Object> metadata = (Map<String, Object>) apiManifest.get("metadata");
        assertThat((List<String>) metadata.get("cards")).contains("CON-39", "CON-54", "CON-81");

        String regressionManifest = readUtf8("regression/MVP-4.manifest");
        assertThat(regressionManifest)
                .contains("GoldenPrinciplesAdditionsLockedTest | PASS")
                .contains("TenantRlsSessionTest | PASS")
                .contains("Con54CiGovernanceTest | PASS")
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
