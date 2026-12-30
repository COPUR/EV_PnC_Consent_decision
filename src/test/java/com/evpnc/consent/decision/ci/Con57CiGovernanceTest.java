package com.evpnc.consent.decision.ci;

import static org.assertj.core.api.Assertions.assertThat;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.Test;
import org.yaml.snakeyaml.Yaml;

/**
 * CON-83 governance and CI verification for PR #35 rework (CON-57):
 * free self-hosted copur-free CI runners, least-privilege Gate B workflow pins,
 * Java 25 LTS build/distroless runtime, POSIX JaCoCo coverage summary, and manifests.
 */
class Con57CiGovernanceTest {

    private static final String LEAST_PRIV_INFRA_SHA = "d186d8f0c64fd3395df8309cd0c882dc2bcec641";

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
    void buildDockerfileFeatureAndManifestsAreValid() throws IOException {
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
                .doesNotContain("eclipse-temurin:26");

        String feature = readUtf8("e2e/pnc_consent_revocation_audit.feature");
        assertThat(feature).contains("Feature:").contains("Scenario:");

        Map<String, Object> apiManifest = new Yaml().load(readUtf8("api-manifest.yaml"));
        Map<String, Object> metadata = (Map<String, Object>) apiManifest.get("metadata");
        assertThat((List<String>) metadata.get("cards")).contains("CON-39", "CON-57", "CON-83");

        String regressionManifest = readUtf8("regression/MVP-4.manifest");
        assertThat(regressionManifest)
                .contains("PncConsentRevocationAuditAcceptanceTest | PASS")
                .contains("PncConsentRevocationServiceTest | PASS")
                .contains("Con57CiGovernanceTest | PASS")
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
