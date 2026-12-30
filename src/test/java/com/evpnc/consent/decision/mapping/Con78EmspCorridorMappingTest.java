package com.evpnc.consent.decision.mapping;

import static org.assertj.core.api.Assertions.assertThat;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import java.util.Map;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import org.junit.jupiter.api.Test;
import org.yaml.snakeyaml.Yaml;

/**
 * CON-78 (ORCH-60) executable acceptance verification for e2e/con_78_emsp_corridor_mapping.feature.
 * Verifies the business-architect mapping document, 30 Dec decisions, acyclic dependencies,
 * discrepancy resolutions, OWNER-ONLY boundaries, strict anonymity, and free CI governance.
 */
class Con78EmspCorridorMappingTest {

    private static final String MAPPING_DOC = "docs/mapping/con-78-emsp-corridor-mapping.md";
    private static final String FEATURE_FILE = "e2e/con_78_emsp_corridor_mapping.feature";
    private static final String LEAST_PRIV_INFRA_SHA = "d186d8f0c64fd3395df8309cd0c882dc2bcec641";

    @Test
    void everyExtensionUseCaseHasCompleteMappingRow() throws IOException {
        String feature = readUtf8(FEATURE_FILE);
        assertThat(feature)
                .contains("@CON-78 @UC-NAV-17 @EV-FS-1")
                .contains("Scenario: Every extension use case has a mapping row")
                .contains("Scenario: Decisions of 30 Dec are reflected")
                .contains("Scenario: No dependency cycle")
                .contains("Scenario: Owner-only steps stay owner-only");

        String doc = readUtf8(MAPPING_DOC);
        assertThat(doc)
                .contains("ORCH-60")
                .contains("CON-78")
                .contains("6 reused")
                .contains("10 extended")
                .contains("10 new");

        for (String fs : List.of("EV-FS-1", "EV-FS-2", "EV-FS-3", "EV-FS-4", "EV-FS-5", "EV-FS-6")) {
            assertThat(doc).contains(fs);
        }

        // Every one of UC-NAV-01 .. UC-NAV-26 must have a structured mapping table row
        // containing FeatureSetId, FeatureId, Temporal namespace, workflow, card proposal, MoSCoW, MVP flag.
        Pattern rowPattern = Pattern.compile(
                "(?m)^\\|\\s*`?(UC-NAV-\\d{2})`?\\s*\\|([^\\n]+)\\|$");
        int matchedRows = 0;
        for (int i = 1; i <= 26; i++) {
            String ucId = String.format("UC-NAV-%02d", i);
            Matcher matcher = rowPattern.matcher(doc);
            String rowBody = null;
            while (matcher.find()) {
                if (ucId.equals(matcher.group(1))) {
                    rowBody = matcher.group(2);
                    break;
                }
            }
            assertThat(rowBody)
                    .as("Expected mapping table row for %s", ucId)
                    .isNotNull();
            assertThat(rowBody)
                    .as("Row for %s must specify FeatureSetId and FeatureId", ucId)
                    .containsPattern("EV-FS-[1-6]")
                    .containsPattern("EV-F[0-9A-Z-]+");
            assertThat(rowBody)
                    .as("Row for %s must specify Temporal namespace", ucId)
                    .containsPattern("fam-con\\.(ev-pnc|roaming-consent)");
            assertThat(rowBody)
                    .as("Row for %s must specify MoSCoW priority", ucId)
                    .containsPattern("Must|Should|Could");
            assertThat(rowBody)
                    .as("Row for %s must specify CON chief ownership", ucId)
                    .contains("CON");
            matchedRows++;
        }
        assertThat(matchedRows).isEqualTo(26);
    }

    @Test
    void decisionsOf30DecAreReflectedAcrossRoutingSettlementRoamingAndIdentity() throws IOException {
        String doc = readUtf8(MAPPING_DOC);
        assertThat(doc)
                .contains("Syria")
                .contains("Iraq")
                .contains("Iran")
                .contains("blocked")
                .contains("shipping")
                .contains("official advisories only")
                .contains("source and date")
                .contains("Reseller")
                .contains("disclosed agent")
                .contains("card pre-auth")
                .contains("no stored value")
                .contains("AE")
                .contains("configurable")
                .contains("OCPI 2.2.1")
                .contains("Hubject")
                .contains("GIREVE")
                .contains("AED")
                .contains("TRY")
                .contains("EUR")
                .contains("GBP")
                .contains("3-5%")
                .contains("local-currency tax invoices")
                .contains("Conditional Gate A")
                .contains("cards 1-8");
    }

    @Test
    void dependencyOrderIsAcyclicAndDiscrepanciesAreResolved() throws IOException {
        String doc = readUtf8(MAPPING_DOC);
        assertThat(doc)
                .contains("Stage 6b currency/FX contract")
                .contains("UC-NAV-14")
                .contains("UC-NAV-23")
                .contains("No cycle")
                .contains("Java 25 LTS")
                .contains("CHARGING_AUTHORISATION")
                .contains("ROAMING_AUTHORIZATION")
                .contains("EV-J3-OUTBOX")
                .contains("EV-J4-CAPTURE")
                .contains("plugcharge")
                .contains("No Redis");
    }

    @Test
    @SuppressWarnings("unchecked")
    void ownerOnlyStepsAnonymityManifestsAndFreeCiAreEnforced() throws IOException {
        String doc = readUtf8(MAPPING_DOC);
        assertThat(doc)
                .contains("OWNER-ONLY")
                .contains("incorporation")
                .contains("licensing")
                .contains("registration")
                .contains("Gate B");

        // Strict anonymity: no local filesystem paths or personal names.
        assertThat(doc)
                .doesNotContain("/home/")
                .doesNotContain("~/grok-handover")
                .doesNotContain("alicopur")
                .doesNotContain("Ali ");

        String ci = readUtf8(".github/workflows/ci.yml");
        assertThat(ci)
                .contains("runs-on: [self-hosted, linux, copur-free]")
                .contains("java-version: \"25\"")
                .contains("./gradlew clean check --no-daemon")
                .contains("jacocoTestReport.xml")
                .contains(">= 85.0")
                .doesNotContain("ubuntu-latest");

        String review = readUtf8(".github/workflows/review.yml");
        assertThat(review)
                .contains("ci-reviewer.yml@" + LEAST_PRIV_INFRA_SHA)
                .contains("runner: copur-free")
                .doesNotContain("actions: write");

        String auditor = readUtf8(".github/workflows/auditor.yml");
        assertThat(auditor)
                .contains("ci-auditor.yml@" + LEAST_PRIV_INFRA_SHA)
                .contains("ci-approver.yml@" + LEAST_PRIV_INFRA_SHA)
                .contains("trusted-authors: \"COPUR,linux-agent-host-pilot[bot]\"")
                .contains("runner: copur-free");

        String buildGradle = readUtf8("build.gradle");
        assertThat(buildGradle)
                .contains("JavaLanguageVersion.of(25)")
                .contains("options.release.set(25)")
                .doesNotContain("JavaLanguageVersion.of(26)");

        Map<String, Object> apiManifest = new Yaml().load(readUtf8("api-manifest.yaml"));
        Map<String, Object> metadata = (Map<String, Object>) apiManifest.get("metadata");
        assertThat((List<String>) metadata.get("cards")).contains("CON-39", "CON-78");

        String regressionManifest = readUtf8("regression/MVP-4.manifest");
        assertThat(regressionManifest)
                .contains("Con78EmspCorridorMappingTest | PASS")
                .doesNotContain("| FAIL")
                .doesNotContain("| SKIP");
    }

    @Test
    @SuppressWarnings("unchecked")
    void actionlintRunnerConfigJava25DockerfileAndFullManifestAreValid() throws IOException {
        String actionlint = readUtf8(".github/actionlint.yaml");
        assertThat(actionlint)
                .contains("self-hosted-runner:")
                .contains("labels:")
                .contains("- copur-free");

        String dockerfile = readUtf8("Dockerfile");
        assertThat(dockerfile)
                .contains("FROM eclipse-temurin:25-jdk-alpine AS builder")
                .contains("FROM gcr.io/distroless/java25-debian12:nonroot")
                .contains("USER nonroot:nonroot")
                .doesNotContain("eclipse-temurin:26");

        String todo = readUtf8("TODO.md");
        assertThat(todo).contains("Java 25 LTS").doesNotContain("Java 26");

        Map<String, Object> apiManifest = new Yaml().load(readUtf8("api-manifest.yaml"));
        Map<String, Object> metadata = (Map<String, Object>) apiManifest.get("metadata");
        assertThat((List<String>) metadata.get("cards")).contains("CON-78", "CON-87");

        String regressionManifest = readUtf8("regression/MVP-4.manifest");
        assertThat(regressionManifest)
                .contains("WalkingSkeletonAcceptanceTest | PASS")
                .contains("EvJourneyManifestAndIdempotencyIntegrationTest | PASS")
                .contains("RedisL2DecisionCacheTest | PASS")
                .contains("ConsentEventsKafkaConsumerTest | PASS")
                .contains("PdpScaleSloIntegrationTest | PASS")
                .contains("Con78EmspCorridorMappingTest | PASS");
    }

    private static String readUtf8(String relativePath) throws IOException {
        Path path = Path.of(relativePath);
        assertThat(Files.exists(path)).as("Expected file %s to exist", relativePath).isTrue();
        return Files.readString(path, StandardCharsets.UTF_8);
    }
}
