package com.evpnc.consent.decision.locked;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.concurrent.TimeUnit;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import java.util.stream.Stream;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.yaml.snakeyaml.Yaml;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * Locked compliance test (EV-12 / EV-FS-12 / EV-F12-04):
 * CI prints per-module line coverage (module name and percentage) in job log
 * and GITHUB_STEP_SUMMARY, and fails closed if any module is below 85%.
 *
 * Ruleset v4.0: RULE-GATE-01, RULE-GATE-02, RULE-GATE-03, RULE-GOV-03.
 * Read-only locked test (chmod 444): never edit, skip, or weaken.
 */
class ConPerModuleCoverageLockedTest {

    private static final Pattern SHELL_SCRIPT_PATTERN =
            Pattern.compile("([A-Za-z0-9_./-]+\\.sh)\\b");

    private static final Pattern DECISION_PCT_90 =
            Pattern.compile("(?i)\\bdecision\\b[^\\n]*90(?:\\.00|\\.0)?%");

    private static final Pattern DECISION_PCT_84 =
            Pattern.compile("(?i)\\bdecision\\b[^\\n]*84(?:\\.00|\\.0)?%");

    @Test
    void ciWorkflowRunsCheckAndPublishesPerModuleCoverageToLogAndStepSummary() throws IOException {
        Path root = locateRepoRoot();
        List<String> runSteps = loadCiRunCommands(root);
        String joined = String.join("\n", runSteps);

        assertThat(joined)
                .as("ci.yml must execute Gradle check")
                .contains("./gradlew")
                .contains("check");

        Path script = locateCoverageScript(root, runSteps);
        assertThat(script)
                .as("ci.yml must invoke a repository POSIX .sh coverage reporter script")
                .isNotNull();

        try (Stream<Path> walk = Files.walk(root)) {
            List<Path> pyFiles = walk
                    .filter(Files::isRegularFile)
                    .filter(p -> !p.toString().contains("/.git/"))
                    .filter(p -> !p.toString().contains("/build/"))
                    .filter(p -> p.getFileName().toString().endsWith(".py"))
                    .toList();
            assertThat(pyFiles)
                    .as("auditor.yml forbids Python files in repository")
                    .isEmpty();
        }

        String scriptBody = Files.readString(script, StandardCharsets.UTF_8);
        boolean writesStepSummary = joined.contains("GITHUB_STEP_SUMMARY")
                || scriptBody.contains("GITHUB_STEP_SUMMARY");
        assertThat(writesStepSummary)
                .as("CI or coverage script must publish coverage to GITHUB_STEP_SUMMARY")
                .isTrue();
        assertThat(scriptBody)
                .as("Coverage script must read jacocoTestReport.xml LINE counters")
                .contains("jacocoTestReport.xml")
                .contains("LINE");
    }

    @Test
    void perModuleCoverageScriptPrintsModuleAndPercentageAndFailsBelow85(@TempDir Path tempDir)
            throws IOException, InterruptedException {
        Path root = locateRepoRoot();
        List<String> runSteps = loadCiRunCommands(root);
        Path script = locateCoverageScript(root, runSteps);
        assertThat(script)
                .as("Per-module coverage reporter script must exist and be invoked by ci.yml")
                .isNotNull();

        Path passingFixture = createJacocoFixture(tempDir.resolve("pass-90"), 90, 10, true);
        Path passingSummary = tempDir.resolve("pass-summary.md");
        ScriptResult passRes = runCoverageScript(script, passingFixture, passingSummary);
        assertThat(passRes.exitCode())
                .as("Reporter must succeed at 90.00%%; output: %s", passRes.output())
                .isZero();
        assertThat(DECISION_PCT_90.matcher(passRes.output()).find())
                .as("Job log must print 'decision' and 90%%; got: %s", passRes.output())
                .isTrue();
        assertThat(Files.exists(passingSummary)).isTrue();
        String passSummaryText = Files.readString(passingSummary, StandardCharsets.UTF_8);
        assertThat(DECISION_PCT_90.matcher(passSummaryText).find())
                .as("GITHUB_STEP_SUMMARY must print 'decision' and 90%%; got: %s", passSummaryText)
                .isTrue();

        Path failingFixture = createJacocoFixture(tempDir.resolve("fail-84"), 84, 16, true);
        Path failingSummary = tempDir.resolve("fail-summary.md");
        ScriptResult failRes = runCoverageScript(script, failingFixture, failingSummary);
        assertThat(failRes.exitCode())
                .as("Reporter must fail closed when module coverage is 84.00%% (< 85%%)")
                .isNotZero();
        assertThat(DECISION_PCT_84.matcher(failRes.output()).find())
                .as("Job log must print failing 'decision' and 84%%; got: %s", failRes.output())
                .isTrue();
        assertThat(Files.exists(failingSummary)).isTrue();
        String failSummaryText = Files.readString(failingSummary, StandardCharsets.UTF_8);
        assertThat(DECISION_PCT_84.matcher(failSummaryText).find())
                .as("GITHUB_STEP_SUMMARY must print 'decision' and 84%%; got: %s", failSummaryText)
                .isTrue();

        Path missingReportFixture = createJacocoFixture(tempDir.resolve("missing-xml"), 0, 0, false);
        Path missingSummary = tempDir.resolve("missing-summary.md");
        ScriptResult missingRes = runCoverageScript(script, missingReportFixture, missingSummary);
        assertThat(missingRes.exitCode())
                .as("Reporter must fail closed when jacocoTestReport.xml is missing")
                .isNotZero();
    }

    @Test
    void buildGradleEnforcesJacocoXmlAnd85LineMinimumAndSequencesBeforeReport() throws IOException {
        Path root = locateRepoRoot();
        String buildGradle = Files.readString(root.resolve("build.gradle"), StandardCharsets.UTF_8);
        assertThat(buildGradle).contains("xml.required = true");
        assertThat(buildGradle).contains("counter = 'LINE'");
        assertThat(buildGradle).contains("minimum = 0.85");
        assertThat(buildGradle).contains("jacocoTestCoverageVerification");

        List<String> runSteps = loadCiRunCommands(root);
        Path script = locateCoverageScript(root, runSteps);
        assertThat(script)
                .as("ci.yml must run the per-module coverage script after Gradle check")
                .isNotNull();

        String scriptName = script.getFileName().toString();
        String joined = String.join("\n", runSteps);
        int checkIndex = joined.indexOf("check");
        int reportIndex = joined.indexOf(scriptName);
        assertThat(checkIndex).isGreaterThanOrEqualTo(0);
        assertThat(reportIndex)
                .as("Coverage reporter must run after Gradle check writes jacocoTestReport.xml")
                .isGreaterThan(checkIndex);
    }

    @Test
    void gherkinFeatureAndRegressionManifestRecordPerModuleCoverageGate() throws IOException {
        Path root = locateRepoRoot();
        String targetFeature = "13_con_per_module_coverage_print.feature";
        List<Path> matchingFeatures;
        try (Stream<Path> walk = Files.walk(root)) {
            matchingFeatures = walk
                    .filter(Files::isRegularFile)
                    .filter(p -> p.getFileName().toString().equals(targetFeature))
                    .toList();
        }
        assertThat(matchingFeatures)
                .as("13_con_per_module_coverage_print.feature must exist in the repository")
                .isNotEmpty();

        String featureText = Files.readString(matchingFeatures.get(0), StandardCharsets.UTF_8);
        assertThat(featureText)
                .contains("Feature:")
                .contains("Scenario:")
                .contains("Given ")
                .contains("When ")
                .contains("Then ");
        assertThat(featureText)
                .doesNotContain("@skip")
                .doesNotContain("@ignore")
                .doesNotContain("@wip");

        Path manifest = root.resolve("regression").resolve("MVP-4.manifest");
        assertThat(Files.exists(manifest)).isTrue();
        String manifestText = Files.readString(manifest, StandardCharsets.UTF_8);
        long passCount = manifestText.lines().filter(line -> line.trim().endsWith("| PASS")).count();
        assertThat(passCount)
                .as("Inherited MVP-4 manifest entries must not be deleted or weakened")
                .isGreaterThanOrEqualTo(45L);
        assertThat(manifestText)
                .contains("ConPerModuleCoverageLockedTest")
                .doesNotContain("SKIP")
                .doesNotContain("XFAIL");
    }

    private static Path locateRepoRoot() {
        Path cur = Path.of("").toAbsolutePath();
        for (int i = 0; i < 6; i++) {
            if (Files.exists(cur.resolve("settings.gradle"))
                    && Files.exists(cur.resolve("build.gradle"))) {
                return cur;
            }
            Path parent = cur.getParent();
            if (parent == null) {
                break;
            }
            cur = parent;
        }
        return Path.of("").toAbsolutePath();
    }

    private static List<String> loadCiRunCommands(Path root) throws IOException {
        Path ciFile = root.resolve(".github").resolve("workflows").resolve("ci.yml");
        assertThat(Files.exists(ciFile)).isTrue();
        Object loaded = new Yaml().load(Files.readString(ciFile, StandardCharsets.UTF_8));
        assertThat(loaded).isInstanceOf(Map.class);
        Map<?, ?> doc = (Map<?, ?>) loaded;

        Object onTrigger = doc.containsKey("on") ? doc.get("on") : doc.get(Boolean.TRUE);
        assertThat(onTrigger).isInstanceOf(Map.class);
        Map<?, ?> triggers = (Map<?, ?>) onTrigger;
        assertThat(triggers.containsKey("pull_request")).isTrue();
        assertThat(triggers.containsKey("push")).isTrue();

        Object jobsObj = doc.get("jobs");
        assertThat(jobsObj).isInstanceOf(Map.class);
        Map<?, ?> jobs = (Map<?, ?>) jobsObj;
        List<String> commands = new ArrayList<>();
        for (Object jobVal : jobs.values()) {
            if (jobVal instanceof Map<?, ?> jobMap && jobMap.get("steps") instanceof List<?> steps) {
                collectStepRunCommands(steps, commands);
            }
        }
        return commands;
    }

    private static void collectStepRunCommands(List<?> steps, List<String> commands) {
        for (Object stepObj : steps) {
            if (stepObj instanceof Map<?, ?> stepMap && stepMap.get("run") instanceof String runCmd) {
                StringBuilder cleaned = new StringBuilder();
                for (String line : runCmd.split("\\R")) {
                    if (!line.stripLeading().startsWith("#")) {
                        cleaned.append(line).append('\n');
                    }
                }
                if (!cleaned.toString().isBlank()) {
                    commands.add(cleaned.toString());
                }
            }
        }
    }

    private static Path locateCoverageScript(Path root, List<String> runSteps) {
        for (String cmd : runSteps) {
            Matcher matcher = SHELL_SCRIPT_PATTERN.matcher(cmd);
            while (matcher.find()) {
                String rel = matcher.group(1).replaceFirst("^\\./", "");
                Path candidate = root.resolve(rel);
                if (Files.isRegularFile(candidate)) {
                    return candidate;
                }
            }
        }
        return null;
    }

    private static Path createJacocoFixture(
            Path dir, int coveredLines, int missedLines, boolean writeXml) throws IOException {
        Files.createDirectories(dir.resolve("src/main/java/sample"));
        Files.writeString(
                dir.resolve("settings.gradle"),
                "rootProject.name = 'decision'\n",
                StandardCharsets.UTF_8);
        Files.writeString(
                dir.resolve("src/main/java/sample/Sample.java"),
                "package sample;\nclass Sample {}\n",
                StandardCharsets.UTF_8);
        if (writeXml) {
            Path reportDir = dir.resolve("build/reports/jacoco/test");
            Files.createDirectories(reportDir);
            String lineCounter = "<counter type=\"LINE\" missed=\""
                    + missedLines + "\" covered=\"" + coveredLines + "\"/>";
            String xml = "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n"
                    + "<report name=\"decision\">"
                    + "<package name=\"sample\">" + lineCounter + "</package>"
                    + "<counter type=\"INSTRUCTION\" missed=\"5\" covered=\"95\"/>"
                    + lineCounter
                    + "</report>\n";
            Files.writeString(reportDir.resolve("jacocoTestReport.xml"), xml, StandardCharsets.UTF_8);
        }
        return dir;
    }

    private static ScriptResult runCoverageScript(Path script, Path fixtureRoot, Path summaryFile)
            throws IOException, InterruptedException {
        String scriptPath = script.toAbsolutePath().toString();
        String rootArg = fixtureRoot.toAbsolutePath().toString();
        ProcessBuilder pb = new ProcessBuilder("bash", scriptPath, "--root", rootArg);
        pb.directory(fixtureRoot.toFile());
        pb.redirectErrorStream(true);
        pb.environment().put("GITHUB_STEP_SUMMARY", summaryFile.toAbsolutePath().toString());
        pb.environment().put("REPO_ROOT", rootArg);
        pb.environment().put("COVERAGE_THRESHOLD", "0.85");
        Process proc = pb.start();
        boolean finished = proc.waitFor(15, TimeUnit.SECONDS);
        if (!finished) {
            proc.destroyForcibly();
            throw new AssertionError("Coverage reporter script timed out");
        }
        String output = new String(proc.getInputStream().readAllBytes(), StandardCharsets.UTF_8);
        return new ScriptResult(proc.exitValue(), output);
    }

    private record ScriptResult(int exitCode, String output) {
    }
}
