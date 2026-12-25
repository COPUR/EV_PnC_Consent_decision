package com.evpnc.consent.decision.locked;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.junit.jupiter.api.Assertions.fail;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import java.util.stream.Stream;
import org.junit.jupiter.api.Test;

class ConGherkinRunnerLockedTest {

    private static final List<String> REQUIRED_E2E_FEATURES = List.of(
            "ev-j2-revoke.feature",
            "05_ev_j3_outbox.feature",
            "06_ev_j4_capture.feature"
    );

    @Test
    void buildConfigDeclaresCucumberJvmDependenciesAndNewFeature() throws IOException {
        Path root = locateRepoRoot();
        String buildGradle = stripJavaAndGroovyComments(
                Files.readString(root.resolve("build.gradle"), StandardCharsets.UTF_8));

        assertTrue(
                buildGradle.contains("io.cucumber:cucumber-java"),
                "build.gradle must declare io.cucumber:cucumber-java test dependency");
        assertTrue(
                buildGradle.contains("io.cucumber:cucumber-junit-platform-engine")
                        || buildGradle.contains("io.cucumber:cucumber-spring"),
                "build.gradle must declare cucumber-junit-platform-engine or cucumber-spring");
        assertFalse(
                buildGradle.contains("--dry-run"),
                "build.gradle must not run Cucumber in dry-run mode");

        List<Path> newFeatures = findFilesByName(root, "12_con_gherkin_runner_ci.feature");
        assertFalse(
                newFeatures.isEmpty(),
                "Missing required Gherkin feature 12_con_gherkin_runner_ci.feature");
        String featText = Files.readString(newFeatures.get(0), StandardCharsets.UTF_8);
        assertTrue(featText.contains("Feature:"), "12_con_gherkin_runner_ci.feature must declare Feature:");
        assertTrue(featText.contains("Scenario"), "12_con_gherkin_runner_ci.feature must declare a Scenario");
        assertTrue(
                featText.contains("Given ") && featText.contains("When ") && featText.contains("Then "),
                "12_con_gherkin_runner_ci.feature must define Given/When/Then steps");
    }

    @Test
    void cucumberRunnerAndStepDefinitionsCoverAllThreeFeatureFiles() throws IOException {
        Path root = locateRepoRoot();
        Path e2eDir = root.resolve("e2e");
        List<String> allSteps = new ArrayList<>();
        int scenarioCount = 0;
        for (String name : REQUIRED_E2E_FEATURES) {
            Path featurePath = e2eDir.resolve(name);
            assertTrue(Files.isRegularFile(featurePath), "Missing feature file: " + name);
            List<String> lines = Files.readAllLines(featurePath, StandardCharsets.UTF_8);
            for (String raw : lines) {
                String trimmed = raw.trim();
                if (trimmed.startsWith("Scenario:") || trimmed.startsWith("Scenario Outline:")) {
                    scenarioCount += 1;
                } else if (isStepLine(trimmed)) {
                    allSteps.add(stripStepKeyword(trimmed));
                }
            }
        }
        assertTrue(scenarioCount >= 8, "Expected at least 8 scenarios across the 3 CON features");

        Path testJavaDir = root.resolve("src").resolve("test").resolve("java");
        List<Path> javaFiles = collectJavaFilesOutsideLocked(testJavaDir);

        boolean foundCucumberRunner = false;
        List<Pattern> stepPatterns = new ArrayList<>();
        for (Path jf : javaFiles) {
            String clean = stripJavaAndGroovyComments(Files.readString(jf, StandardCharsets.UTF_8));
            boolean isRunner = (clean.contains("@IncludeEngines") && clean.contains("\"cucumber\""))
                    || clean.contains("io.cucumber.core.cli.Main")
                    || (clean.contains("EngineFilter.includeEngines") && clean.contains("\"cucumber\""));
            if (isRunner) {
                assertFalse(clean.contains("--dry-run"), "Cucumber runner must not enable --dry-run");
                assertFalse(
                        clean.contains("not @mvp2") || clean.contains("not @mvp3") || clean.contains("not @mvp4"),
                        "Cucumber runner must not exclude @mvp2, @mvp3, or @mvp4");
                foundCucumberRunner = true;
            }
            if (clean.contains("io.cucumber.java.en.")) {
                assertFalse(clean.contains("PendingException"), "Step definitions must not throw PendingException");
                assertFalse(clean.contains("@Disabled"), "Step definitions must not be @Disabled");
                stepPatterns.addAll(extractCucumberStepPatterns(clean));
            }
        }

        assertTrue(foundCucumberRunner, "Missing Cucumber JVM runner class in test sources");
        assertTrue(
                stepPatterns.size() >= 15,
                "Expected at least 15 Cucumber step definitions, found " + stepPatterns.size());

        List<String> unmatchedSteps = new ArrayList<>();
        for (String stepText : allSteps) {
            if (!matchesAnyPattern(stepText, stepPatterns)) {
                unmatchedSteps.add(stepText);
            }
        }
        assertTrue(
                unmatchedSteps.isEmpty(),
                "Unimplemented Gherkin steps in CON features: " + unmatchedSteps);
    }

    @Test
    void manifestTestExecutesScenariosWithCucumberJvmRuntime() throws IOException {
        try {
            Class.forName("io.cucumber.core.cli.Main");
        } catch (ClassNotFoundException ex) {
            fail("Cucumber JVM runtime (io.cucumber.core.cli.Main) is not on the test classpath");
        }

        Path root = locateRepoRoot();
        Path manifestTest = root.resolve("src").resolve("test").resolve("java")
                .resolve("com").resolve("evpnc").resolve("consent").resolve("decision")
                .resolve("journey").resolve("CumulativeRegressionManifestTest.java");
        assertTrue(Files.isRegularFile(manifestTest), "Missing CumulativeRegressionManifestTest.java");

        String clean = stripJavaAndGroovyComments(Files.readString(manifestTest, StandardCharsets.UTF_8));
        assertTrue(
                clean.contains("manifestAndLockedGraderAndInheritedJourneysArePresent")
                        && clean.contains("mvp3ManifestAndLockedOutboxGraderAreValid")
                        && clean.contains("mvp4ManifestAndLockedCaptureGraderAreValid"),
                "Existing manifest and checksum test methods in CumulativeRegressionManifestTest must stay intact");

        boolean executesScenarios = clean.contains("io.cucumber.core.cli.Main")
                || (clean.contains("LauncherFactory") && clean.contains("cucumber"))
                || (clean.contains("EngineFilter.includeEngines") && clean.contains("cucumber"));
        assertTrue(
                executesScenarios,
                "CumulativeRegressionManifestTest must execute Gherkin scenarios via Cucumber JVM");
        assertFalse(
                clean.contains("--dry-run") || clean.contains("DRY_RUN"),
                "CumulativeRegressionManifestTest must not use dry-run mode when executing Gherkin scenarios");
    }

    @Test
    void ciWorkflowAndManifestEnforceCucumberExecutionAndLockedTest() throws IOException {
        Path root = locateRepoRoot();
        String ciActive = extractActiveYamlLines(
                Files.readString(root.resolve(".github").resolve("workflows").resolve("ci.yml"),
                        StandardCharsets.UTF_8));
        String buildGradle = stripJavaAndGroovyComments(
                Files.readString(root.resolve("build.gradle"), StandardCharsets.UTF_8));

        assertTrue(
                ciActive.contains("./gradlew") && ciActive.contains("check"),
                "ci.yml must run ./gradlew check");
        assertFalse(
                ciActive.contains("-x test") || ciActive.contains("--dry-run"),
                "ci.yml must not skip tests or enable --dry-run");
        assertTrue(
                ciActive.contains("cucumber") || buildGradle.contains("cucumber"),
                "CI and build configuration must wire Cucumber execution into check");

        String mvp4Manifest = Files.readString(
                root.resolve("regression").resolve("MVP-4.manifest"), StandardCharsets.UTF_8);
        assertFalse(
                mvp4Manifest.contains("| FAIL") || mvp4Manifest.contains("| SKIP"),
                "MVP-4.manifest must not contain FAIL or SKIP entries");
        assertTrue(
                mvp4Manifest.contains("EV-J2-GHERKIN")
                        && mvp4Manifest.contains("EV-J3-GHERKIN")
                        && mvp4Manifest.contains("EV-J4-GHERKIN"),
                "MVP-4.manifest must retain EV-J2-GHERKIN, EV-J3-GHERKIN, and EV-J4-GHERKIN entries");
        assertTrue(
                mvp4Manifest.contains("ConGherkinRunnerLockedTest | PASS"),
                "MVP-4.manifest must record ConGherkinRunnerLockedTest | PASS");
    }

    private static Path locateRepoRoot() throws IOException {
        Path cur = Path.of("").toAbsolutePath().normalize();
        while (cur != null) {
            if (Files.isRegularFile(cur.resolve("build.gradle"))
                    && Files.isDirectory(cur.resolve("e2e"))
                    && Files.isDirectory(cur.resolve("regression"))) {
                return cur;
            }
            cur = cur.getParent();
        }
        throw new IOException("Unable to locate CON repository root");
    }

    private static List<Path> findFilesByName(Path root, String fileName) throws IOException {
        List<Path> found = new ArrayList<>();
        try (Stream<Path> walk = Files.walk(root)) {
            walk.filter(Files::isRegularFile)
                    .filter(p -> p.getFileName().toString().equals(fileName))
                    .forEach(found::add);
        }
        return found;
    }

    private static List<Path> collectJavaFilesOutsideLocked(Path testJavaDir) throws IOException {
        List<Path> files = new ArrayList<>();
        if (!Files.isDirectory(testJavaDir)) {
            return files;
        }
        try (Stream<Path> walk = Files.walk(testJavaDir)) {
            walk.filter(Files::isRegularFile)
                    .filter(p -> p.toString().endsWith(".java"))
                    .filter(p -> !p.getParent().getFileName().toString().equals("locked"))
                    .forEach(files::add);
        }
        return files;
    }

    private static boolean isStepLine(String trimmed) {
        return trimmed.startsWith("Given ")
                || trimmed.startsWith("When ")
                || trimmed.startsWith("Then ")
                || trimmed.startsWith("And ")
                || trimmed.startsWith("But ");
    }

    private static String stripStepKeyword(String trimmed) {
        int space = trimmed.indexOf(' ');
        return space > 0 ? trimmed.substring(space + 1).trim() : trimmed;
    }

    private static List<Pattern> extractCucumberStepPatterns(String javaSource) {
        List<Pattern> patterns = new ArrayList<>();
        Pattern ann = Pattern.compile("@(?:Given|When|Then|And|But)\\s*\\(\\s*\"((?:\\\\.|[^\"\\\\])*)\"\\s*\\)");
        Matcher matcher = ann.matcher(javaSource);
        while (matcher.find()) {
            String raw = matcher.group(1)
                    .replace("\\\"", "\"")
                    .replace("\\\\", "\\");
            patterns.add(compileCucumberOrRegex(raw));
        }
        return patterns;
    }

    private static Pattern compileCucumberOrRegex(String expr) {
        if (expr.startsWith("^") || expr.endsWith("$")) {
            return Pattern.compile(expr);
        }
        StringBuilder regex = new StringBuilder("^");
        int i = 0;
        while (i < expr.length()) {
            char ch = expr.charAt(i);
            if (ch == '{') {
                int close = expr.indexOf('}', i);
                if (close > i) {
                    String token = expr.substring(i + 1, close).trim();
                    if ("string".equals(token)) {
                        regex.append("\"[^\"]*\"");
                    } else if ("int".equals(token) || "long".equals(token)) {
                        regex.append("-?\\d+");
                    } else if ("double".equals(token) || "float".equals(token) || "bigdecimal".equals(token)) {
                        regex.append("-?\\d+(?:\\.\\d+)?");
                    } else if ("word".equals(token)) {
                        regex.append("\\S+");
                    } else {
                        regex.append(".+");
                    }
                    i = close + 1;
                    continue;
                }
            }
            if ("\\.^$|?*+()[]".indexOf(ch) >= 0) {
                regex.append('\\').append(ch);
            } else {
                regex.append(ch);
            }
            i += 1;
        }
        regex.append('$');
        return Pattern.compile(regex.toString());
    }

    private static boolean matchesAnyPattern(String stepText, List<Pattern> patterns) {
        for (Pattern pat : patterns) {
            if (pat.matcher(stepText).matches()) {
                return true;
            }
        }
        return false;
    }

    private static String stripJavaAndGroovyComments(String src) {
        String noBlock = src.replaceAll("(?s)/\\*.*?\\*/", "");
        return noBlock.replaceAll("(?m)^\\s*//.*$", "");
    }

    private static String extractActiveYamlLines(String yaml) {
        StringBuilder sb = new StringBuilder();
        for (String line : yaml.split("\\R")) {
            String trimmed = line.trim();
            if (!trimmed.isEmpty() && !trimmed.startsWith("#")) {
                sb.append(line).append('\n');
            }
        }
        return sb.toString();
    }
}
