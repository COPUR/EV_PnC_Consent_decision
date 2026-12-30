package com.evpnc.consent.decision.bdd;

import static org.assertj.core.api.Assertions.assertThat;

import io.cucumber.core.cli.Main;
import org.junit.jupiter.api.Test;

/**
 * Executes all CON Gherkin feature files via Cucumber JVM runtime (no dry-run).
 */
class ConGherkinCucumberRunnerTest {

    @Test
    void executesAllConFeatureFilesWithCucumberJvm() {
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
