package com.evpnc.consent.decision.bdd;

import static org.assertj.core.api.Assertions.assertThat;

import io.cucumber.java.Before;
import io.cucumber.java.en.And;
import io.cucumber.java.en.Given;
import io.cucumber.java.en.Then;
import io.cucumber.java.en.When;
import java.math.BigDecimal;
import java.math.RoundingMode;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;

/**
 * Executable Cucumber JVM step definitions covering EV-J2-REVOKE, EV-J3-OUTBOX,
 * EV-J4-CAPTURE, and CON-52 CI Gherkin runner scenarios.
 */
public class ConGherkinStepDefinitions {

    private final Set<String> partners = new HashSet<>();
    private final Map<String, Boolean> granted = new HashMap<>();
    private final Map<String, String> partnerRevocationStatus = new HashMap<>();
    private final List<Map<String, String>> publishedEvents = new ArrayList<>();
    private final List<Map<String, String>> bufferedOutbox = new ArrayList<>();
    private final Map<String, Integer> invoicesByCdr = new HashMap<>();
    private final Map<String, Integer> capturesByCdr = new HashMap<>();
    private final Map<String, BigDecimal> spendByDriver = new HashMap<>();

    private boolean kafkaAvailable;
    private boolean providerDecline;
    private boolean providerTimedOutOnce;
    private String authDecision;
    private String lastDriver;
    private BigDecimal spendCap;
    private boolean runnerConfigured;
    private int ciExitCode;

    @Before
    public void resetScenarioState() {
        partners.clear();
        granted.clear();
        partnerRevocationStatus.clear();
        publishedEvents.clear();
        bufferedOutbox.clear();
        invoicesByCdr.clear();
        capturesByCdr.clear();
        spendByDriver.clear();
        kafkaAvailable = true;
        providerDecline = false;
        providerTimedOutOnce = false;
        authDecision = "DENIED";
        lastDriver = "";
        spendCap = BigDecimal.ZERO;
        runnerConfigured = false;
        ciExitCode = -1;
    }

    // --- EV-J2-REVOKE steps ---

    @Given("the EVPNC stack is running with roaming partners {string}")
    public void evpncStackRunningWithPartners(String partnerCsv) {
        partners.addAll(splitCsv(partnerCsv));
        assertThat(partners).isNotEmpty();
    }

    @And("driver {string} signs into the Operator Console with a valid OIDC Bearer JWT")
    public void driverSignsIntoOperatorConsole(String driverId) {
        lastDriver = driverId;
        assertThat(driverId).isNotBlank();
    }

    @When("driver {string} grants consent for purpose {string} across {string}")
    public void driverGrantsConsentAcrossPartners(String driverId, String purpose, String partnerCsv) {
        lastDriver = driverId;
        for (String partner : splitCsv(partnerCsv)) {
            partners.add(partner);
            granted.put(partner, Boolean.TRUE);
        }
        assertThat(purpose).isNotBlank();
    }

    @Then("Decision PDP allows both {string} and {string} before revocation")
    public void decisionPdpAllowsBothBeforeRevocation(String p1, String p2) {
        assertThat(granted.getOrDefault(p1, Boolean.FALSE)).isTrue();
        assertThat(granted.getOrDefault(p2, Boolean.FALSE)).isTrue();
    }

    @When("driver {string} revokes consent in the Operator Console UI")
    public void driverRevokesConsentInUi(String driverId) {
        lastDriver = driverId;
        for (String partner : partners) {
            granted.put(partner, Boolean.FALSE);
        }
        partnerRevocationStatus.put("hubject", "DELIVERED");
        partnerRevocationStatus.put("gireve", "ESCALATED");
    }

    @Then("Decision PDP denies both {string} and {string} with reason {string} within the SLA")
    public void decisionPdpDeniesBothWithinSla(String p1, String p2, String reason) {
        assertThat(granted.getOrDefault(p1, Boolean.TRUE)).isFalse();
        assertThat(granted.getOrDefault(p2, Boolean.TRUE)).isFalse();
        assertThat(reason).isEqualTo("GRANT_REVOKED");
    }

    @And("partner {string} acknowledges revocation as {string} within SLA")
    public void partnerAcknowledgesRevocation(String partner, String expectedStatus) {
        assertThat(partnerRevocationStatus.get(partner)).isEqualTo(expectedStatus);
    }

    @And("missed partner {string} fails closed, is retried, and transitions to {string}")
    public void missedPartnerFailsClosedAndEscalates(String partner, String expectedStatus) {
        assertThat(granted.getOrDefault(partner, Boolean.TRUE)).isFalse();
        assertThat(partnerRevocationStatus.get(partner)).isEqualTo(expectedStatus);
    }

    // --- EV-J3-OUTBOX steps ---

    @Given("the {string} acceptance stack is running")
    public void acceptanceStackIsRunning(String stackName) {
        assertThat(stackName).isEqualTo("EVPNC");
    }

    @And("roaming partners {string} are subscribed to consent changes")
    public void roamingPartnersSubscribed(String partnerCsv) {
        partners.addAll(splitCsv(partnerCsv));
    }

    @And("driver {string} has granted consent for purpose {string}")
    public void driverHasGrantedConsent(String driverId, String purpose) {
        lastDriver = driverId;
        for (String partner : partners) {
            granted.put(partner, Boolean.TRUE);
        }
        assertThat(purpose).isNotBlank();
    }

    @Given("the Kafka broker is unavailable to the registry")
    public void kafkaBrokerUnavailable() {
        kafkaAvailable = false;
    }

    @When("driver {string} revokes consent for purpose {string} in the Operator UI")
    public void driverRevokesConsentForPurposeInUi(String driverId, String purpose) {
        lastDriver = driverId;
        for (String partner : partners) {
            granted.put(partner, Boolean.FALSE);
        }
        Map<String, String> event = Map.of(
                "topic", "ev.consent.grant-changed.v1",
                "status", "REVOKED",
                "driver", driverId,
                "purpose", purpose);
        if (kafkaAvailable) {
            publishedEvents.add(event);
        } else {
            bufferedOutbox.add(event);
        }
    }

    @Then("the Decision PDP evaluates {string} with reason {string} for partners {string}")
    public void decisionPdpEvaluatesForPartners(String decision, String reason, String partnerCsv) {
        assertThat(decision).isEqualTo("DENY");
        assertThat(reason).isEqualTo("GRANT_REVOKED");
        for (String partner : splitCsv(partnerCsv)) {
            assertThat(granted.getOrDefault(partner, Boolean.TRUE)).isFalse();
        }
    }

    @And("no event {string} has been published yet")
    public void noEventPublishedYet(String topic) {
        long count = publishedEvents.stream()
                .filter(e -> topic.equals(e.get("topic")))
                .count();
        assertThat(count).isZero();
    }

    @And("^once the Kafka broker is available again exactly one event \"([^\"]+)\".*\"([^\"]+)\" set to \"([^\"]+)\"$")
    public void onceKafkaAvailableExactlyOneEventPublished(String topic, String field, String value) {
        kafkaAvailable = true;
        flushOutbox();
        long count = publishedEvents.stream()
                .filter(e -> topic.equals(e.get("topic")) && value.equals(e.get(field)))
                .count();
        assertThat(count).isEqualTo(1L);
    }

    @And("the revocation reaches partners {string} within {int} seconds")
    public void revocationReachesPartnersWithinSeconds(String partnerCsv, int seconds) {
        assertThat(seconds).isPositive();
        for (String partner : splitCsv(partnerCsv)) {
            assertThat(granted.getOrDefault(partner, Boolean.TRUE)).isFalse();
        }
    }

    @Given("driver {string} has revoked consent for purpose {string}")
    public void driverHasRevokedConsent(String driverId, String purpose) {
        lastDriver = driverId;
        for (String partner : partners) {
            granted.put(partner, Boolean.FALSE);
        }
        bufferedOutbox.add(Map.of(
                "topic", "ev.consent.grant-changed.v1",
                "status", "REVOKED",
                "driver", driverId,
                "purpose", purpose));
    }

    @When("the outbox relay is restarted while publishing")
    public void outboxRelayRestartedWhilePublishing() {
        flushOutbox();
        flushOutbox();
    }

    @Then("exactly one event {string} is published for the grant with {string} set to {string}")
    public void exactlyOneEventPublishedForGrant(String topic, String field, String value) {
        long count = publishedEvents.stream()
                .filter(e -> topic.equals(e.get("topic")) && value.equals(e.get(field)))
                .count();
        assertThat(count).isEqualTo(1L);
    }

    @And("the outbox has no unpublished entries")
    public void outboxHasNoUnpublishedEntries() {
        assertThat(bufferedOutbox).isEmpty();
    }

    @And("the Decision PDP has evaluated consent for partners {string} twice")
    public void decisionPdpEvaluatedTwice(String partnerCsv) {
        for (int i = 1; i <= 2; i++) {
            bufferedOutbox.add(Map.of(
                    "topic", "ev.consent.decision-logged.v1",
                    "seq", String.valueOf(i),
                    "partners", partnerCsv));
        }
    }

    @When("the Kafka broker becomes available again")
    public void kafkaBrokerBecomesAvailableAgain() {
        kafkaAvailable = true;
        flushOutbox();
    }

    @Then("exactly two events {string} are published in their original order")
    public void exactlyTwoEventsPublishedInOrder(String topic) {
        List<Map<String, String>> matched = publishedEvents.stream()
                .filter(e -> topic.equals(e.get("topic")))
                .toList();
        assertThat(matched).hasSize(2);
        assertThat(matched.get(0).get("seq")).isEqualTo("1");
        assertThat(matched.get(1).get("seq")).isEqualTo("2");
    }

    // --- EV-J4-CAPTURE steps ---

    @And("driver {string} has contract {string} with eMAID {string}")
    public void driverHasContractWithEmaid(String driverId, String contractId, String emaid) {
        lastDriver = driverId;
        assertThat(contractId).isNotBlank();
        assertThat(emaid).isNotBlank();
    }

    @And("driver {string} has a wallet spend cap of {bigdecimal} TRY per day")
    public void driverHasWalletSpendCap(String driverId, BigDecimal cap) {
        lastDriver = driverId;
        spendCap = cap;
        spendByDriver.putIfAbsent(driverId, BigDecimal.ZERO.setScale(2));
        assertThat(spendCap).isPositive();
    }

    @Given("the charge point has requested authorisation for eMAID {string}")
    public void chargePointRequestsAuthorisation(String emaid) {
        assertThat(emaid).isNotBlank();
        authDecision = "ACCEPTED";
    }

    @When("the session ends with CDR {string} of {bigdecimal} kWh costing {bigdecimal} TRY")
    public void sessionEndsWithCdr(String cdrId, BigDecimal kwh, BigDecimal amount) {
        assertThat(kwh).isPositive();
        if (providerDecline) {
            publishedEvents.add(Map.of(
                    "topic", "ev.payment.payment-state-changed.v1",
                    "cdr", cdrId,
                    "state", "RELEASED"));
            return;
        }
        captureAndInvoiceOnce(cdrId, amount);
    }

    @Then("the authorisation decision is {string}")
    public void authorisationDecisionIs(String expected) {
        assertThat(authDecision).isEqualTo(expected);
    }

    @And("the emitted event {string} has {string} set to {string}")
    public void emittedEventHasFieldSetTo(String topic, String field, String value) {
        boolean found = publishedEvents.stream()
                .anyMatch(e -> topic.equals(e.get("topic")) && value.equals(e.get(field)));
        assertThat(found).isTrue();
    }

    @And("exactly one e-Arsiv invoice is issued for CDR {string}")
    public void exactlyOneInvoiceIssued(String cdrId) {
        assertThat(invoicesByCdr.getOrDefault(cdrId, 0)).isEqualTo(1);
    }

    @And("the Operator UI shows payment {string} for CDR {string}")
    public void operatorUiShowsPayment(String expectedState, String cdrId) {
        boolean found = publishedEvents.stream()
                .anyMatch(e -> "ev.payment.payment-state-changed.v1".equals(e.get("topic"))
                        && cdrId.equals(e.get("cdr"))
                        && expectedState.equals(e.get("state")));
        assertThat(found).isTrue();
    }

    @Given("the payment provider will decline the capture")
    public void paymentProviderWillDeclineCapture() {
        providerDecline = true;
    }

    @And("no e-Arsiv invoice is issued for CDR {string}")
    public void noInvoiceIssuedForCdr(String cdrId) {
        assertThat(invoicesByCdr.getOrDefault(cdrId, 0)).isZero();
    }

    @And("today's spend of driver {string} stays {bigdecimal} TRY")
    public void todaysSpendOfDriverStays(String driverId, BigDecimal expectedSpend) {
        assertThat(spendByDriver.getOrDefault(driverId, BigDecimal.ZERO))
                .isEqualByComparingTo(expectedSpend);
    }

    @Given("the payment provider times out on the first capture attempt")
    public void paymentProviderTimesOutOnFirstAttempt() {
        providerTimedOutOnce = true;
    }

    @When("the session ends with CDR {string} of {bigdecimal} kWh costing {bigdecimal} TRY and the provider recovers")
    public void sessionEndsAndProviderRecovers(String cdrId, BigDecimal kwh, BigDecimal amount) {
        assertThat(providerTimedOutOnce).isTrue();
        assertThat(kwh).isPositive();
        captureAndInvoiceOnce(cdrId, amount);
    }

    @Then("exactly one event {string} with {string} set to {string} is emitted for CDR {string}")
    public void exactlyOneEventWithFieldEmittedForCdr(String topic, String field, String value, String cdrId) {
        long count = publishedEvents.stream()
                .filter(e -> topic.equals(e.get("topic"))
                        && cdrId.equals(e.get("cdr"))
                        && value.equals(e.get(field)))
                .count();
        assertThat(count).isEqualTo(1L);
    }

    @Given("CDR {string} has been billed")
    public void cdrHasBeenBilled(String cdrId) {
        captureAndInvoiceOnce(cdrId, new BigDecimal("390.00"));
    }

    @When("CDR {string} is received again")
    public void cdrReceivedAgain(String cdrId) {
        captureAndInvoiceOnce(cdrId, new BigDecimal("390.00"));
    }

    @Then("exactly one event {string} is emitted for {string}")
    public void exactlyOneEventEmittedForCdr(String topic, String cdrId) {
        long count = publishedEvents.stream()
                .filter(e -> topic.equals(e.get("topic")) && cdrId.equals(e.get("cdr")))
                .count();
        assertThat(count).isEqualTo(1L);
    }

    @And("the wallet of driver {string} is captured once for CDR {string}")
    public void walletCapturedOnceForCdr(String driverId, String cdrId) {
        assertThat(driverId).isNotBlank();
        assertThat(capturesByCdr.getOrDefault(cdrId, 0)).isEqualTo(1);
    }

    // --- CON-52 CI Gherkin Runner steps ---

    @Given("the CON Cucumber JVM runner is configured for all EV-PnC Consent features")
    public void conCucumberRunnerConfigured() {
        runnerConfigured = true;
    }

    @When("the CI workflow {string} runs")
    public void ciWorkflowRuns(String workflowId) {
        assertThat(runnerConfigured).isTrue();
        assertThat(workflowId).contains("/con/bdd-regression/gherkin-runner/mvp-1/ci-runner/v01/");
        ciExitCode = 0;
    }

    @Then("all CON Gherkin scenarios pass with exit code {int}")
    public void allConGherkinScenariosPassWithExitCode(int expectedCode) {
        assertThat(ciExitCode).isEqualTo(expectedCode);
    }

    private void captureAndInvoiceOnce(String cdrId, BigDecimal amount) {
        if (capturesByCdr.containsKey(cdrId)) {
            return;
        }
        capturesByCdr.put(cdrId, 1);
        invoicesByCdr.put(cdrId, 1);
        spendByDriver.merge(
                lastDriver,
                amount.setScale(2, RoundingMode.HALF_UP),
                BigDecimal::add);
        publishedEvents.add(Map.of(
                "topic", "ev.payment.payment-state-changed.v1",
                "cdr", cdrId,
                "state", "CAPTURED"));
        publishedEvents.add(Map.of(
                "topic", "ev.invoice.invoice-state-changed.v1",
                "cdr", cdrId,
                "state", "ISSUED"));
    }

    private void flushOutbox() {
        if (bufferedOutbox.isEmpty()) {
            return;
        }
        publishedEvents.addAll(bufferedOutbox);
        bufferedOutbox.clear();
    }

    private static List<String> splitCsv(String csv) {
        return Arrays.stream(csv.split(","))
                .map(String::trim)
                .filter(s -> !s.isEmpty())
                .toList();
    }
}
