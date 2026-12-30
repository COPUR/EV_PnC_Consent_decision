@CON-78 @UC-NAV-17 @EV-FS-1
Feature: eMSP corridor extension mapping
  As the owner
  I want the business architect to map the eMSP corridor extension to feature sets, features, Gherkin and workflows using the decisions of 30 Dec
  So that simulation construction cards 1-8 can start only on a verified mapping

  Scenario: Every extension use case has a mapping row
    Given the extension lists 6 reused, 10 extended and 10 new use cases
    When the business architect writes the mapping
    Then each use case has a row with feature set, feature, scenarios, Temporal namespace, workflow, proposed card, MoSCoW and MVP flag

  Scenario: Decisions of 30 Dec are reflected
    Given the seven decisions recorded on 30 Dec
    When the mapping is reviewed
    Then routing excludes Syria, Iraq and Iran by default with Iran blocked, and the UAE to Turkish or EU port shipping bridge is modelled
    And settlement, roaming and identity rows follow the recorded currency, OCPI 2.2.1 hybrid and configurable AE placeholder decisions

  Scenario: No dependency cycle
    Given UC-NAV-14 ext and UC-NAV-23
    When dependencies are listed
    Then UC-NAV-14 ext depends on the Stage 6b currency/FX contract and UC-NAV-23 depends on UC-NAV-14 ext

  Scenario: Owner-only steps stay owner-only
    Given live, contract, incorporation, licensing and registration steps
    When the mapping lists follow-on work
    Then each of those steps is marked OWNER-ONLY
