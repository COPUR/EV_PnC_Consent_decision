# CON-78 (ORCH-60): eMSP Corridor Extension Business-Architect Mapping

- **Card:** `CON-78` (Kaneo mapping card: `ORCH-60`)
- **Family:** `CON` | **Target Repository:** `COPUR/EV_PnC_Consent_decision`
- **Scope:** Business-architect mapping only (no product code, no new runtime dependency, no Redis, no live Kaneo writes, no edits to locked E2E suites or traceability CSV).
- **Status:** Mapping halt lifted (`30 Dec 2026`). Conditional Gate A covers P1 simulation construction cards 1-8 only, in existing CON repositories, on **Java 25 LTS**, starting only after this mapping PR is verified and merged.
- **Governance & Roles:** Approved under `owner` delegation (`30 Dec 2026`); authored by `business-architect` / `CON chief`; reviewed by `engineering-lead`, `technology-architect`, and `security-architect`.
- **Delivery Chain:** `UseCaseId -> FeatureSetId -> FeatureId -> Gherkin Scenario -> Temporal Namespace & Workflow -> Proposed Kaneo Card -> Gate A -> PR`.
- **Mapping Feature:** `e2e/con_78_emsp_corridor_mapping.feature` (`@CON-78 @UC-NAV-17 @EV-FS-1`).

---

## 1. Classification Confirmation (26 Use Cases)

The bundle baseline (`COPUR/EV_PNC_docs` `main`, commit `249df7d`) defines 16 use cases (`UC-NAV-01` .. `UC-NAV-16`). The eMSP corridor extension ("Plug & Charge from Abu Dhabi to London") is **confirmed** with **26 use cases** preserving the bundle ID convention:

| Classification | Count | UseCaseIds |
|---|---:|---|
| **Reused (unchanged)** | 6 | `UC-NAV-06`, `UC-NAV-07`, `UC-NAV-08`, `UC-NAV-13`, `UC-NAV-15`, `UC-NAV-16` |
| **Extended** | 10 | `UC-NAV-01`, `UC-NAV-02`, `UC-NAV-03`, `UC-NAV-04`, `UC-NAV-05`, `UC-NAV-09`, `UC-NAV-10`, `UC-NAV-11`, `UC-NAV-12`, `UC-NAV-14` |
| **New** | 10 | `UC-NAV-17`, `UC-NAV-18`, `UC-NAV-19`, `UC-NAV-20`, `UC-NAV-21`, `UC-NAV-22`, `UC-NAV-23`, `UC-NAV-24`, `UC-NAV-25`, `UC-NAV-26` |
| **Total** | **26** | `UC-NAV-01` .. `UC-NAV-26` (6 reused, 10 extended, 10 new) |

---

## 2. Feature Sets and Feature IDs

| FeatureSetId | Feature Set Name | FeatureIds Defined | Linked CON Catalog IDs | UseCaseIds |
|---|---|---|---|---|
| `EV-FS-1` | Contract & Plug & Charge Trust | `EV-F-EMSP-MAPPING`, `EV-F-EMSP-CONTRACT`, `EV-F-PNC-CERT`, `EV-F-PKI-TRUST`, `EV-F-FALLBACK-LADDER` | `EV-01`, `EV-02`, `EV-03`, `EV-07`, `EV-19` | `UC-NAV-17`, `UC-NAV-18`, `UC-NAV-19`, `UC-NAV-12` (ext) |
| `EV-FS-2` | Roaming Access & Coverage | `EV-F-ROAMING-COVERAGE`, `EV-F-CHANNEL-MATRIX` | `EV-04`, `EV-18` | `UC-NAV-20`, `UC-NAV-09` (ext) |
| `EV-FS-3` | Cross-Border Consent & Transfer Basis | `EV-F-CONSENT-TRANSFER`, `EV-F-CONSENT-PDP-GUARD` | `EV-11`, `EV-12` | `UC-NAV-21`, `UC-NAV-13` (reused) |
| `EV-FS-4` | Multi-Country Corridor Trip Planning | `EV-F-CORRIDOR-OPT`, `EV-F-POLICY-FILTER`, `EV-F-CROSSING-RESERVE`, `EV-F-CLIMATE-DERATING`, `EV-F-ENROUTE-HITL`, `EV-F-LEG-FEASIBILITY`, `EV-F-BACKUP-STOP`, `EV-F-DEPARTURE-BRIEFING` | `EV-06`, `EV-07`, `EV-16`, `EV-17` | `UC-NAV-01..05` (ext), `UC-NAV-22`, `UC-NAV-25`, `UC-NAV-26` |
| `EV-FS-5` | Multi-Currency Payments, Settlement, Invoicing & Loyalty | `EV-F-GUEST-QUOTE`, `EV-F-OPERATING-MODE`, `EV-F-FX-SETTLEMENT`, `EV-F-TRIP-STATEMENT`, `EV-F-JURISDICTION-VAT` | `EV-05`, `EV-08`, `EV-09`, `EV-10` | `UC-NAV-10`, `UC-NAV-11`, `UC-NAV-14` (ext), `UC-NAV-23`, `UC-NAV-24` |
| `EV-FS-6` | Durability, Provenance & Security Regression Guards | `EV-F-HITL-DECLINE`, `EV-F-CRASH-RECOVERY`, `EV-F-IDEMPOTENCY-GUARD`, `EV-F-SOC-PROVENANCE`, `EV-F-PROMPT-DEFENSE` | `EV-04`, `EV-11`, `EV-16`, `EV-17` | `UC-NAV-06`, `UC-NAV-07`, `UC-NAV-08`, `UC-NAV-15`, `UC-NAV-16` (reused) |

---

## 3. Seven Decisions of 30 Dec 2026 (Applied to Mapping)

Only items classified **APPLICABLE NOW** are encoded into simulation mapping and construction cards 1-8. Every live, contract, incorporation, licensing, registration, new-repo, and Gate B item remains **OWNER-ONLY** (Section 8).

| # | Area | Binding Decision (30 Dec 2026) | Mapping Impact |
|---|---|---|---|
| 1 | **Corridor policy** | Syria, Iraq and Iran are excluded from default routing; Iran is **blocked** (zero routing, roaming, or payment integration). Syria and Iraq are flagged `ADVISORY`/`RESTRICTED` with no automatic overland routing. The Middle East gap is bridged by **shipping** the vehicle from the UAE to a Turkish or EU port (driver flies), modelled as a shipping leg under one eMSP contract. Show **official advisories only**, with **source and date**, and never proprietary safety advice. | `UC-NAV-01` ext, `UC-NAV-03` ext, `UC-NAV-05` ext, `UC-NAV-22`, `UC-NAV-26` |
| 2 | **Operating model & entity** | **Reseller** (merchant of record) in the UAE, EU and UK; **disclosed agent** in Türkiye. Configurable per jurisdiction. Simulated entity only. Payment is **card pre-auth** per session, **no stored value**. | `UC-NAV-11` ext, `UC-NAV-14` ext, `UC-NAV-17`, `UC-NAV-23`, `UC-NAV-24` |
| 3 | **eMSP identity** | `AE` placeholder country code in simulation with non-production placeholder Provider ID. Country code and Provider ID are **configurable** (multi-tenant config). eMAID follows canonical ISO 15118 / eMI3 syntax with check digit. | `UC-NAV-17`, `UC-NAV-18` |
| 4 | **Roaming strategy** | Hybrid **OCPI 2.2.1**: bilateral OCPI in the Middle East; hub-first in Europe and Türkiye with **Hubject** first and **GIREVE** secondary. Simulation only; no hub membership or live CPO contract created. | `UC-NAV-09` ext, `UC-NAV-12` ext, `UC-NAV-20` |
| 5 | **MVP geography** | **UAE first** as home market, **Türkiye** as the first foreign corridor, in simulation on `EV_PNC_simulator`. | P1 simulation cards 1-8 |
| 6 | **Settlement currency & FX** | Settle in contract currency (default **AED**; also **TRY**, **EUR**, **GBP**). Pay CPOs in local currency. FX rate locked and recorded at CDR settlement. Configurable **3-5%** pre-auth buffer for FX movement. Statutory **local-currency tax invoices** issued in the session currency. | `UC-NAV-10` ext, `UC-NAV-14` ext, `UC-NAV-23`, `UC-NAV-24` |
| 7 | **Mapping halt & Conditional Gate A** | Mapping halt lifted (`30 Dec 2026`, `ORCH-60` / `CON-78`). **Conditional Gate A** covers P1 simulation construction **cards 1-8** only, in existing CON repos, on **Java 25 LTS**, with **no Redis**. Cards 1-8 remain staged and start only after this mapping PR is verified and merged. | All P1 cards (`PROP-CON-EMSP-01` .. `PROP-CON-EMSP-08`) |

---

## 4. Master Use-Case Mapping Table (26 Rows)

> Temporal namespaces follow the namespace plan: `fam-con.ev-pnc` for EV PnC component workflows and `fam-con.roaming-consent` for Suite 7 consent workflows. Cross-namespace boundaries use Nexus or CloudEvents over Kafka, never shared workers. Proposed Kaneo cards are **proposals only** (not created in Kaneo).

| UseCaseId | Classification | CON Catalog IDs | FeatureSetId | FeatureId | Scenario Names (Proposed Feature) | Temporal Namespace | Workflow Name | Proposed Kaneo Card | Owner Chief | MoSCoW | MVP Flag |
|---|---|---|---|---|---|---|---|---|---|---|---|
| `UC-NAV-01` | Extended | `EV-16` | `EV-FS-4` | `EV-F-CORRIDOR-OPT` | `Abu Dhabi to London plan includes border, shipping bridge and ferry time per leg` (`ev-emsp-abu-dhabi-london.feature`) | `fam-con.ev-pnc` | `EVNavigatorTripWorkflow` | `PROP-CON-EMSP-09` (deferred P2+) | `CON` | Must | Post-MVP (P2+) |
| `UC-NAV-02` | Extended | `EV-06`, `EV-16` | `EV-FS-4` | `EV-F-POLICY-FILTER` | `Driver-currency price caps and per-country operator rules filter candidate stops` (`ev-emsp-abu-dhabi-london.feature`) | `fam-con.ev-pnc` | `EVNavigatorTripWorkflow` | `PROP-CON-EMSP-10` (deferred P2+) | `CON` | Must | Post-MVP (P2+) |
| `UC-NAV-03` | Extended | `EV-16` | `EV-FS-4` | `EV-F-CROSSING-RESERVE` | `UAE to port shipping bridge and Channel crossing compared with per-leg reserve SoC` (`ev-emsp-abu-dhabi-london.feature`) | `fam-con.ev-pnc` | `EVNavigatorTripWorkflow` | `PROP-CON-EMSP-09` (deferred P2+) | `CON` | Must | Post-MVP (P2+) |
| `UC-NAV-04` | Extended | `EV-16`, `EV-17` | `EV-FS-4` | `EV-F-CLIMATE-DERATING` | `Desert heat and European winter cold adjust leg energy and charging curve` (`ev-emsp-abu-dhabi-london.feature`) | `fam-con.ev-pnc` | `EVNavigatorTripWorkflow` | `PROP-CON-EMSP-09` (deferred P2+) | `CON` | Should | Post-MVP (P2+) |
| `UC-NAV-05` | Extended | `EV-16` | `EV-FS-4` | `EV-F-ENROUTE-HITL` | `Border closure or official advisory change en route triggers re-plan and AWAITING_HITL` (`ev-emsp-abu-dhabi-london.feature`) | `fam-con.ev-pnc` | `EVNavigatorTripWorkflow` | `PROP-CON-EMSP-09` (deferred P2+) | `CON` | Should | Post-MVP (P2+) |
| `UC-NAV-06` | Reused | `EV-16` | `EV-FS-6` | `EV-F-HITL-DECLINE` | `HITL declined detour keeps active corridor plan unchanged` (baseline `ev-navigator-polyglot-orchestration.feature`) | `fam-con.ev-pnc` | `EVNavigatorTripWorkflow` | `Regression Guard (existing)` | `CON` | Must | MVP Regression |
| `UC-NAV-07` | Reused | `EV-04`, `EV-16` | `EV-FS-6` | `EV-F-CRASH-RECOVERY` | `Polyglot crash recovery resumes durable workflow without duplicate side effects` (baseline) | `fam-con.ev-pnc` | `EVNavigatorTripWorkflow` | `Regression Guard (existing)` | `CON` | Must | MVP Regression |
| `UC-NAV-08` | Reused | `EV-04`, `EV-08` | `EV-FS-6` | `EV-F-IDEMPOTENCY-GUARD` | `Idempotency key replay returns original response and payload mismatch returns 409 conflict` (baseline) | `fam-con.ev-pnc` | `CommercialRoamingConciergeWorkflow` | `Regression Guard (existing)` | `CON` | Must | MVP Regression |
| `UC-NAV-09` | Extended | `EV-04`, `EV-18` | `EV-FS-2` | `EV-F-CHANNEL-MATRIX` | `Hybrid OCPI 2.2.1 bilateral/hub selection plus APP_REMOTE_START and RFID fallback channels` (`ev-emsp-abu-dhabi-london.feature`) | `fam-con.ev-pnc` | `evpnc-ocpi-emsp` | `PROP-CON-EMSP-06` (P1 Card 6) | `CON` | Must | MVP (P1) |
| `UC-NAV-10` | Extended | `EV-06`, `EV-07` | `EV-FS-5` | `EV-F-GUEST-QUOTE` | `Guest quotes in AED, SAR, TRY, EUR, GBP with local VAT, ar/en locales and integer minor units` (`ev-emsp-abu-dhabi-london.feature`) | `fam-con.ev-pnc` | `CommercialRoamingConciergeWorkflow` | `PROP-CON-EMSP-10` (deferred P2+) | `CON` | Should | Post-MVP (P2+) |
| `UC-NAV-11` | Extended | `EV-05`, `EV-09` | `EV-FS-5` | `EV-F-OPERATING-MODE` | `Jurisdiction operating mode applies Reseller in UAE/EU/UK and disclosed agent in Türkiye` (`ev-emsp-abu-dhabi-london.feature`) | `fam-con.ev-pnc` | `CommercialRoamingConciergeWorkflow` | `PROP-CON-EMSP-01` & `PROP-CON-EMSP-08` (P1) | `CON` | Must | MVP (P1) |
| `UC-NAV-12` | Extended | `EV-01`, `EV-03`, `EV-07` | `EV-FS-1` | `EV-F-FALLBACK-LADDER` | `PnC failure follows country fallback ladder (PnC -> App/RFID -> AFIR/contactless) with pre-auth compensation` (`ev-emsp-abu-dhabi-london.feature`) | `fam-con.ev-pnc` | `CommercialRoamingConciergeWorkflow` | `PROP-CON-EMSP-07` (P1 Card 7) | `CON` | Must | MVP (P1) |
| `UC-NAV-13` | Reused | `EV-11` | `EV-FS-3` | `EV-F-CONSENT-PDP-GUARD` | `Fail-closed Suite 7 consent PDP denies missing or revoked grants` (baseline + locked `EV-J2-REVOKE` / `EV-J3-OUTBOX`) | `fam-con.roaming-consent` | `consent-decision` | `Regression Guard (existing)` | `CON` | Must | MVP Regression |
| `UC-NAV-14` | Extended | `EV-05`, `EV-08`, `EV-09` | `EV-FS-5` | `EV-F-FX-SETTLEMENT` | `Foreign-currency settlement locks FX at CDR settlement within 3-5% card pre-auth buffer and emits local-currency tax invoice` (`ev-emsp-abu-dhabi-london.feature`) | `fam-con.ev-pnc` | `evpnc-payments` | `PROP-CON-EMSP-08` (P1 Card 8) | `CON` | Must | MVP (P1) |
| `UC-NAV-15` | Reused | `EV-17` | `EV-FS-6` | `EV-F-SOC-PROVENANCE` | `Vehicle SoC provenance validates freshness and source attribution` (baseline) | `fam-con.ev-pnc` | `evpnc-telemetry` | `Regression Guard (existing)` | `CON` | Must | MVP Regression |
| `UC-NAV-16` | Reused | `EV-16` | `EV-FS-6` | `EV-F-PROMPT-DEFENSE` | `Untrusted CPO metadata and prompt-injection payloads are sanitized fail-closed` (baseline) | `fam-con.ev-pnc` | `EVNavigatorTripWorkflow` | `Regression Guard (existing)` | `CON` | Must | MVP Regression |
| `UC-NAV-17` | New | `EV-02`, `EV-19` | `EV-FS-1` | `EV-F-EMSP-CONTRACT` | `Signed eMSP contract issues configurable AE-placeholder eMAID, binds PCID, attaches card pre-auth mandate (no stored value); missing consent fails closed` (`ev-emsp-abu-dhabi-london.feature`) | `fam-con.ev-pnc` | `evpnc-plugcharge` | `PROP-CON-EMSP-03` (P1 Card 3) | `CON` | Must | MVP (P1) |
| `UC-NAV-18` | New | `EV-01` | `EV-FS-1` | `EV-F-PNC-CERT` | `ISO 15118-2/-20 contract certificate installed via hub before departure; multi-day renewal timer preserves fallback ladder on failure` (`ev-emsp-abu-dhabi-london.feature`) | `fam-con.ev-pnc` | `evpnc-plugcharge` | `PROP-CON-EMSP-04` (P1 Card 4) | `CON` | Must | MVP (P1) |
| `UC-NAV-19` | New | `EV-03` | `EV-FS-1` | `EV-F-PKI-TRUST` | `Multi-root V2G/MO/OEM/PE trust check marks untrusted CPO stops PNC_NOT_TRUSTED with best fallback selectable` (`ev-emsp-abu-dhabi-london.feature`) | `fam-con.ev-pnc` | `evpnc-plugcharge` | `PROP-CON-EMSP-05` (P1 Card 5) | `CON` | Must | MVP (P1) |
| `UC-NAV-20` | New | `EV-18` | `EV-FS-2` | `EV-F-ROAMING-COVERAGE` | `Per-country OCPI 2.2.1 coverage register selects Middle East bilateral, Europe/Türkiye Hubject-first/GIREVE-secondary, or ad-hoc fallback` (`ev-emsp-abu-dhabi-london.feature`) | `fam-con.ev-pnc` | `evpnc-ocpi-emsp` | `PROP-CON-EMSP-06` (P1 Card 6) | `CON` | Must | MVP (P1) |
| `UC-NAV-21` | New | `EV-11`, `EV-12` | `EV-FS-3` | `EV-F-CONSENT-TRANSFER` | `Cross-border roaming authorization verifies jurisdiction pair and transfer basis fail-closed; missing basis blocks roaming while allowing ad-hoc` (`ev-emsp-abu-dhabi-london.feature`) | `fam-con.roaming-consent` | `consent-decision` | `PROP-CON-EMSP-02` (P1 Card 2) | `CON` | Must | MVP (P1) |
| `UC-NAV-22` | New | `EV-16` | `EV-FS-4` | `EV-F-LEG-FEASIBILITY` | `Official advisories only (source and date) exclude Syria/Iraq from default routing, block Iran, and offer UAE-to-port shipping bridge` (`ev-emsp-abu-dhabi-london.feature`) | `fam-con.ev-pnc` | `evpnc-planner` | `PROP-CON-EMSP-09` (deferred P2+) | `CON` | Should | Post-MVP (P2+) |
| `UC-NAV-23` | New | `EV-08`, `EV-10` | `EV-FS-5` | `EV-F-TRIP-STATEMENT` | `Single trip statement in contract currency (AED/TRY/EUR/GBP) with integer minor units, locked FX records and single loyalty points ledger` (`ev-emsp-abu-dhabi-london.feature`) | `fam-con.ev-pnc` | `evpnc-payments` | `PROP-CON-EMSP-10` (deferred P2+) | `CON` | Should | Post-MVP (P2+) |
| `UC-NAV-24` | New | `EV-09` | `EV-FS-5` | `EV-F-JURISDICTION-VAT` | `Local-currency tax invoices issued per jurisdiction VAT table (GİB e-Arşiv in Türkiye; reseller VAT profiles in UAE/EU/UK), once per CDR` (`ev-emsp-abu-dhabi-london.feature`) | `fam-con.ev-pnc` | `evpnc-invoicing` | `PROP-CON-EMSP-10` (deferred P2+) | `CON` | Should | Post-MVP (P2+) |
| `UC-NAV-25` | New | `EV-17` | `EV-FS-4` | `EV-F-BACKUP-STOP` | `Sparse leg attaches reachable backup stop when primary EVSE status is STALE (>15 min) and enforces sparse-leg reserve SoC` (`ev-emsp-abu-dhabi-london.feature`) | `fam-con.ev-pnc` | `evpnc-telemetry` | `PROP-CON-EMSP-09` (deferred P2+) | `CON` | Should | Post-MVP (P2+) |
| `UC-NAV-26` | New | `EV-06`, `EV-07` | `EV-FS-4` | `EV-F-DEPARTURE-BRIEFING` | `Pre-departure briefing summarizes PnC trust, fallback methods, shipping leg and marks unknown coverage UNKNOWN` (`ev-emsp-abu-dhabi-london.feature`) | `fam-con.ev-pnc` | `EVNavigatorTripWorkflow` | `PROP-CON-EMSP-11` (deferred P2+) | `CON` | Could | Post-MVP (P2+) |

---

## 5. Discrepancy Resolutions

### 5.1 Acyclic Dependency Order (No Cycle)

The initial implementation plan contained a circular dependency between `UC-NAV-14 ext` and `UC-NAV-23`. That cycle is eliminated with the fixed acyclic order:

1. **Card 1 (`PROP-CON-EMSP-01`) — Stage 6b currency/FX contract** (defines `CurrencyCode` `AED`/`TRY`/`EUR`/`GBP` + corridor codes, `fxRate` lock record, 3-5% pre-auth buffer config, `merchantOfRecord` mode, `AccessChannel`, `pncTrust`, `legs[].feasibility`).
2. **Card 8 (`PROP-CON-EMSP-08`) — `UC-NAV-14 ext` (P1 MVP)** depends on the **Stage 6b currency/FX contract (Card 1)**, NOT on `UC-NAV-23`.
3. **Card 10 (`PROP-CON-EMSP-10`) — `UC-NAV-23` (P2+)** depends on **`UC-NAV-14 ext`** (aggregates already-settled foreign-currency CDRs and FX lock records into the multi-currency trip statement and loyalty ledger).
4. **Card 10 (`PROP-CON-EMSP-10`) — `UC-NAV-24` (P2+)** depends on **`UC-NAV-23`** / `UC-NAV-14 ext`.

**Verified:** `Stage 6b currency/FX contract (Card 1) -> UC-NAV-14 ext (P1, Card 8) -> UC-NAV-23 (P2+, Card 10) -> UC-NAV-24 (P2+, Card 10)`. **No cycle.**

### 5.2 Java Runtime Baseline (Java 25 LTS)

- ADR-0024 and the earlier Navigator bundle referenced Java 26.
- Binding standing rule (owner ruling `23 Dec 2026`): **Java 25 LTS** (`JavaLanguageVersion.of(25)`, `options.release.set(25)`, distroless `java25` non-root runtime) supersedes Java 26 across all CON services and P1 construction cards 1-8.

### 5.3 Consent Purpose Reconciliation (No Duplication of Locked EV-J1..J4 Suites)

The extension draft used lowercase dotted purpose names (`roaming.share`, `vehicle.read`, `navigator.assist`, `L-02`), whereas `EV_PnC_Consent_decision`, `EV_PnC_Consent_registry`, `consent-v1.yaml`, and locked `EV-J1..J4` tests use canonical `UPPER_SNAKE_CASE` purpose codes (`CHARGING_AUTHORISATION`, `ROAMING_TOKEN_SYNC`, `ROAMING_AUTHORIZATION`, `ROAMING_SESSION_AND_CDR`, `ROAMING_TARIFF_AND_BILLING`, plus case-insensitive kebab aliases in locked `EV-J2-REVOKE`, `EV-J3-OUTBOX`, and `EV-J4-CAPTURE`).

| Extension Purpose Name | Canonical Suite 7 `PurposeCode` | Compatibility & Locked-Test Rule |
|---|---|---|
| `roaming.share` | `CHARGING_AUTHORISATION` (grant/PDP) + `ROAMING_AUTHORIZATION`, `ROAMING_TOKEN_SYNC`, `ROAMING_SESSION_AND_CDR`, `ROAMING_TARIFF_AND_BILLING` | Canonicalize via purpose alias map in `UC-NAV-21` (Card 2); never modify or weaken locked `e2e/ev-j2-revoke.feature`, `e2e/05_ev_j3_outbox.feature` (`EV-J3-OUTBOX`), or `e2e/06_ev_j4_capture.feature` (`EV-J4-CAPTURE`) or their `.eval.sha256` locks. |
| `vehicle.read` | `VEHICLE_TELEMETRY_READ` (additive catalogue entry) | Additive only; existing `EV-J1..J4` grants unchanged. |
| `navigator.assist` | `NAVIGATOR_TRIP_ASSIST` (additive catalogue entry) | Additive only; existing `EV-J1..J4` grants unchanged. |
| `L-02` (optional loyalty) | `LOYALTY_PROFILING` (additive optional entry) | Opt-in only; denial never blocks charging authorization. |

- **No duplication of locked work:** `EV-J3-OUTBOX` (outbox durability during broker outage) and `EV-J4-CAPTURE` (single capture / release compensation / duplicate CDR idempotency) remain the authoritative locked regression suites; `UC-NAV-14 ext` extends them additively for foreign-currency FX lock and configurable 3-5% pre-auth buffer without rewriting or duplicating their locked assertions.

### 5.4 `plugcharge` Module Placement (Existing CON Repo Only)

- No `EV_PNC_plugcharge` repository exists, and creating any new GitHub repository is **OWNER-ONLY**.
- **Resolution:** Place the `plugcharge` bounded module inside existing CON repository **`COPUR/EV_PNC_ocpi-emsp`** (package/module `plugcharge` for `UC-NAV-17` contract/eMAID/PCID onboarding, `UC-NAV-18` certificate lifecycle, and `UC-NAV-19` multi-root trust evaluation), with hub PNCP message contracts/adapters in existing **`COPUR/EV_PNC_hub-contracts`** and **`COPUR/EV_PNC_hub-gateway`**. Zero new repositories required.

### 5.5 No Redis

- **No Redis** is required or added for eMSP corridor simulation construction cards 1-8.
- State persistence uses PostgreSQL transactional storage, Temporal durable workflow state, and bounded in-process caches only. Zero new runtime dependencies are introduced by this mapping PR.

---

## 6. Draft Gherkin Review and Proposed Corrections

> Proposal only: neither `traceability.csv` nor existing locked `.feature` files are modified in this mapping step.

| Draft Scenario / Area | Gap Identified | Proposed Correction for Construction Cards |
|---|---|---|
| `UC-NAV-01` (multi-country corridor legs) | Draft listed `UAE, KSA, JOR, SYR, TUR, EU and UK` as a single default overland corridor, conflicting with Decision 1. | Update default corridor legs to exclude Syria, Iraq, and Iran (`UAE -> SHIPPING_BRIDGE (UAE port to Turkish/EU port) -> TUR -> EU -> UK`); add negative scenario asserting Iran is **blocked** (zero routing, roaming, or payment) and Syria/Iraq are never auto-routed. |
| `UC-NAV-22` (advisory leg feasibility) | Draft did not assert rejection when an advisory lacks official source or date, or assert no proprietary safety claim. | Require `source` and `publishedDate` on every advisory; fail closed if unverified; explicitly assert Iran status `BLOCKED` and Syria/Iraq `ADVISORY`/`RESTRICTED`. |
| `UC-NAV-17` & `UC-NAV-21` (consent purposes) | Draft referenced `"roaming.share"` directly without reconciling canonical `CHARGING_AUTHORISATION` / `ROAMING_AUTHORIZATION` codes used by `EV-J1..J4`. | Reference canonical `CHARGING_AUTHORISATION` / `ROAMING_AUTHORIZATION` (with documented alias mapping for `roaming.share`) and verify `originJurisdiction`, `disclosureJurisdiction`, `transferBasis` without PII in receipts. |
| `UC-NAV-17` (eMSP identity & payment mandate) | Draft did not explicitly verify configurable `AE` placeholder country code / Provider ID, canonical eMI3 check digit, or card pre-auth with no stored value. | Add assertions for configurable tenant `countryCode` (default `AE`), placeholder `providerId`, canonical ISO 15118/eMI3 eMAID check digit, and card pre-auth mandate with **no stored value**. |
| `UC-NAV-14` & `UC-NAV-11` (settlement & operating mode) | Draft did not specify 3-5% pre-auth FX buffer, contract-currency settlement (`AED`/`TRY`/`EUR`/`GBP`) vs local CPO payout, Reseller (UAE/EU/UK) vs disclosed agent (Türkiye), or local-currency tax invoice. | Add explicit scenario assertions for 3-5% configurable pre-auth buffer, FX lock timestamp at CDR settlement, bounded capture + hold release compensation, Reseller vs disclosed agent mode, and local-currency statutory tax invoice. |
| `UC-NAV-20` & `UC-NAV-09` (roaming strategy) | Draft did not encode Hybrid OCPI 2.2.1 preference order (Middle East bilateral; Europe/Türkiye Hubject first, GIREVE secondary). | Add explicit scenario verifying Hubject selected ahead of GIREVE in Europe/Türkiye and bilateral OCPI in UAE/Middle East, all in simulation. |
| `UC-NAV-18` (certificate failure fallback) | Draft covered renewal failure but omitted initial OCSP/CRL revocation failure. | Add negative scenario verifying revoked contract certificate transitions cleanly to fallback ladder with zero unconsented token leak. |

---

## 7. Proposed Simulation Construction Cards (Proposals Only — Not Created)

Conditional Gate A (`30 Dec 2026`) covers **P1 simulation construction cards 1-8 only**, in existing CON repos, on **Java 25 LTS**, with **no Redis**. Cards 1-8 remain staged (`CON-79`) and **must not start** until this mapping PR is verified and merged. Cards 9-11 wait for the P1 exit checkpoint.

| Proposed Card ID | Proposed Title | UseCaseIds | Target Existing CON Repo(s) | Temporal Namespace | Depends On | Phase & Gate |
|---|---|---|---|---|---|---|
| `PROP-CON-EMSP-01` | Stage 6b contract extension (AED/TRY/EUR/GBP currencies, FX lock, 3-5% buffer, operating mode, channels, trust, legs) | All extended (`UC-NAV-01..05`, `09..12`, `14`) | `COPUR/EV_PNC_docs`, `COPUR/EV_PnC_Consent_contracts` | `fam-con.ev-pnc` | Mapping PR (`CON-78` / `ORCH-60`) merged | P1 MVP Simulation (Conditional Gate A) |
| `PROP-CON-EMSP-02` | Cross-border consent transfer basis & canonical purpose reconciliation | `UC-NAV-21` (+ `UC-NAV-13` regression) | `COPUR/EV_PnC_Consent_decision`, `COPUR/EV_PnC_Consent_registry` | `fam-con.roaming-consent` | `PROP-CON-EMSP-01` | P1 MVP Simulation (Conditional Gate A) |
| `PROP-CON-EMSP-03` | Contract onboarding, configurable AE eMAID, PCID binding & card pre-auth mandate (no stored value) | `UC-NAV-17` | `COPUR/EV_PNC_ocpi-emsp` (`plugcharge` module), `COPUR/EV_PNC_payments` | `fam-con.ev-pnc` | `PROP-CON-EMSP-01`, `PROP-CON-EMSP-02` | P1 MVP Simulation (Conditional Gate A) |
| `PROP-CON-EMSP-04` | ISO 15118-2/-20 contract certificate provisioning & renewal timer (simulator) | `UC-NAV-18` | `COPUR/EV_PNC_ocpi-emsp` (`plugcharge` module), `COPUR/EV_PNC_hub-gateway` | `fam-con.ev-pnc` | `PROP-CON-EMSP-03` | P1 MVP Simulation (Conditional Gate A) |
| `PROP-CON-EMSP-05` | Multi-root V2G/MO/OEM/PE trust evaluation (static trust list) | `UC-NAV-19` | `COPUR/EV_PNC_ocpi-emsp` (`plugcharge` module), `COPUR/EV_PNC_hub-gateway` | `fam-con.ev-pnc` | `PROP-CON-EMSP-04` | P1 MVP Simulation (Conditional Gate A) |
| `PROP-CON-EMSP-06` | Per-country OCPI 2.2.1 coverage register (ME bilateral, EU/TR Hubject-first, GIREVE secondary) & access channels | `UC-NAV-20`, `UC-NAV-09` ext | `COPUR/EV_PNC_ocpi-emsp`, `COPUR/EV_PNC_hub-gateway` | `fam-con.ev-pnc` | `PROP-CON-EMSP-01` | P1 MVP Simulation (Conditional Gate A) |
| `PROP-CON-EMSP-07` | Ordered country fallback ladder & pre-auth release compensation | `UC-NAV-12` ext | `COPUR/EV_PNC_ocpi-emsp`, `COPUR/EV_PNC_payments` | `fam-con.ev-pnc` | `PROP-CON-EMSP-05`, `PROP-CON-EMSP-06` | P1 MVP Simulation (Conditional Gate A) |
| `PROP-CON-EMSP-08` | Foreign-currency settlement (AED/TRY/EUR/GBP), CDR FX lock, 3-5% buffer, operating mode & local-currency tax invoice | `UC-NAV-14` ext, `UC-NAV-11` ext | `COPUR/EV_PNC_payments`, `COPUR/EV_PNC_invoicing` | `fam-con.ev-pnc` | `PROP-CON-EMSP-01` (Stage 6b currency/FX contract; **no cycle**) | P1 MVP Simulation (Conditional Gate A) |
| `PROP-CON-EMSP-09` | Corridor legs, shipping bridge, official advisory feasibility & sparse-leg backup stops | `UC-NAV-01/03/04/05` ext, `UC-NAV-22`, `UC-NAV-25` | `COPUR/EV_PNC_planner`, `COPUR/EV_PNC_telemetry` | `fam-con.ev-pnc` | P1 Exit Checkpoint | Deferred P2+ (not in Gate A cards 1-8) |
| `PROP-CON-EMSP-10` | Multi-currency trip statement, cross-currency loyalty ledger, guest quotes & jurisdiction VAT profiles | `UC-NAV-02/10` ext, `UC-NAV-23`, `UC-NAV-24` | `COPUR/EV_PNC_payments`, `COPUR/EV_PNC_invoicing`, `COPUR/EV_PNC_loyalty` | `fam-con.ev-pnc` | `PROP-CON-EMSP-08` (`UC-NAV-14` ext) + P1 Exit | Deferred P2+ (not in Gate A cards 1-8) |
| `PROP-CON-EMSP-11` | Pre-departure corridor fallback readiness briefing | `UC-NAV-26` | `COPUR/EV_PNC_planner`, `COPUR/EV_PNC_pilot-analytics` | `fam-con.ev-pnc` | `PROP-CON-EMSP-05`, `PROP-CON-EMSP-06`, `PROP-CON-EMSP-09` | Deferred P2+ (not in Gate A cards 1-8) |

---

## 8. OWNER-ONLY Boundaries (Not Applied, Never Automated)

Every live, commercial, legal, contractual, incorporation, licensing, registration, repository-creation, and production release action stays **OWNER-ONLY**:

| Step | Classification | Notes |
|---|---|---|
| Live vehicle shipping contracts or enabling Syria, Iraq, or Iran transit legs | **OWNER-ONLY** | Iran stays blocked; Syria/Iraq stay excluded from default routing. |
| Legal entity selection and incorporation (UAE, Türkiye, EU, UK) | **OWNER-ONLY** | Simulation uses a non-legal simulated entity only. |
| Energy, eMSP, VAT, and e-money licensing and external tax/privacy legal sign-off | **OWNER-ONLY** | Card pre-auth only in simulation; no stored value. |
| Applying for and registering a real eMSP Provider ID / country code | **OWNER-ONLY** | Simulation uses configurable `AE` placeholder and non-production Provider ID. |
| Hubject / GIREVE commercial memberships, fees, and bilateral CPO contracts | **OWNER-ONLY** | Simulation uses `EV_PNC_simulator` only. |
| Live PSP, FX treasury, settlement bank, and statutory billing integrations | **OWNER-ONLY** | Simulation models FX lock and invoice profiles only. |
| Creating any new GitHub repository (e.g., standalone `EV_PNC_plugcharge`) | **OWNER-ONLY** | `plugcharge` module lives inside existing `COPUR/EV_PNC_ocpi-emsp`. |
| Gate B approval, production deployment, and live commercial launch | **OWNER-ONLY** | Agents stay read-only in production; staged rollout requires owner Gate B. |
