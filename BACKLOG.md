# EV_PnC_Consent_decision — Backlog

## Completed (Wave 1)
- [x] **DEC-1 (CQRS Read Model & Bounded Cache)**: Implemented `GrantProjection`, `SafeguardProjection`, monotonic-version `ConsentReadModelStore`, and `BoundedDecisionCache` (LRU + TTL <= 900s + immediate revocation invalidation).
- [x] **DEC-2 (Fail-Closed Roaming PDP)**: Implemented `ConsentDecisionService` (`ALLOW`/`DENY`), `RC-SFG-001` KVKK safeguard check, `RC-GATE-003` category subset check, and virtual-thread async `ev.consent.decision-logged.v1` CloudEvents sink.
- [x] **DEC-3 (HTTP API & Probes)**: Implemented `POST /v1/decisions:evaluate`, `POST /v1/projections/grants`, `POST /v1/projections/safeguards`, Actuator liveness/readiness probes, and `@RestControllerAdvice` RFC 9457 `ProblemDetail`.
- [x] **DEC-4 (Verification & Governance)**: Added JUnit 5 + MockMvc tests including 2,000-eval `p95 <= 50 ms` check (`RC-NFR-001`), Checkstyle (`maxWarnings = 0`), non-root `Dockerfile`, SHA-pinned `ci.yml`, `auditor.yml`, `CODEOWNERS`, `CLAUDE.md`, and `.gitignore` guardrails.

## Next Waves (Wave 2–3)
- [ ] **DEC-5 (Kafka Consumers & Producer)**: Bind Kafka consumer for `ev.consent.grant-changed.v1` / `ev.consent.safeguard-changed.v1` and Kafka producer for `ev.consent.decision-logged.v1`.
- [ ] **DEC-6 (Redis L2 Cache)**: Add distributed Redis L2 cache alongside local L1 `BoundedDecisionCache` with pub/sub revocation invalidation.
