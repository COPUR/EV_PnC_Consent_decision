# EV_PnC_Consent_decision

Fail-closed Roaming Policy Decision Point (PDP) evaluating `(tenantId, driverRef, hubId, purposeCode, requestedDataCategories)` at `p95 <= 50 ms` (`RC-GATE-001`, `RC-GATE-002`, `RC-GATE-003`, `RC-SFG-001`, `RC-NFR-001`).

Part of the **EV Owners Roaming Consent** project: a central, neutral consent registry and decision point for EV owners' roaming data (which hub may receive which data, for which purpose, under which KVKK safeguard).

## Architecture & Capabilities

- **CQRS Read Model (`com.evpnc.consent.decision.projection`)**: `ConsentReadModelStore` stores monotonic-versioned `GrantProjection` and `SafeguardProjection` records ingested via `POST /v1/projections/grants` and `POST /v1/projections/safeguards`.
- **Bounded TTL/LRU Cache (`com.evpnc.consent.decision.cache`)**: `BoundedDecisionCache` caches `ALLOW` decisions up to `min(ttl, grantExpiry, safeguardExpiry, 900s)` and immediately evicts entries on any grant revocation or safeguard suspension/revocation. `DENY` decisions are never cached (`Cache-Control: no-store`).
- **Fail-Closed Evaluation (`com.evpnc.consent.decision.service`)**: `ConsentDecisionService` verifies active non-expired grant, requested data-category subset (`RC-GATE-003`), and active KVKK Art. 9 cross-border safeguard (`RC-SFG-001`), failing closed to `DENY` on missing, expired, revoked, or errored state.
- **Async CloudEvents Audit Sink (`com.evpnc.consent.decision.audit`)**: Virtual-thread `AsyncDecisionAuditSink` emits `ev.consent.decision-logged.v1` events with `ADR-0010` CloudEvents headers without blocking the evaluation hot path.
- **REST, Observability & Sunset Filter (`com.evpnc.consent.decision.api`, `com.evpnc.consent.decision.web`)**:
  - `POST /v1/decisions/evaluate` (canonical OpenAPI 3.1 path; `POST /v1/decisions:evaluate` retained as backward-compatible alias; requires `X-Tenant-Id`)
  - `POST /v1/projections/grants` (requires `X-Tenant-Id`)
  - `POST /v1/projections/safeguards` (requires `X-Tenant-Id`)
  - `/actuator/health`, `/actuator/health/liveness`, `/actuator/health/readiness`
  - `@RestControllerAdvice` `DecisionExceptionHandler` returning RFC 9457 `ProblemDetail` (`application/problem+json`).
  - `ApiObservabilityAndSunsetFilter`: propagates `X-Request-ID` and W3C `traceparent` headers on every PDP response and emits RFC 8594 `Deprecation: true`, `Sunset: Wed, 30 Jun 2027 23:59:59 GMT`, and `Link: </v1/decisions/evaluate>; rel="sunset"` headers on legacy `/api/v1/*` alias paths.

## Tech Stack

- Java 26 (`JavaLanguageVersion.of(26)`), Spring Boot `4.1.2`, Gradle `9.8.2`, Checkstyle (`maxWarnings = 0`), zero Kotlin (`ADR-0012 rev 0.4`).

## Run and Test

```bash
./gradlew bootRun
./gradlew clean check --no-daemon
```

## Ownership

Owning squad: **CON Consent** (`consent-agent`, Kaneo board `CON`) · Visibility: public · Wave 1.

## License

Apache-2.0
