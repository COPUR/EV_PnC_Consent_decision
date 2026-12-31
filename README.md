# EV_PnC_Consent_decision

Fail-closed Roaming Policy Decision Point (PDP) evaluating `(tenantId, driverRef, hubId, purposeCode, requestedDataCategories)` at `p95 <= 50 ms` (`RC-GATE-001`, `RC-GATE-002`, `RC-GATE-003`, `RC-SFG-001`, `RC-NFR-001`).

Part of the **EV Owners Roaming Consent** project: a central, neutral consent registry and decision point for EV owners' roaming data (which hub may receive which data, for which purpose, under which KVKK safeguard).

## Architecture & Capabilities

- **CQRS Read Model & PostgreSQL/Redis Backing Store (`com.evpnc.consent.decision.projection`, `persistence`)**: `ConsentReadModelStore` backed by `PostgresRedisConsentStore` persists safeguards, grants, ES256 signed ISO/IEC TS 27560 receipts, charging sessions, and Redis daily spend caps when `DATABASE_URL` / `REDIS_URL` are configured.
- **OAuth2 / OIDC Bearer JWT & Local Issuer (`com.evpnc.consent.decision.auth`)**: Protects `/v1/**` with RS256 Bearer JWT validation (signature via JWKS, `iss`, `aud`, `exp`, `nbf`, `alg:none` rejection, scope checks, and `tenant_id` binding). When `AUTH_MODE=local-issuer` (forbidden in `production` non-loopback origins), exposes `/.well-known/openid-configuration`, `/jwks.json`, and `/oauth/token`.
- **Operator Console (`com.evpnc.consent.decision.web`)**: `GET /` redirects same-origin to `/operator/`, providing an operator sign-in and P0 consented charging session + receipt runner.
- **Bounded TTL/LRU Cache & Fail-Closed Evaluation (`cache`, `service`)**: `BoundedDecisionCache` caches `ALLOW` decisions up to `min(ttl, grantExpiry, safeguardExpiry, 900s)` and evicts immediately on revocation; `DENY` is never cached (`Cache-Control: no-store`).
- **REST Endpoints (`api`)**:
  - `POST /v1/decisions/evaluate` (canonical OpenAPI 3.1 path + `POST /v1/decisions:evaluate` alias, propagating `X-Mandate-Id` into `ev.consent.decision-logged.v1` CloudEvents `mandateid`)
  - `POST /v1/grants`, `GET /v1/grants/{grantId}/receipt`, `POST /v1/grants/{grantId}/revoke`, `GET /v1/grants/{grantId}/revocation-audit`, `POST /v1/sessions/authorize` (honoring `Idempotency-Key` + `X-Mandate-Id`)
  - `POST /v1/projections/grants`, `POST /v1/projections/safeguards`
  - `/actuator/health`, `/actuator/health/liveness`, `/actuator/health/readiness`

## Tech Stack

- Java 25 LTS (`options.release.set(25)`), Spring Boot `4.1.2`, Gradle `9.8.2`, Nimbus JOSE+JWT `10.11`, PostgreSQL `17.11`, Redis `8.6.9`, Checkstyle (`maxWarnings = 0`), JaCoCo (`>= 85%`), zero Kotlin (`ADR-0012 rev 0.4`).

## Exposed Services, PoV & ASP Registration (`COPUR/Api-Souq-Plus`)

- **Point of View (PoV)**: Fail-closed roaming PDP sub-50 ms authorization boundary for EV-J1..EV-J4 journeys within the bounded EV PnC consent context (`p95 <= 50 ms`, no cross-family runtime coupling).
- **ASP Registration**: Registered in-repo via [`api-manifest.yaml`](api-manifest.yaml) targeting `COPUR/Api-Souq-Plus` (`serviceId: ev-pnc-consent-decision`, OpenAPI 3.1.0 [`openapi/consent-decision-v1.yaml`](openapi/consent-decision-v1.yaml), AsyncAPI 3.0.0 [`asyncapi/consent-decision-events-v1.yaml`](asyncapi/consent-decision-events-v1.yaml)).
- **BDAT Architecture Vision**:
  - **Business**: Autonomous EV-J1..J4 consent & spend-cap gating under KVKK Art. 9 safeguards (`EV-KPI-02`).
  - **Data**: Pseudonymous read-model projections (`ConsentReadModelStore`, `PostgresRedisConsentStore`) + bounded idempotency & L1/L2 decision caches (`CON_DECISION_IDEMPOTENCY_*`).
  - **Application**: Stateless fail-closed PDP (`ConsentDecisionService`), transactional outbox (`AsyncDecisionAuditSink`, `mandateid` CloudEvents), and idempotent grant/session REST boundary.
  - **Technology**: Twelve-Factor JVM container on Java 25 LTS with RS256 JWKS auth, PostgreSQL outbox, Redis L2/spend-cap atomic scripts, and Kafka event consumers/relay.

## Local Twelve-Factor Stack & Tests

```bash
./gradlew clean check --no-daemon
./deploy/start.sh   # runs mac_guard.sh, generates .env from .env.example, starts con-dev
./deploy/smoke.sh   # runs Playwright browser + API P0 journey and restart disposability check
./deploy/stop.sh    # stops con-dev keeping volumes
```

## Ownership

Owning squad: **CON Consent** (`consent-agent`, Kaneo board `CON`) · Visibility: public · Wave 1.

## DORA Baseline

- First merged PR: `#2` (`2026-10-27T20:44:26Z`, `Add CI auditor workflow and .gitleaks.toml`)
- Latest merged PR recorded at baseline: `#19` (`2026-12-16T02:15:38Z`, `CON-13`)
- Merged PR count: `13` over `49.23` days (`1.85` merges/week; first PR lead time `34.12h`, median lead time `0.16h`)

## License

Apache-2.0
