# EV_PnC_Consent_decision

Fail-closed Roaming Policy Decision Point (PDP) evaluating `(tenantId, driverRef, hubId, purposeCode, requestedDataCategories)` at `p95 <= 50 ms` (`RC-GATE-001`, `RC-GATE-002`, `RC-GATE-003`, `RC-SFG-001`, `RC-NFR-001`).

Part of the **EV Owners Roaming Consent** project: a central, neutral consent registry and decision point for EV owners' roaming data (which hub may receive which data, for which purpose, under which KVKK safeguard).

## Architecture & Capabilities

- **CQRS Read Model & PostgreSQL/Redis Backing Store (`com.evpnc.consent.decision.projection`, `persistence`)**: `ConsentReadModelStore` backed by `PostgresRedisConsentStore` persists safeguards, grants, ES256 signed ISO/IEC TS 27560 receipts, charging sessions, and Redis daily spend caps when `DATABASE_URL` / `REDIS_URL` are configured.
- **OAuth2 / OIDC Bearer JWT & Local Issuer (`com.evpnc.consent.decision.auth`)**: Protects `/v1/**` with RS256 Bearer JWT validation (signature via JWKS, `iss`, `aud`, `exp`, `nbf`, `alg:none` rejection, scope checks, and `tenant_id` binding). When `AUTH_MODE=local-issuer` (forbidden in `production` non-loopback origins), exposes `/.well-known/openid-configuration`, `/jwks.json`, and `/oauth/token`.
- **Operator Console (`com.evpnc.consent.decision.web`)**: `GET /` redirects same-origin to `/operator/`, providing an operator sign-in and P0 consented charging session + receipt runner.
- **Bounded TTL/LRU Cache & Fail-Closed Evaluation (`cache`, `service`)**: `BoundedDecisionCache` caches `ALLOW` decisions up to `min(ttl, grantExpiry, safeguardExpiry, 900s)` and evicts immediately on revocation; `DENY` is never cached (`Cache-Control: no-store`).
- **REST Endpoints (`api`)**:
  - `POST /v1/decisions/evaluate` (canonical OpenAPI 3.1 path + `POST /v1/decisions:evaluate` alias)
  - `POST /v1/grants`, `GET /v1/grants/{grantId}/receipt`, `POST /v1/sessions/authorize`
  - `POST /v1/sessions/pre-authorize`, `POST /v1/sessions/{sessionId}/capture`, `POST /v1/sessions/{sessionId}/release`, `GET /v1/sessions/{sessionId}` (`EV-J4-CAPTURE` spend-cap hold, single-invoice capture, decline compensation, and duplicate-CDR idempotency)
  - `POST /v1/projections/grants`, `POST /v1/projections/safeguards`
  - `/actuator/health`, `/actuator/health/liveness`, `/actuator/health/readiness`

## EV-J4-CAPTURE Session Settlement Flow

```mermaid
sequenceDiagram
    participant Op as Operator / eMSP
    participant PDP as Consent Decision PDP
    participant Cap as Spend-Cap Store (Redis/Local)
    participant Outbox as Outbox (ev.consent.session-capture.v1)

    Op->>PDP: POST /v1/sessions/pre-authorize (Idempotency-Key)
    PDP->>Cap: tryDebitSpendCap(tenant, driver, amountMinor)
    PDP-->>Op: 201 PRE_AUTHORIZED (invoiceCount=0)

    alt Payment Provider Approves Capture
        Op->>PDP: POST /v1/sessions/{id}/capture (cdrId, CAPTURED)
        PDP->>Outbox: insertIdempotent(SessionCaptured)
        PDP-->>Op: 200 CAPTURED (invoiceRef, invoiceCount=1)
        Op->>PDP: Duplicate CDR / Timeout Retry (same cdrId)
        PDP-->>Op: 200 CAPTURED (idempotentReplay=true, invoiceCount=1)
    else Payment Provider Declines Capture
        Op->>PDP: POST /v1/sessions/{id}/capture (cdrId, DECLINED)
        PDP->>Cap: releaseSpendCap(tenant, driver, preAuthAmount)
        PDP->>Outbox: insertIdempotent(SessionPreAuthReleased)
        PDP-->>Op: 200 RELEASED (invoiceRef=null, invoiceCount=0)
    else Payment Provider Timeout
        Op->>PDP: POST /v1/sessions/{id}/capture (cdrId, TIMEOUT)
        PDP-->>Op: 504 CAPTURE_PROVIDER_TIMEOUT (pre-auth kept, no invoice)
    end
```

## Tech Stack

- Java 26 (`JavaLanguageVersion.of(26)`), Spring Boot `4.1.2`, Gradle `9.8.2`, Nimbus JOSE+JWT `10.11`, PostgreSQL `17.11`, Redis `8.6.9`, Checkstyle (`maxWarnings = 0`), JaCoCo (`>= 85%`), zero Kotlin (`ADR-0012 rev 0.4`).

## Local Twelve-Factor Stack & Tests

```bash
./gradlew clean check --no-daemon
./deploy/start.sh   # runs mac_guard.sh, generates .env from .env.example, starts con-dev
./deploy/smoke.sh   # runs Playwright browser + API P0 journey and restart disposability check
./deploy/stop.sh    # stops con-dev keeping volumes
```

## Ownership

Owning squad: **CON Consent** (`consent-agent`, Kaneo board `CON`) · Visibility: public · Wave 1.

## License

Apache-2.0
