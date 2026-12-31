# EV_PnC_Consent_decision — Active TODO Checklist

- [x] Implement Java 25 LTS + Spring Boot 4.1.2 Roaming PDP (`com.evpnc.consent.decision`) with zero Kotlin.
- [x] Verify `ConsentDecisionService`, MockMvc integration tests, Actuator probes, and 2,000-eval `p95 <= 50 ms` test via `./gradlew clean check --no-daemon`.
- [x] Add SHA-pinned `.github/workflows/ci.yml`, pinned `.github/workflows/auditor.yml`, `.github/actionlint.yaml`, `.github/CODEOWNERS`, `CLAUDE.md`, distroless non-root `Dockerfile`, and `.gitignore` guardrails.
- [x] Wire live Kafka consumer/producer adapters and Redis L2 cache in Wave 2.
- [x] Implement PnC consent revocation idempotency and durable append-only PostgreSQL hash-chained audit ledger (`CON-88`/`CON-90`).
