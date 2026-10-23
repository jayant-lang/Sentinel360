# Sentinel360 AI — Testing, Quality & Production Readiness

## 1. Testing Matrix & Coverage Targets
Sentinel360 enforces a comprehensive testing regime across 11 critical domains:

| Domain | Scope | Target Metrics | Tools / Frameworks |
| :--- | :--- | :--- | :--- |
| **Unit Testing** | Parser logic, canonical event validation, risk fusion formulas, policy rules | > 85% Code Coverage | `pytest`, `pytest-asyncio` |
| **Integration** | Ingestion pipeline, database transactions, graph queries, WebSocket broadcasts | Zero unhandled exceptions | `pytest`, `httpx`, TestContainers |
| **Adversarial & Injection** | Direct jailbreaks, indirect document injections, role flips, canary word leakage | 100% of benchmark vectors blocked | Custom Red-Team Harness |
| **Agent Capability** | Tool scope enforcement, parameter schema validation, token budget exhaustion | Zero unauthorized tool executions | Agent Capability Sandbox |
| **Kill Switch & Circuit Breaker** | Instant cessation of automated containment upon kill-switch trip | < 100ms response cutoff | Automated Circuit-Breaker Suite |
| **Audit Ledger Integrity** | SHA-256 hash chaining, detection of bit-level tamper mutations | 100% tamper detection rate | Cryptographic verification tests |
| **Security Scanning** | SAST, dependency vulnerability scanning (SCA), secrets detection | Zero High/Critical CVEs | Bandit, Safety, Trivy, TruffleHog |
| **UI & Accessibility** | 60-30-10 compliance, keyboard navigation, reduced motion, ARIA live feeds | WCAG 2.1 AA | Vitest, React Testing Library |

---

## 2. Production Readiness Acceptance Criteria
- [x] Strict canonical event schema validation enforced on all inputs.
- [x] Zero hardcoded credentials or API tokens in codebase or logs.
- [x] Deterministic policy engine separates authorization from LLM output.
- [x] Global Kill Switch and per-action circuit breakers verified functional.
- [x] Automated post-condition verification checks executed on all containment actions.
- [x] Append-only audit records cryptographically sealed with SHA-256 hash chaining.
- [x] Desktop Companion completely unprivileged and isolated from security authority.
- [x] Health status exposes true degraded states without falsely displaying `PROTECTED`.
