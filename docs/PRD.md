# Sentinel360 AI — Product Requirements Document (PRD)

## 1. Master Product Definition
Sentinel360 AI is a unified security control plane combining insider-threat detection, graph anomaly detection, API security, AI-agent monitoring, prompt-injection defense, real-time alerting, and policy-controlled autonomous response. It is designed as an operational, resilient security control system rather than a simulated dashboard.

### Core Operating Principle
> **AI recommends. Policy decides. Authorization constrains. Sandbox executes. Verification checks. Audit proves.**

No security product can honestly guarantee perfect or unbreakable protection. The platform therefore mandates:
- **Defense in depth**: Multiple overlapping detection and control layers.
- **Bounded blast radius**: Isolated failure boundaries and least privilege.
- **Independent detection layers**: Deterministic rules operating alongside statistical and heuristic models.
- **Truthful degraded-state reporting**: Transparent reporting of system health without masking degraded components.

---

## 2. Problem Statement
Modern enterprises operate across diverse, disparate asset classes: identities, cloud endpoints, microservice APIs, relational/NoSQL databases, and autonomous AI agents. Conventional security tooling monitors these vectors in silos:
- UEBA systems lack awareness of LLM prompt injections or agent tool misuse.
- API gateways lack contextual awareness of user graph baselines or lateral movement.
- LLM guardrails execute without integration into enterprise incident management or autonomous containment control planes.

Sentinel360 correlates telemetry across identity, network, application, database, and AI agent domains into a unified security graph to stop composite attack chains.

---

## 3. Users & Personas
- **SOC Analysts**: Investigate alerts, correlate multi-stage incident timelines, approve high-impact containment actions.
- **Security Engineers**: Author detection rules, tune anomaly baselines, maintain API schemas and tool allowlists.
- **CISOs & Security Leadership**: Monitor enterprise posture, verify cryptographic audit integrity, enforce compliance and privacy boundaries.
- **Incident Responders**: Execute forensic graph queries, quarantine compromised identities/agents, analyze root cause.
- **DevSecOps & AI Application Owners**: Enforce agent capability models, prevent prompt injections, audit LLM tool interactions.

---

## 4. Functional Requirements
1. **Secure Ingestion & Normalization**: Ingest security events via authenticated REST and streaming protocols into a canonical schema.
2. **Security Graph Construction**: Maintain a continuous topological graph of nodes (User, Device, IP, Agent, Tool, Resource) and edges (AUTHENTICATED, ACCESSED, CALLED, etc.).
3. **Behavioral Baselines (UEBA)**: Model statistical baselines for login times, IP ranges, request rates, data volumes, and endpoint access sequences.
4. **Graph & Sequence Anomaly Detection**: Identify rare edges, lateral movement paths, and out-of-order API sequences (e.g. `LOGIN -> ADMIN -> USERS -> EXPORT`).
5. **AI Agent Monitoring & Prompt Defense**: Validate agent inputs and outputs across all injection boundaries (User→Agent, Document→Agent, Tool→Agent, API→Agent).
6. **Multi-Signal Risk Fusion**: Calculate a contextual risk score (0–100) combining rule hits, behavioral deviation, graph topology, and asset sensitivity.
7. **Policy-Controlled Containment**: Automated execution of low-risk containment (rate limiting, session quarantine) alongside human-gated approval for high-impact actions (account deletion, database shutdowns).
8. **Tamper-Evident Audit Logging**: Cryptographically hash-chained (SHA-256) append-only audit trail for all events, decisions, and containment actions.
9. **Desktop Security Companion (Mate)**: Unprivileged ambient desktop companion providing real-time status, event-driven sword containment animations, and human-readable updates.

---

## 5. Non-Functional Requirements
- **Availability Target**: 99.9%+ availability in clustered deployments.
- **Detection Latency**: <5 seconds target detection latency under standard workload conditions.
- **Containment Latency**: <10 seconds safe-response execution latency after authorization.
- **Scalability**: Horizontal scaling for event ingestion and stream processors.
- **Graceful Degradation**: Independent operation of rule-based detection if graph or AI components fail.
- **LLM Independence**: Security controls do not rely solely on LLMs; fallback deterministic engines ensure protection.

---

## 6. Risk Bands & Containment Matrix
| Risk Band | Score Range | Description | Default Response |
| :--- | :--- | :--- | :--- |
| **LOW** | 0 – 29 | Routine operations or minor baseline variance | Log event, update running baselines |
| **MEDIUM** | 30 – 59 | Suspicious sequence or unusual parameter set | Enrich event, increase monitoring fidelity, soft rate-limiting |
| **HIGH** | 60 – 79 | High-confidence abuse, prompt injection, rare graph traversal | Automated temporary session restriction, token quarantine, policy-authorized agent isolation |
| **CRITICAL** | 80 – 100 | Active multi-stage attack chain or severe exfiltration attempt | Instant automated containment + SOC alert; Human-gated destructive action queue |

### Containment Authority Matrix
- **Automatic Execution**: Rate limiting, temporary session suspension, API token quarantine, AI agent tool sandbox isolation, mandatory re-authentication.
- **Human Approval Required**: Permanent account deletion, credential revocation, production server/database shutdowns, destructive remediation, mass network blocking, policy alteration.
