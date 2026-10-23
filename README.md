# Sentinel360 AI — Enterprise Cybersecurity Control Plane (V2)

Sentinel360 AI is a unified security operations and autonomous defense control plane correlating identity, endpoint, application, API, cloud, AI agent, and resource activity into a unified topological security graph, evidence model, and policy-controlled autonomous response engine.

> **Core Operating Principle:**
> *AI recommends -> Policy decides -> Authorization constrains -> Capability broker limits -> Sandbox executes -> Independent verification checks -> Audit proves.*

---

## 1. System Overview

Sentinel360 correlates telemetry across disparate enterprise domains into an explainable, defensible security architecture:
- **Data Plane**: Schema validation, canonical event normalization, OpenTelemetry parsing, high-throughput detection mesh.
- **Analytics Plane**: UEBA behavioral baselines, peer-group analytics, graph topological engine (rare edges, attack paths, privilege reachability), sequence detector, risk fusion engine (0-100 risk + confidence).
- **AI Plane**: Prompt injection detector (multi-boundary inspection), instruction-boundary enforcement, AI security evaluation lab, agent tool sandboxing.
- **Control Plane**: Identity & RBAC, deterministic policy engine, capability broker, human approval workflows, circuit breakers, global & per-action kill switches.
- **Endpoint Plane**: Endpoint telemetry emulator (process lineage, network, file, auth, persistence), local capability broker boundary.
- **Audit Plane**: Append-only, cryptographically hash-chained (SHA-256) tamper-evident audit ledger with remote verification.
- **Presentation Plane**:
  - **SOC Operations Console** (React 18, TypeScript, Cytoscape.js, 60-30-10 restrained design, real-time WebSockets).
  - **Desktop Security Companion (Mate)** (ambient floating guardian with state-driven animated sword/defensive containment visual and plain-English alerts).

---

## 2. Repository Layout

```
.
├── docs/                               # 17 Complete Production Specification Documents
│   ├── PRD.md                          # Product Requirements Document
│   ├── TRD.md                          # Technical Requirements Document
│   ├── ARCHITECTURE.md                 # Architecture & System Context
│   ├── SECURITY.md                     # Security Architecture & Controls
│   ├── THREAT_MODEL.md                 # STRIDE & Threat Actor Matrix
│   ├── API_SPEC.md                     # REST & WebSocket API Specification
│   ├── DATA_MODEL.md                   # Graph Entities & Incident Schema
│   ├── INCIDENT_RESPONSE.md            # Incident Handling Lifecycle
│   ├── DETECTION_RULES.md              # Detection Rule Architecture
│   ├── AI_AGENT_SECURITY.md            # AI Agent Security & Sandboxing
│   ├── PROMPT_SECURITY.md              # Prompt Defense & Boundaries
│   ├── DESKTOP_COMPANION.md            # Desktop Companion Specification
│   ├── IPC_SECURITY.md                 # Local IPC & Presentation Contract
│   ├── PRIVACY.md                      # Privacy & Data Governance
│   ├── DEPLOYMENT.md                   # Topology & Container Baseline
│   ├── TESTING.md                      # Testing Matrix & Production Gates
│   └── RUNBOOK.md                      # Operational Incident Runbook
├── schemas/                            # JSON Schemas
│   ├── canonical_event.json
│   ├── alert_contract.json
│   ├── agent_capability.json
│   └── detection_record.json
├── detections/                         # Detection-As-Code Rules
│   ├── api/api_rules.yaml
│   ├── endpoint/endpoint_rules.yaml
│   ├── identity/identity_rules.yaml
│   ├── insider/insider_rules.yaml
│   └── agent/agent_rules.yaml
├── policies/
│   └── response_policies.yaml          # Policy thresholds, actions & circuit breakers
├── services/                           # Python Control & Data Plane Services
│   ├── canonical_event.py
│   ├── threat_intel.py
│   ├── analytics/
│   │   ├── ueba_engine.py
│   │   ├── graph_engine.py
│   │   ├── sequence_detector.py
│   │   └── risk_fusion.py
│   ├── ai_security/
│   │   ├── prompt_detector.py
│   │   ├── capability_broker.py
│   │   └── ai_evals_lab.py
│   ├── endpoint/
│   │   └── endpoint_telemetry.py
│   ├── policy_engine.py
│   ├── response_engine.py
│   ├── audit_service.py
│   ├── ipc_service.py
│   └── main.py                         # Master API gateway & WebSocket broker
├── simulator/
│   └── attack_simulator.py             # Reproducible attack chains
├── apps/
│   └── console/                        # React 18 + TS + Vite SOC Console & Companion
│       ├── src/
│       │   ├── styles/theme.css        # 60-30-10 restrained design system
│       │   ├── types/security.ts
│       │   ├── components/
│       │   │   ├── Navigation.tsx
│       │   │   ├── SecurityOverview.tsx
│       │   │   ├── AttackPathGraph.tsx # Cytoscape.js interactive topology
│       │   │   ├── IncidentWorkbench.tsx
│       │   │   ├── MitreAttackMatrix.tsx
│       │   │   ├── AgentCapabilityView.tsx
│       │   │   ├── AiEvalsLabView.tsx
│       │   │   ├── ThreatIntelView.tsx
│       │   │   ├── PolicyControlsView.tsx
│       │   │   ├── AuditLedgerView.tsx
│       │   │   ├── AttackSimulatorModal.tsx
│       │   │   └── companion/
│       │   │       ├── DesktopCompanion.tsx
│       │   │       └── CompanionAvatar.tsx
│       │   ├── App.tsx
│       │   └── main.tsx
├── tests/                              # Automated Pytest Suite (22 Tests)
├── infrastructure/
│   ├── Dockerfile
│   └── docker-compose.yml
├── requirements.txt
└── README.md
```

---

## 3. Quickstart & Running Locally

### Step 1: Install Dependencies
```powershell
pip install -r requirements.txt
cd apps/console
npm install
cd ../..
```

### Step 2: Run Automated Test Suite
```powershell
python -m pytest tests/ -v
```

### Step 3: Start Backend Control Plane
```powershell
python -m services.main
```
The FastAPI control plane will listen on `http://127.0.0.1:8000` with WebSocket telemetry at `ws://127.0.0.1:8000/ws/alerts`.

### Step 4: Start SOC Web Console & Desktop Companion
In a second terminal:
```powershell
cd apps/console
npm run dev
```
Open **http://localhost:5173** to view the SOC console and the interactive floating Desktop Companion.

---

## 4. Key Architectural Safeguards

1. **Deterministic Authority**: The LLM recommends; deterministic policies decide. High-impact containment (account deletion, database shutdown) cannot execute automatically.
2. **Global Autonomous Kill Switch**: Instant circuit breaker halting automated remediation while preserving logging and alerting.
3. **Independent Response Verification**: Containment actions verify that expected post-conditions are met (e.g. token actually blacklisted, session killed).
4. **Tamper-Evident SHA-256 Audit Chain**: Every block is bound to the previous block's digest. Any bit tampering breaks chain validation.
5. **Truthful Health Reporting**: The Desktop Companion and Console never display `PROTECTED` if required security services are unavailable.
