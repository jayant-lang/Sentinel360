# Sentinel360 AI — Technical Requirements Document (TRD)

## 1. Reference Architecture & Technology Stack
Sentinel360 AI utilizes a high-throughput, fault-tolerant layered pipeline:

```
Data Sources (Identity, Endpoint, Cloud, WAF, Gateway, AI Agents)
    ↓
WAF / API Gateway (mTLS, Rate Limiting, JWT Validation)
    ↓
Secure Ingestion (FastAPI, Schema Validation)
    ↓
Event Normalization (Canonical Event Transformation)
    ↓
Storage & Feature Store (PostgreSQL, Graph Store, Redis)
    ↓
Detection Ensemble (UEBA / Graph / API Abuse / Prompt Injection)
    ↓
Risk Fusion Engine (Multi-Factor Contextual Scoring)
    ↓
Policy & Authorization Engine (Rule Evaluation + Approval Gates)
    ↓
[Automated Safe Containment] OR [SOC Human Approval Queue]
    ↓
Sandboxed Execution & Verification Check
    ↓
Tamper-Evident SHA-256 Audit Trail
```

### Technology Baseline
| Layer | Baseline Specification |
| :--- | :--- |
| **Frontend Console** | React 18, TypeScript, Vite, Cytoscape.js, Restrained 60-30-10 Design System, WebSocket/SSE |
| **Backend Core** | Python 3.11+, FastAPI, Pydantic v2, NetworkX (Graph Engine), AsyncIO |
| **Streaming & Queues** | Redis Streams / Kafka for event distribution |
| **Relational Storage** | PostgreSQL (Events, Incidents, Policies, Audit Logs) |
| **Graph Database** | In-memory NetworkX / Neo4j-compatible topological model |
| **Caching & Baselines** | Redis (State caches, sliding-window rate counters) |
| **Desktop Companion** | Unprivileged client, Authenticated IPC / WebSocket, SVG-based State Machine |
| **Security Controls** | TLS 1.3, SHA-256 Chained Ledger, Deny-by-default RBAC/ABAC |

---

## 2. Canonical Event Schema
Every incoming telemetry log is normalized into a strict canonical event:
```json
{
  "event_id": "evt_01J8K9X2B0Z9W",
  "timestamp": "2026-09-23T08:15:30.120Z",
  "tenant_id": "tenant_enterprise_01",
  "actor": {
    "actor_id": "usr_dev_4421",
    "actor_type": "user",
    "role": "engineer",
    "authenticated": true
  },
  "source": {
    "ip": "198.51.100.42",
    "device_id": "dev_mac_9918",
    "geo": "US-West",
    "user_agent": "Mozilla/5.0..."
  },
  "action": "API_CALL",
  "target": {
    "resource_id": "res_db_customer_vault",
    "resource_type": "database",
    "endpoint": "/api/v1/customers/export"
  },
  "session": {
    "session_id": "sess_8829031",
    "mfa_verified": true,
    "issued_at": "2026-09-23T08:00:00Z"
  },
  "resource_sensitivity": "CRITICAL",
  "agent_context": null,
  "evidence": {
    "query": "SELECT * FROM credit_profiles LIMIT 500000",
    "records_requested": 500000
  },
  "correlation_id": "corr_9128301"
}
```

---

## 3. Graph Model
- **Nodes**: `User`, `Device`, `IP`, `Session`, `Application`, `API`, `Agent`, `Tool`, `Resource`, `Database`, `File`, `Cloud Account`.
- **Edges**: `AUTHENTICATED`, `ACCESSED`, `CALLED`, `CREATED`, `MODIFIED`, `DELETED`, `EXECUTED`, `TRANSFERRED`, `GRANTED`, `DENIED`.
- **Graph Analytics**:
  - Rare edge weight calculation based on frequency over sliding 30-day baseline.
  - Shortest path inspection between external untrusted actors and high-sensitivity assets.
  - Degree centrality spikes indicating reconnaissance or lateral enumeration.

---

## 4. Detection Ensemble
1. **Deterministic Rules**: Direct regex, IP blocklist, signature matching, and threshold trips.
2. **Robust Statistical Baselines**: Normal distributions of access frequency, data volume (bytes/records), and diurnal time windows.
3. **Isolation & Anomaly Models**: Out-of-profile IP/device combinations, impossible travel time between logins.
4. **Graph Rare-Edge Analysis**: First-time interactions between non-privileged users/agents and critical data stores.
5. **Prompt Injection Inspection**: Token boundary parsing, delimiter injection detection, role spoofing, canary leakage checks.
6. **API Abuse Detection**: Endpoint enumeration, rate bursting, privilege escalation traversal sequences.

---

## 5. Risk Fusion Formula
```
Contextual Risk Score =
    w_rule * Rule_Score +
    w_behavior * Behavioral_Anomaly +
    w_graph * Graph_Rarity +
    w_identity * Identity_Risk +
    w_resource * Resource_Sensitivity +
    w_threat * Threat_Intelligence +
    w_api * API_Risk +
    w_agent * Agent_Risk
```
All components are bounded between `0.0` and `100.0`. The combined score is normalized to integer range `[0, 100]` and classified into `LOW`, `MEDIUM`, `HIGH`, or `CRITICAL`.
