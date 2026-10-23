# Sentinel360 AI — Architecture Specification

## 1. System Context & Decomposition
Sentinel360 is engineered as a decoupled, multi-tier security mesh:

```
+-----------------------------------------------------------------------------------+
|                              PRESENTATION TIER                                    |
|   +------------------------------------+   +----------------------------------+   |
|   | SOC Operations Web Console (React) |   |  Desktop Security Companion      |   |
|   | 60-30-10 Design, Cytoscape Graph   |   |  Unprivileged Floating Mate      |   |
|   +-----------------+------------------+   +----------------+-----------------+   |
+---------------------|---------------------------------------|---------------------+
                      | HTTPS / WSS                           | Authenticated IPC
+---------------------v---------------------------------------v---------------------+
|                              CONTROL PLANE TIER                                   |
|   +---------------------------------------------------------------------------+   |
|   |                       API Gateway & Ingestion Layer                       |   |
|   +-------------------------------------+-------------------------------------+   |
|                                         |                                         |
|   +-------------------------------------v-------------------------------------+   |
|   |                 Event Normalization & Validation Engine                   |   |
|   +-------------------------------------+-------------------------------------+   |
|                                         |                                         |
|     +--------------------+--------------+-------------+--------------------+      |
|     |                    |                            |                    |      |
|  +--v-------------+  +---v---------------+  +---------v---------+  +-------v---+  |
|  | UEBA Anomaly   |  | Graph Analysis    |  | API Abuse         |  | Prompt    |  |
|  | Baseline Engine|  | Engine (NetworkX) |  | Detector          |  | Injection |  |
|  +--+-------------+  +---+---------------+  +---------+---------+  +-------+---+  |
|     |                    |                            |                    |      |
|     +--------------------+--------------+-------------+--------------------+      |
|                                         |                                         |
|   +-------------------------------------v-------------------------------------+   |
|   |                       Risk Fusion Engine (0-100)                          |   |
|   +-------------------------------------+-------------------------------------+   |
|                                         |                                         |
|   +-------------------------------------v-------------------------------------+   |
|   |             Policy & Authorization Engine (Auto vs Human Gate)            |   |
|   +------------------+--------------------------------------+-----------------+   |
|                      | Safe Auto Action                     | High Impact         |
|   +------------------v------------------+  +----------------v-----------------+   |
|   |     Sandboxed Containment Engine    |  |       SOC Human Approval Queue   |   |
|   +------------------+------------------+  +----------------------------------+   |
|                      |                                                            |
|   +------------------v--------------------------------------------------------+   |
|   |               Cryptographic Hash-Chained Audit Ledger                     |   |
|   +---------------------------------------------------------------------------+   |
+-----------------------------------------------------------------------------------+
```

---

## 2. Ingestion Pipeline & Normalization
Telemetry from identity providers, gateways, databases, and AI agents arrives via `POST /api/v1/events`.
1. **Admission Control**: Rate-limits requests per tenant and validates API key/JWT tokens.
2. **Schema Conformance**: Rejects non-conforming JSON with HTTP 422 before memory allocation.
3. **Canonical Normalization**: Maps disparate vendor fields into Sentinel360 canonical properties (`actor`, `action`, `target`, `session`, `evidence`).
4. **Graph Injection**: Synchronously updates the topology graph with new or existing nodes and timestamps on edges.

---

## 3. Real-Time Detection Mesh
Detection operates asynchronously in parallel workers:
- **Baseline Worker**: Updates sliding-window frequency distributions and flags z-score outliers (>3.0 sigma).
- **Graph Worker**: Evaluates newly added edge traversal paths against privilege boundaries.
- **API Abuse Worker**: Tracks sliding sequence buffers for actors (e.g. `LOGIN -> PROFILE` vs `LOGIN -> ADMIN -> EXPORT`).
- **Prompt Security Worker**: Scans incoming prompt strings and LLM tool arguments using multi-tier heuristic and token analysis.

---

## 4. Policy Execution & Containment Safety
1. **Risk Scoring**: Risk Fusion produces an integer risk score `[0, 100]`.
2. **Policy Evaluation**: Policy checks whether the score exceeds configured thresholds (`LOW`, `MEDIUM`, `HIGH`, `CRITICAL`).
3. **Execution Routing**:
   - **Automated Branch**: Executes pre-authorized containment actions (e.g. API token suspension, temporary session lock) via sandboxed adapters.
   - **Human Approval Branch**: Posts pending action to `/api/v1/approvals` for analyst sign-off.
4. **Verification Step**: Containment engine queries the affected resource (or gateway state) to verify the restriction succeeded before marking the incident `CONTAINED`.
5. **Audit Chaining**: Emits an immutable audit block linking event ID, policy rule ID, operator/system decision, and SHA-256 hash.
