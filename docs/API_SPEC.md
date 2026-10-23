# Sentinel360 AI — API Specification

## 1. REST Endpoints Overview

### Ingestion API
- `POST /api/v1/events`
  - Ingests raw telemetry events for validation, normalization, and detection processing.
  - **Headers**:
    - `Authorization: Bearer <API_KEY_OR_TOKEN>`
    - `Content-Type: application/json`
  - **Request Body**:
    ```json
    {
      "event_type": "api_call",
      "actor_id": "usr_dev_4421",
      "resource": "/api/v1/customers/export",
      "timestamp": "2026-09-23T08:15:30Z",
      "metadata": {
        "method": "POST",
        "status": 200,
        "records_exported": 50000,
        "source_ip": "198.51.100.42"
      }
    }
    ```
  - **Responses**:
    - `202 Accepted`: Event queued for detection pipeline.
    - `400 Bad Request`: Schema validation error.
    - `401 Unauthorized`: Missing or invalid credentials.

### Alerts & Incidents API
- `GET /api/v1/alerts`
  - Returns paginated list of generated alerts with risk scores and evidence.
  - **Query Params**: `limit=50`, `offset=0`, `severity=HIGH,CRITICAL`, `category=api_abuse|prompt_injection|insider_threat`
- `GET /api/v1/incidents`
  - Returns consolidated incident objects.
- `GET /api/v1/incidents/{incident_id}`
  - Returns detailed forensic view: Who, What, When, Where, Why, Evidence list, Graph entities, and Response timeline.
- `PATCH /api/v1/incidents/{incident_id}`
  - Update status (`INVESTIGATING`, `CONTAINED`, `CLOSED`).

### Policy & Containment API
- `GET /api/v1/policies`
  - Retrieve active policy rules, risk thresholds, and automation flags.
- `POST /api/v1/policies/kill-switch`
  - Global autonomous response kill switch.
  - **Request Body**:
    ```json
    {
      "active": true,
      "reason": "Emergency maintenance or containment freeze",
      "operator": "ciso_alice"
    }
    ```
- `GET /api/v1/approvals`
  - Retrieve pending high-impact containment requests requiring human authorization.
- `POST /api/v1/approvals/{approval_id}/action`
  - Approve or reject containment action.
  - **Request Body**:
    ```json
    {
      "decision": "APPROVED",
      "analyst_id": "soc_analyst_bob",
      "comments": "Confirmed exfiltration pattern on staging gateway"
    }
    ```

### Graph & State API
- `GET /api/v1/graph`
  - Returns graph nodes and edges for Cytoscape.js rendering.
- `GET /api/v1/system/health`
  - Returns system health state: `PROTECTED`, `DEGRADED`, `ATTENTION_REQUIRED`, `CRITICAL`, `OFFLINE`.

### Tamper-Evident Audit API
- `GET /api/v1/audit/logs`
  - Returns paginated audit trail.
- `POST /api/v1/audit/verify`
  - Verifies cryptographic SHA-256 hash chaining of the entire audit ledger.
  - **Response**:
    ```json
    {
      "verified": true,
      "total_entries": 1420,
      "head_hash": "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
      "tamper_detected": false
    }
    ```

---

## 2. WebSocket Real-Time Feed
- `ws://localhost:8000/ws/alerts`
  - Streams real-time alerts, incident state changes, graph updates, and Desktop Mate presentation packets.
  - **Frame Format**:
    ```json
    {
      "type": "ALERT_DISPATCH",
      "timestamp": "2026-09-23T08:15:35Z",
      "payload": {
        "alert_id": "alt_9921",
        "severity": "CRITICAL",
        "title": "Prompt Injection Blocked",
        "risk_score": 88,
        "actor": "agent_finance_01",
        "recommended_action": "ISOLATE_AGENT"
      }
    }
    ```
