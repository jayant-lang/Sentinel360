# Sentinel360 AI — SOC Operations & Incident Runbook

## 1. Routine Operational Procedures
### Daily Operations Checklist
1. **Health Verification**: Check `GET /api/v1/system/health` to confirm status is `PROTECTED`. Verify no subsystems are in `DEGRADED` state.
2. **Audit Ledger Verification**: Run daily cryptographic check `POST /api/v1/audit/verify` to ensure zero tampering across hash-chained blocks.
3. **Pending Approval Queue**: Review `GET /api/v1/approvals` for high-impact containment requests requiring dual analyst sign-off.
4. **Baseline Drift Review**: Inspect top statistical outliers in UEBA and Rare-Edge graph analytics.

---

## 2. Emergency Response Procedures
### Procedure 1: Triggering the Global Autonomous Response Kill Switch
If automated remediation exhibits false positives or impacts critical production infrastructure:
1. Navigate to **Policy Controls** in the SOC Console (or dispatch `POST /api/v1/policies/kill-switch` with payload `{"active": true, "reason": "Emergency Freeze"}`).
2. Verify visual confirmation: The Kill Switch indicator transitions to **ENGAGED (LOCKED)**.
3. Observe: Detection, ingestion, alerting, and logging continue uninterrupted, while all automated containment is halted.

### Procedure 2: Investigating an AI Agent Compromise
1. Open the **Incident Workbench** for the flagged `agent_id`.
2. Inspect the **Prompt Security Evidence**: check whether input triggered instruction override, role flipping, or delimiter injection.
3. Check the **Capability Broker**: review requested tools vs allowed manifest.
4. Verify containment: Confirm the agent process has been isolated and its API credentials quarantined.
5. Invalidate the agent's memory store before authorizing redeployment.

### Procedure 3: Rebuilding or Recovering from Service Degradation
1. If the Graph Engine reports degraded state:
   - Run graph health check: `GET /api/v1/graph/health`.
   - Ingestion automatically queues graph delta updates in Redis buffer while rule and prompt detections continue.
   - Restart the graph worker to replay queued edges from canonical event history.
