# Sentinel360 AI — Incident Response Lifecycle

## 1. Incident Lifecycle States
Sentinel360 enforces an 8-stage rigorous incident handling lifecycle:

```
DETECTED ──> TRIAGED ──> INVESTIGATING ──> CONTAINED ──> ERADICATED ──> RECOVERED ──> CLOSED ──> LESSONS LEARNED
```

1. **DETECTED**: Anomaly engine or prompt guard flags a signal exceeding severity threshold. Incident record initialized.
2. **TRIAGED**: Risk fusion engine calculates contextual risk score `[0, 100]` and assigns risk band (`LOW`, `MEDIUM`, `HIGH`, `CRITICAL`).
3. **INVESTIGATING**: SOC analysts correlate associated entities in the Security Graph, examine prompt payloads and API call stack.
4. **CONTAINED**: Automated containment (rate limits, session isolation) or human-approved interventions (token revocation) verified active.
5. **ERADICATED**: Malicious inputs sanitized, agent memory purged, unauthorized session credentials invalidated across identity provider.
6. **RECOVERED**: System services or AI agents restored to verified benign baseline under elevated monitoring telemetry.
7. **CLOSED**: Root cause verified, containment released, ticket finalized with analyst sign-off.
8. **LESSONS LEARNED**: Post-incident review: detection rules updated, baseline thresholds recalibrated, audit trail sealed.

---

## 2. Containment Playbooks
### Playbook A: Prompt Injection Compromise
- **Trigger**: Prompt Detector flags instruction hierarchy override or canary token leakage.
- **Immediate Containment**:
  1. Terminate current agent inference session.
  2. Revoke agent tool-execution credentials.
  3. Trip Agent Circuit Breaker to prevent restart.
  4. Post notification packet to Desktop Companion (triggers `DEFEND` animation).
- **Forensic Preservation**:
  - Dump raw prompt string, document chunks, tool call attempts, and system prompt delta into immutable audit log.

### Playbook B: Insider Data Exfiltration
- **Trigger**: Rare database access edge + bulk records exported from non-standard IP.
- **Immediate Containment**:
  1. Revoke active JWT session token via API Gateway.
  2. Enforce step-up MFA challenge on user identity.
  3. Throttle database query pool for the offending role.
- **Human Approval Escalation**:
  - Request approval to isolate workstation and lock LDAP account.

---

## 3. SLA Targets
- **Mean Time to Detect (MTTD)**: < 5 seconds.
- **Mean Time to Contain (MTTC - Automated)**: < 10 seconds post-authorization.
- **Mean Time to Notify (SOC & Desktop Companion)**: < 1 second.
