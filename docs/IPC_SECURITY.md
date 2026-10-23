# Sentinel360 AI — Desktop IPC & Local Security Specification

## 1. Localhost Security Model
Localhost communication is not inherently trusted. Attackers on the same workstation (e.g., malicious npm scripts, unprivileged local malware) must not be permitted to send commands or fake telemetry to the Sentinel360 security service.

### IPC Communication Pipeline
```
Desktop Companion
       ↓
Mutual Authentication (Local Token / Ephemeral UNIX Domain Socket / Loopback Secret)
       ↓
Authorization Check (Role: desktop_mate_viewer)
       ↓
Strict Presentation Schema Validation
       ↓
Dispatch Authorized State Packet
       ↓
Tamper-Evident Audit Logging
```

---

## 2. Presentation Contract
The IPC layer exposes a strictly constrained JSON presentation schema:
```json
{
  "event_id": "evt_20260923_8819",
  "severity": "CRITICAL",
  "title": "Prompt Injection Blocked",
  "human_message": "External content attempted to instruct an AI agent to bypass policy. Tool execution was halted.",
  "recommended_action": "BLOCK_TOOL_REQUEST",
  "animation_state": "DEFEND",
  "requires_attention": true,
  "service_health": "PROTECTED",
  "timestamp": "2026-09-23T08:15:35.000Z"
}
```

### Prohibited Over IPC
- No arbitrary file paths or binary execution requests.
- No direct database or SQL execution strings.
- No ability to disable detection rules or alter security policy thresholds over the unprivileged companion channel.

---

## 3. Graceful Failure & Health State Rules
The Desktop Mate must reflect true security health:
- If the background security service terminates or its watchdog detects failing detection modules, the Mate transitions to `DEGRADED` or `STOPPED`.
- The Mate **must never display `PROTECTED`** when required detection, logging, or policy components are unavailable.
