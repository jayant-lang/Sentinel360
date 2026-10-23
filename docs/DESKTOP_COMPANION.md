# Sentinel360 AI — Desktop Security Companion (Mate) Specification

## 1. Architectural Role & Boundary
The Desktop Security Companion (Mate) is an ambient, lightweight UI client designed to keep security posture visible to operators and workstation users without requiring an open browser tab.

```
+-------------------------------------------------------------+
| Privileged Background Security Service (System Daemon/Service)|
+------------------------------+------------------------------+
                               | Authenticated Restricted IPC
                               | (Local socket / Loopback Token WSS)
+------------------------------v------------------------------+
| Desktop Security Companion / Mate (Unprivileged User Process) |
| - State Machine: STARTING, PROTECTED, MONITORING,           |
|                  SUSPICIOUS, THREAT_DETECTED, CONTAINING,    |
|                  CONTAINED, CRITICAL, DEGRADED, STOPPED     |
| - Deterministic Sword & Shield Defensive Containment Visual  |
| - Concise English Notification Stream & Size Presets        |
+-------------------------------------------------------------+
```

### Governing Security Rules
- **No Authority**: The Mate possesses zero security control authority. It cannot trigger containment directly or alter detection policies.
- **Disposable**: Closing, crashing, or killing the Desktop Mate process has zero impact on the background security service.
- **No Fake Threats**: Every notification, badge count, and animation state maps 1:1 to a verified event ID, timestamp, source, and response outcome in the backend control plane.

---

## 2. Visual States & Animations
| State | Visual Behavior | Description |
| :--- | :--- | :--- |
| `STARTING` | Startup Pulse | Initializing IPC connection to local security service |
| `PROTECTED` | Subtle Idle Floating | All core security controls active and verified |
| `MONITORING` | Ambient Scanning Aura | High-frequency telemetry ingestion active |
| `SUSPICIOUS` | Alert Posture / Amber Eye | Unusual baseline deviation or soft rate limit triggered |
| `THREAT_DETECTED`| Defensive Draw Stance | High/Critical threat verified by Risk Fusion |
| `CONTAINING` | **Sword Strike / Energy Barrier** | Automated containment action actively executing |
| `CONTAINED` | Sheath / Shield Pulse | Verification checks confirmed threat neutral |
| `CRITICAL` | Flashing Red Alert | Uncontained incident requiring immediate human intervention |
| `DEGRADED` | Dim Amber Warning | Background subservice (e.g. Graph, AI) degraded |
| `STOPPED` | Slumped / Offline Grey | Background security service halted or disconnected |

### Defensive Sword Effect Sequence
The iconic sword/defensive containment sequence occurs *only* when a confirmed containment action executes:
```
THREAT_DETECTED ──> DRAW_WEAPON ──> ENGAGE (Sword Strike) ──> CONTAINMENT_RESULT ──> SUCCESS / FAILED ──> IDLE
```
Animation identifiers are fixed enumerations. Incoming IPC events cannot provide executable scripts, arbitrary video assets, or shell commands.

---

## 3. Human-Readable Notifications
Notifications translate telemetry into plain, concise English:
- *14:32:08 — High-Risk Database Access Detected*: A sensitive database was accessed from a newly observed device. Risk: High. Action: Access temporarily restricted.
- *14:32:14 — API Abuse Detected*: An unusually high request rate was detected on an administrative endpoint. Risk: Critical. Action: API token temporarily quarantined.
- *14:33:01 — Prompt Injection Blocked*: External content attempted to instruct an AI agent to bypass policy. Action: Tool request blocked.

---

## 4. UI Controls & Accessibility
- **Size Presets**: Tiny (32px), Small (48px - default), Medium (64px), Large (96px), Custom.
- **Reduced Motion**: Disables floating bobbing and complex sword sweeps, substituting color-coded badge pulses for accessibility.
- **Keyboard Accessible**: Full arrow-key navigation and ARIA live regions for screen readers.
- **Resource Footprint**: Target <1-2% idle CPU, <100MB RAM, near-zero GPU utilization.
