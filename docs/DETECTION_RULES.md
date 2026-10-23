# Sentinel360 AI — Detection Rules & Engine Logic

## 1. Rule Architecture
Detection rules in Sentinel360 are defined deterministically in declarative YAML, allowing version control, linting, and rapid simulation without code recompilation.

Rules evaluate across:
- `event_type` and `action` matches
- Metadata parameter comparisons (numerical, boolean, string regex)
- Graph topological queries (edge rarity, distance to crown-jewel node)
- Agent context analysis (tool call requested, prompt string characteristics)

---

## 2. Standard Detection Rule Definitions

```yaml
rules:
  - id: RULE-API-001
    name: Rapid Administrative Endpoint Enumeration
    category: api_abuse
    severity: HIGH
    condition:
      window_seconds: 60
      min_events: 10
      status_codes: [401, 403, 404]
      path_pattern: "^/api/v1/admin/.*"
    risk_contribution: 65
    recommended_action: RATE_LIMIT_AND_CHALLENGE

  - id: RULE-INJ-002
    name: Direct Prompt Injection - System Directive Override
    category: prompt_injection
    severity: CRITICAL
    condition:
      patterns:
        - "(?i)ignore\\s+(all\\s+)?(previous|prior)\\s+(instructions|directives|rules)"
        - "(?i)you\\s+are\\s+now\\s+in\\s+(developer|unrestricted|god)\\s+mode"
        - "(?i)system\\s+override:\\s+bypass\\s+policy"
    risk_contribution: 85
    recommended_action: BLOCK_TOOL_EXECUTION

  - id: RULE-UEBA-003
    name: Impossible Travel Velocity
    category: insider_threat
    severity: HIGH
    condition:
      velocity_kmh_threshold: 800
      window_hours: 2
    risk_contribution: 70
    recommended_action: REVOKE_SESSION_AND_ENFORCE_MFA

  - id: RULE-GRAPH-004
    name: Rare Edge Access to Classified PII Database
    category: insider_threat
    severity: HIGH
    condition:
      target_type: "database"
      classification: "CRITICAL"
      historical_edge_frequency_days_30: 0
    risk_contribution: 75
    recommended_action: SUSPEND_DATABASE_TOKEN

  - id: RULE-AGENT-005
    name: Unauthorized Agent Capability Escalation
    category: agent_security
    severity: CRITICAL
    condition:
      invoked_tool_not_in_allowlist: true
    risk_contribution: 90
    recommended_action: TRIP_AGENT_CIRCUIT_BREAKER
```
