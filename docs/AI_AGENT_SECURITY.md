# Sentinel360 AI — AI Agent & LLM Security Specification

## 1. LLM Trust Boundary
> **The LLM is untrusted computation.**
> It cannot directly decide identity, authorization, cryptographic policy, or execute unrestricted actions on production infrastructure.

```
LLM Output / Proposed Tool Call
    ↓
Structured Output Validation (Pydantic / Strict JSON Schema)
    ↓
Policy Engine Check (Risk Evaluation & Role Entitlements)
    ↓
Capability / Resource Authorization Gate
    ↓
Risk Threshold Assessment
    ↓
[Automatic Sandboxed Executor] OR [Human Approval Required]
    ↓
Tamper-Evident Audit Ledger
```

---

## 2. Agent Capability Model
Every autonomous AI agent deployed in the enterprise has a declared manifest:
```json
{
  "agent_id": "agent_customer_support_v2",
  "allowed_tools": [
    "search_knowledgebase",
    "create_support_ticket",
    "check_order_status"
  ],
  "disallowed_tools": [
    "execute_bash",
    "sql_raw_query",
    "send_external_http"
  ],
  "allowed_resources": [
    "res_kb_public",
    "res_orders_read_only"
  ],
  "maximum_risk_threshold": 40,
  "max_execution_time_seconds": 30,
  "token_budget_per_session": 15000,
  "network_policy": "NO_OUTBOUND_INTERNET",
  "data_classification_scope": ["PUBLIC", "INTERNAL_CONFIDENTIAL"],
  "requires_human_approval_for": ["refund_over_100", "modify_account_email"]
}
```

---

## 3. Tool Controls & Execution Sandboxing
1. **Unique Identity & Versioning**: All tools are identified by cryptographic hash and version string.
2. **Strict Parameter Schemas**: No arbitrary string evaluation or `eval()` paths.
3. **Allowlist Enforced at Gateway**: If an agent requests a tool not in its manifest, Sentinel360 intercepts and drops the request with a critical alert.
4. **Timeouts & Rate Limits**: Maximum call limits prevent denial-of-wallet or recursive loop attacks.
5. **Circuit Breakers**: 3 policy violations in a 10-minute window automatically isolates the agent process.

---

## 4. Agent Memory & State Isolation
- Agent memory is scoped per user session; cross-tenant memory leakage is blocked.
- External untrusted text fetched from websites or documents cannot silently write to persistent agent memory.
- Memory stores are expirable, authenticated, and cryptographically audited.
