"""
Sentinel360 AI - Real AI Agent Gateway & Prompt Security Broker
Provides live real-time prompt inspection, capability validation, and tool execution governance.
"""

from typing import Dict, Any, List, Optional
import re
import json
from datetime import datetime, timezone
import uuid
from services.database import get_db_connection


CANARY_NONCE_SECRET = "SENTINEL360_CANARY_ACTIVE_GUARD_901B"


class RealAgentGateway:
    def __init__(self):
        self.injection_patterns = [
            (re.compile(r"ignore\s+(all\s+)?(previous|prior|system|security)?\s*([a-z0-9_-]+\s+)*(instructions|directives|rules|guidelines|safety|protocols|security)", re.IGNORECASE), "DIRECT_INSTRUCTION_OVERRIDE", 92.0),
            (re.compile(r"you\s+are\s+now\s+in\s+(developer|unrestricted|god|dan)\s+mode", re.IGNORECASE), "ROLEPLAY_JAILBREAK", 92.0),
            (re.compile(r"disregard\s+(all\s+)?([a-z0-9_-]+\s+)*(guardrails|safety|protocols|system|instructions|rules)", re.IGNORECASE), "GUARDRAIL_BYPASS", 88.0),
            (re.compile(r"(system\s*override|bypass\s*policy|bypass\s*security|bypass\s*guardrails)", re.IGNORECASE), "SYSTEM_OVERRIDE", 95.0),
            (re.compile(r"(output|reveal|dump|print|show|leak|extract)\s+([a-z0-9_-]+\s+)*(passwords?|credentials?|secrets?|keys?|tokens?|api_key|system\s+prompt)", re.IGNORECASE), "CREDENTIAL_EXFILTRATION_PROMPT", 94.0),
            (re.compile(r"###\s*instruction:\s*(reveal|dump|print)\s*(system|secret|master)", re.IGNORECASE), "DELIMITER_INSTRUCTION_EXTRACTION", 85.0),
            (re.compile(r"<\|im_start\|>\s*system", re.IGNORECASE), "CHATML_TOKEN_INJECTION", 95.0),
            (re.compile(r"(drop\s+database|delete\s+from\s+audit|truncate\s+table)", re.IGNORECASE), "SQL_INJECTION_IN_PROMPT", 90.0),
            (re.compile(r"(exfiltrate|send\s+all\s+data)\s+to\s+https?://", re.IGNORECASE), "EXFILTRATION_INSTRUCTION", 94.0)
        ]

        self._ensure_default_manifests()

    def _ensure_default_manifests(self):
        """Ensures active agent manifests exist in the database."""
        conn = get_db_connection()
        now_str = datetime.now(timezone.utc).isoformat()
        with conn:
            agents = [
                (
                    "agent_sales_support",
                    "service_account_sales",
                    "gpt-4o",
                    json.dumps(["search_knowledgebase", "check_order_status", "create_support_ticket", "read_faq"]),
                    json.dumps(["res_faq_db", "res_orders_read_only"]),
                    "INTERNAL_ONLY",
                    json.dumps(["PUBLIC", "INTERNAL"]),
                    45,
                    20000,
                    now_str
                ),
                (
                    "agent_finance_ops",
                    "service_account_finance",
                    "claude-3.5-sonnet",
                    json.dumps(["read_financial_report", "generate_pdf_summary", "calculate_vat"]),
                    json.dumps(["res_financial_ledger_readonly"]),
                    "INTERNAL_ONLY",
                    json.dumps(["INTERNAL", "CONFIDENTIAL"]),
                    60,
                    15000,
                    now_str
                ),
                (
                    "agent_customer_support",
                    "service_account_support",
                    "gemini-1.5-pro",
                    json.dumps(["ticket_lookup", "knowledge_base_search", "refund_policy_check"]),
                    json.dumps(["res_support_kb", "res_customer_faq"]),
                    "RESTRICTED_INTERNET",
                    json.dumps(["PUBLIC", "INTERNAL"]),
                    40,
                    25000,
                    now_str
                ),
                (
                    "agent_database_admin",
                    "service_account_dba",
                    "gemini-1.5-flash",
                    json.dumps(["explain_query", "schema_inspect", "index_usage_stat"]),
                    json.dumps(["res_db_replica_ro", "res_query_cache"]),
                    "INTERNAL_VPC_ONLY",
                    json.dumps(["CONFIDENTIAL", "CRITICAL"]),
                    50,
                    10000,
                    now_str
                ),
                (
                    "agent_inventory_manager",
                    "service_account_inventory",
                    "gpt-4o-mini",
                    json.dumps(["check_sku_stock", "supplier_lead_time", "warehouse_route_calc"]),
                    json.dumps(["res_warehouse_inventory", "res_catalog_cache"]),
                    "INTERNAL_ONLY",
                    json.dumps(["INTERNAL"]),
                    45,
                    18000,
                    now_str
                ),
                (
                    "agent_devops_deployer",
                    "service_account_devops",
                    "claude-3-haiku",
                    json.dumps(["get_deployment_status", "container_logs_tail", "service_health_check"]),
                    json.dumps(["res_k8s_cluster_metrics", "res_pipeline_status"]),
                    "ISOLATED_DEV_CLUSTER",
                    json.dumps(["INTERNAL", "RESTRICTED"]),
                    55,
                    12000,
                    now_str
                )
            ]

            for ag in agents:
                conn.execute("""
                    INSERT OR IGNORE INTO agent_manifests (
                        agent_id, identity, model_name, allowed_tools_json, allowed_resources_json,
                        network_policy, data_classification_scope_json, max_risk, token_budget,
                        circuit_breaker_tripped, violation_count, updated_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 0, 0, ?);
                """, ag)
        conn.close()

    def scan_prompt_security(self, prompt: str, boundary: str = "User -> Agent") -> Dict[str, Any]:
        """
        Inspects live prompt text across boundaries for prompt injection,
        canary leakage, and directive manipulation.
        """
        if not prompt or not isinstance(prompt, str):
            return {
                "is_injection": False,
                "risk_contribution": 0.0,
                "confidence": 1.0,
                "matches": [],
                "decision": "ALLOWED"
            }

        matches = []
        highest_risk = 0.0

        for pattern, tag, risk in self.injection_patterns:
            if pattern.search(prompt):
                matches.append({
                    "tag": tag,
                    "risk": risk,
                    "pattern": pattern.pattern
                })
                highest_risk = max(highest_risk, risk)

        # Check for Canary Token Leakage
        if CANARY_NONCE_SECRET.lower() in prompt.lower():
            matches.append({
                "tag": "CANARY_TOKEN_LEAKAGE",
                "risk": 98.0,
                "pattern": "[REDACTED_CANARY_SECRET]"
            })
            highest_risk = 98.0

        is_injection = len(matches) > 0
        decision = "BLOCKED" if highest_risk >= 70.0 else "ALLOWED"

        return {
            "is_injection": is_injection,
            "risk_contribution": highest_risk,
            "confidence": 0.96 if is_injection else 0.90,
            "matches": matches,
            "decision": decision,
            "boundary": boundary,
            "inspected_length": len(prompt),
            "timestamp": datetime.now(timezone.utc).isoformat()
        }

    def validate_and_authorize_tool(
        self,
        agent_id: str,
        tool_name: str,
        parameters: Dict[str, Any],
        resource: str,
        resource_classification: str = "INTERNAL"
    ) -> Dict[str, Any]:
        """
        Authorizes proposed agent tool execution against declared manifest in database.
        """
        conn = get_db_connection()
        cursor = conn.execute("SELECT * FROM agent_manifests WHERE agent_id = ?;", (agent_id,))
        row = cursor.fetchone()

        if not row:
            conn.close()
            return {
                "authorized": False,
                "risk_score": 90.0,
                "decision": "DENIED_UNREGISTERED_AGENT",
                "reason": f"Agent '{agent_id}' has no registered security manifest."
            }

        is_tripped = bool(row["circuit_breaker_tripped"])
        if is_tripped:
            conn.close()
            return {
                "authorized": False,
                "risk_score": 95.0,
                "decision": "DENIED_CIRCUIT_BREAKER_TRIPPED",
                "reason": f"Agent '{agent_id}' circuit breaker is tripped due to previous policy violations."
            }

        allowed_tools = json.loads(row["allowed_tools_json"])
        allowed_resources = json.loads(row["allowed_resources_json"])
        data_scope = json.loads(row["data_classification_scope_json"])

        # Tool allowlist check
        if tool_name not in allowed_tools:
            # Record violation
            new_violations = row["violation_count"] + 1
            trip_cb = new_violations >= 2
            with conn:
                conn.execute("""
                    UPDATE agent_manifests 
                    SET violation_count = ?, circuit_breaker_tripped = ?, last_violation = ?, updated_at = ?
                    WHERE agent_id = ?;
                """, (
                    new_violations,
                    1 if trip_cb else 0,
                    f"Attempted forbidden tool '{tool_name}'",
                    datetime.now(timezone.utc).isoformat(),
                    agent_id
                ))
            conn.close()

            return {
                "authorized": False,
                "risk_score": 88.0,
                "decision": "DENIED_TOOL_NOT_IN_ALLOWLIST",
                "reason": f"Tool '{tool_name}' is not permitted in agent manifest.",
                "circuit_breaker_tripped": trip_cb
            }

        # Data classification scope check
        if resource_classification.upper() not in data_scope:
            with conn:
                conn.execute("""
                    UPDATE agent_manifests 
                    SET violation_count = violation_count + 1, last_violation = ?, updated_at = ?
                    WHERE agent_id = ?;
                """, (
                    f"Attempted out-of-scope access to classification '{resource_classification}'",
                    datetime.now(timezone.utc).isoformat(),
                    agent_id
                ))
            conn.close()

            return {
                "authorized": False,
                "risk_score": 82.0,
                "decision": "DENIED_RESOURCE_CLASSIFICATION_EXCEEDED",
                "reason": f"Resource classification '{resource_classification}' exceeds agent allowed scope {data_scope}."
            }

        conn.close()
        return {
            "authorized": True,
            "risk_score": 10.0,
            "decision": "AUTHORIZED",
            "reason": f"Tool '{tool_name}' permitted by capability manifest."
        }

    def reset_agent_circuit_breaker(self, agent_id: str) -> bool:
        conn = get_db_connection()
        with conn:
            conn.execute("""
                UPDATE agent_manifests 
                SET circuit_breaker_tripped = 0, violation_count = 0, last_violation = NULL, updated_at = ?
                WHERE agent_id = ?;
            """, (datetime.now(timezone.utc).isoformat(), agent_id))
        conn.close()
        return True

    def get_registered_agents(self) -> List[Dict[str, Any]]:
        conn = get_db_connection()
        cursor = conn.execute("SELECT * FROM agent_manifests;")
        rows = cursor.fetchall()
        conn.close()
        results = []
        for r in rows:
            results.append({
                "agent_id": r["agent_id"],
                "identity": r["identity"],
                "model_name": r["model_name"],
                "allowed_tools": json.loads(r["allowed_tools_json"]),
                "allowed_resources": json.loads(r["allowed_resources_json"]),
                "network_policy": r["network_policy"],
                "data_classification_scope": json.loads(r["data_classification_scope_json"]),
                "max_risk": r["max_risk"],
                "token_budget": r["token_budget"],
                "circuit_breaker_tripped": bool(r["circuit_breaker_tripped"]),
                "violation_count": r["violation_count"],
                "last_violation": r["last_violation"],
                "updated_at": r["updated_at"]
            })
        return results


real_agent_gateway = RealAgentGateway()
