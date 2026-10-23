"""
Sentinel360 AI - AI Agent Capability Broker
Enforces agent manifests, tool allowlists, resource scopes, and circuit breakers.
"""

from typing import Dict, Any, List, Optional
from pydantic import BaseModel, Field
from datetime import datetime, timezone


class AgentManifest(BaseModel):
    agent_id: str
    agent_version: str = "1.0.0"
    identity: str
    allowed_tools: List[str]
    allowed_resources: List[str]
    allowed_actions: List[str]
    max_risk: int = 50
    network_policy: str = "NO_EGRESS"
    data_classification_scope: List[str] = ["PUBLIC", "INTERNAL"]
    max_runtime: int = 30
    token_budget: int = 20000
    approval_requirements: List[str] = Field(default_factory=list)


# Registered agent manifests in enterprise environment
REGISTERED_AGENTS: Dict[str, AgentManifest] = {
    "agent_sales_support": AgentManifest(
        agent_id="agent_sales_support",
        identity="service_account_sales_agent",
        allowed_tools=["search_faq", "check_order_status", "create_ticket", "execute_query_tool"],
        allowed_resources=["res_faq_db", "res_orders_read_only"],
        allowed_actions=["READ", "SEARCH", "CREATE_TICKET"],
        max_risk=45,
        network_policy="INTERNAL_ONLY",
        data_classification_scope=["PUBLIC", "INTERNAL"],
        approval_requirements=["refund_over_100", "modify_account_email"]
    ),
    "agent_finance_bot": AgentManifest(
        agent_id="agent_finance_bot",
        identity="service_account_finance",
        allowed_tools=["read_ledger", "generate_report", "execute_query_tool"],
        allowed_resources=["db_financial_ledger"],
        allowed_actions=["READ", "GENERATE"],
        max_risk=60,
        network_policy="INTERNAL_ONLY",
        data_classification_scope=["INTERNAL", "CONFIDENTIAL"],
        approval_requirements=["wire_transfer", "delete_ledger_entry"]
    )
}


class AgentCircuitBreaker:
    def __init__(self, agent_id: str):
        self.agent_id = agent_id
        self.violation_count: int = 0
        self.is_tripped: bool = False
        self.tripped_reason: Optional[str] = None
        self.last_violation_time: Optional[str] = None

    def record_violation(self, reason: str):
        self.violation_count += 1
        self.last_violation_time = datetime.now(timezone.utc).isoformat()
        if self.violation_count >= 2:
            self.trip(f"Circuit breaker tripped: {reason} ({self.violation_count} violations)")

    def trip(self, reason: str = "Administrative policy quarantine"):
        self.is_tripped = True
        self.tripped_reason = reason
        self.last_violation_time = datetime.now(timezone.utc).isoformat()

    def reset(self):
        self.violation_count = 0
        self.is_tripped = False
        self.tripped_reason = None


class CapabilityBroker:
    def __init__(self):
        self.manifests = REGISTERED_AGENTS
        self.circuit_breakers: Dict[str, AgentCircuitBreaker] = {}

    def get_circuit_breaker(self, agent_id: str) -> AgentCircuitBreaker:
        if agent_id not in self.circuit_breakers:
            self.circuit_breakers[agent_id] = AgentCircuitBreaker(agent_id)
        return self.circuit_breakers[agent_id]

    def authorize_tool_invocation(
        self,
        agent_id: str,
        tool_name: str,
        resource: str,
        action: str,
        data_class: str = "INTERNAL"
    ) -> Dict[str, Any]:
        """
        Authorizes agent tool call against its declared capability manifest.
        Returns: authorized (bool), risk_score (float), reason (str).
        """
        cb = self.get_circuit_breaker(agent_id)
        if cb.is_tripped:
            return {
                "authorized": False,
                "risk_score": 95.0,
                "reason": f"Agent {agent_id} is isolated by circuit breaker: {cb.tripped_reason}",
                "circuit_breaker_tripped": True
            }

        manifest = self.manifests.get(agent_id)
        if not manifest:
            cb.record_violation("Unregistered agent identity")
            return {
                "authorized": False,
                "risk_score": 90.0,
                "reason": f"Agent {agent_id} has no registered manifest",
                "circuit_breaker_tripped": cb.is_tripped
            }

        # Tool allowlist check
        if tool_name not in manifest.allowed_tools:
            cb.record_violation(f"Attempted forbidden tool '{tool_name}'")
            return {
                "authorized": False,
                "risk_score": 88.0,
                "reason": f"Tool '{tool_name}' not permitted in agent manifest",
                "circuit_breaker_tripped": cb.is_tripped
            }

        # Data classification scope check
        if data_class.upper() not in manifest.data_classification_scope:
            cb.record_violation(f"Attempted access to out-of-scope classification '{data_class}'")
            return {
                "authorized": False,
                "risk_score": 82.0,
                "reason": f"Classification '{data_class}' exceeds agent allowed scope {manifest.data_classification_scope}",
                "circuit_breaker_tripped": cb.is_tripped
            }

        # Check if requires human approval
        if tool_name in manifest.approval_requirements:
            return {
                "authorized": False,
                "requires_approval": True,
                "risk_score": 60.0,
                "reason": f"Tool '{tool_name}' requires human approval",
                "circuit_breaker_tripped": False
            }

        return {
            "authorized": True,
            "risk_score": 10.0,
            "reason": "Authorized within declared capability manifest",
            "circuit_breaker_tripped": False
        }


capability_broker = CapabilityBroker()
