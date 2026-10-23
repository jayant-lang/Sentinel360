"""
Sentinel360 AI - Policy & Authorization Engine
Enforces response classes, approval gates, circuit breakers, and global/per-action kill switches.
"""

from typing import Dict, Any, List, Optional
from datetime import datetime, timezone
import uuid
import yaml


class PolicyEngine:
    def __init__(self, policy_config_path: Optional[str] = None):
        self.global_kill_switch_active: bool = False
        self.per_action_kill_switches: Dict[str, bool] = {
            "DISABLE_ACCOUNT": True,  # Paused for auto by default
            "PRODUCTION_DATABASE_SHUTDOWN": True
        }
        self.action_counter_window: List[float] = []
        self.max_actions_per_minute: int = 20
        self.pending_approvals: Dict[str, Dict[str, Any]] = {}
        self._init_default_pending_approvals()

    def _init_default_pending_approvals(self):
        """Initializes sample pending human approval request"""
        sample_id = "appr_20260923_001"
        self.pending_approvals[sample_id] = {
            "approval_id": sample_id,
            "incident_id": "inc_insider_exfil_01",
            "action_type": "DISABLE_ACCOUNT",
            "target": "usr_dev_4421",
            "reason": "Exfiltration attempt from unrecognized external IP targeting Customer PII Vault",
            "requested_by": "Sentinel360 Policy Engine",
            "status": "PENDING",
            "risk_score": 92,
            "created_at": datetime.now(timezone.utc).isoformat(),
            "expires_at": "2026-09-24T08:00:00Z"
        }

    def set_global_kill_switch(self, active: bool, operator: str, reason: str) -> Dict[str, Any]:
        self.global_kill_switch_active = active
        return {
            "kill_switch_active": self.global_kill_switch_active,
            "operator": operator,
            "reason": reason,
            "timestamp": datetime.now(timezone.utc).isoformat()
        }

    def evaluate_action_policy(
        self,
        risk_score: int,
        confidence: float,
        proposed_action: str,
        actor: str,
        target_resource: str
    ) -> Dict[str, Any]:
        """
        Determines whether proposed containment action is:
        - AUTOMATED (and executed immediately)
        - QUEUED_FOR_HUMAN_APPROVAL
        - BLOCKED_BY_KILL_SWITCH / CIRCUIT_BREAKER
        """
        now = datetime.now(timezone.utc).timestamp()

        # 1. Global Kill Switch Check
        if self.global_kill_switch_active:
            return {
                "decision": "BLOCKED_BY_KILL_SWITCH",
                "reason": "Global autonomous response kill switch is active. Autonomous containment halted.",
                "automated": False,
                "requires_approval": False
            }

        # 2. Per-Action Kill Switch Check
        if self.per_action_kill_switches.get(proposed_action, False):
            # This specific action requires human authorization
            appr_id = f"appr_{uuid.uuid4().hex[:8]}"
            self.pending_approvals[appr_id] = {
                "approval_id": appr_id,
                "incident_id": f"inc_{uuid.uuid4().hex[:6]}",
                "action_type": proposed_action,
                "target": actor,
                "reason": f"High impact action '{proposed_action}' gated by policy kill switch",
                "requested_by": "Policy Engine",
                "status": "PENDING",
                "risk_score": risk_score,
                "created_at": datetime.now(timezone.utc).isoformat()
            }
            return {
                "decision": "QUEUED_FOR_HUMAN_APPROVAL",
                "approval_id": appr_id,
                "reason": f"Action '{proposed_action}' requires human approval by default",
                "automated": False,
                "requires_approval": True
            }

        # 3. High Impact / Destructive Actions Check
        high_impact_actions = [
            "DISABLE_ACCOUNT", "PERMANENT_CREDENTIAL_REVOCATION",
            "PRODUCTION_DATABASE_SHUTDOWN", "DELETE_HOST_DATA"
        ]
        if proposed_action in high_impact_actions:
            appr_id = f"appr_{uuid.uuid4().hex[:8]}"
            self.pending_approvals[appr_id] = {
                "approval_id": appr_id,
                "incident_id": f"inc_{uuid.uuid4().hex[:6]}",
                "action_type": proposed_action,
                "target": actor,
                "reason": f"Destructive containment '{proposed_action}' on {target_resource} requires SOC analyst sign-off",
                "requested_by": "Policy Engine",
                "status": "PENDING",
                "risk_score": risk_score,
                "created_at": datetime.now(timezone.utc).isoformat()
            }
            return {
                "decision": "QUEUED_FOR_HUMAN_APPROVAL",
                "approval_id": appr_id,
                "reason": "High-impact destructive action requires human approval and dual-control",
                "automated": False,
                "requires_approval": True
            }

        # 4. Low Confidence Safeguard: High score with low confidence must not auto-execute destructive
        if risk_score >= 80 and confidence < 0.70:
            return {
                "decision": "QUEUED_FOR_HUMAN_APPROVAL",
                "reason": f"High risk score ({risk_score}) but model confidence ({confidence:.2f}) below autonomous threshold (0.70)",
                "automated": False,
                "requires_approval": True
            }

        # 5. Rate limiting blast-radius & action volume per window
        self.action_counter_window = [t for t in self.action_counter_window if now - t <= 60]
        if len(self.action_counter_window) >= self.max_actions_per_minute:
            return {
                "decision": "CIRCUIT_BREAKER_THROTTLED",
                "reason": "Exceeded maximum automated actions per minute threshold (20 actions/min)",
                "automated": False,
                "requires_approval": True
            }

        # Record action in rate window
        self.action_counter_window.append(now)

        return {
            "decision": "AUTO_AUTHORIZED",
            "action_type": proposed_action,
            "reason": f"Risk score {risk_score} with confidence {confidence:.2f} satisfies auto-containment policy",
            "automated": True,
            "requires_approval": False
        }

    def process_approval(self, approval_id: str, decision: str, analyst_id: str, comments: str) -> Dict[str, Any]:
        if approval_id not in self.pending_approvals:
            return {"error": "Approval request not found", "success": False}

        record = self.pending_approvals[approval_id]
        record["status"] = decision.upper()  # APPROVED or REJECTED
        record["decided_by"] = analyst_id
        record["comments"] = comments
        record["decided_at"] = datetime.now(timezone.utc).isoformat()

        return {
            "success": True,
            "approval_id": approval_id,
            "decision": decision.upper(),
            "analyst_id": analyst_id,
            "record": record
        }

    def get_pending_approvals(self) -> List[Dict[str, Any]]:
        return [a for a in self.pending_approvals.values() if a["status"] == "PENDING"]


policy_engine = PolicyEngine()
