"""
Sentinel360 AI - Authenticated Desktop IPC & Presentation Service
Delivers verified presentation contract packets to unprivileged Desktop Mate companion.
"""

from typing import Dict, Any, List, Optional
from datetime import datetime, timezone
import uuid


class DesktopPresentationContract:
    def __init__(
        self,
        event_id: str,
        severity: str,
        title: str,
        human_message: str,
        recommended_action: str,
        animation_state: str,
        requires_attention: bool,
        service_health: str = "PROTECTED"
    ):
        self.event_id = event_id
        self.severity = severity
        self.title = title
        self.human_message = human_message
        self.recommended_action = recommended_action
        self.animation_state = animation_state
        self.requires_attention = requires_attention
        self.service_health = service_health
        self.timestamp = datetime.now(timezone.utc).isoformat()

    def to_dict(self) -> Dict[str, Any]:
        return {
            "event_id": self.event_id,
            "severity": self.severity,
            "title": self.title,
            "human_message": self.human_message,
            "recommended_action": self.recommended_action,
            "animation_state": self.animation_state,
            "requires_attention": self.requires_attention,
            "service_health": self.service_health,
            "timestamp": self.timestamp
        }


class DesktopIpcService:
    def __init__(self):
        self.current_health: str = "PROTECTED"
        self.subsystem_health: Dict[str, bool] = {
            "ingestion": True,
            "detection": True,
            "graph": True,
            "ai_evals": True,
            "policy": True,
            "audit": True
        }
        self.recent_presentation_events: List[Dict[str, Any]] = []
        self._init_default_events()

    def _init_default_events(self):
        initial = DesktopPresentationContract(
            event_id="evt_init_001",
            severity="LOW",
            title="Sentinel360 Defense Active",
            human_message="All baseline detection models operational. Background monitoring active.",
            recommended_action="MONITOR",
            animation_state="IDLE",
            requires_attention=False,
            service_health="PROTECTED"
        )
        self.recent_presentation_events.append(initial.to_dict())

    def update_subsystem_health(self, subsystem: str, healthy: bool):
        self.subsystem_health[subsystem] = healthy
        if not all(self.subsystem_health.values()):
            self.current_health = "DEGRADED"
        else:
            self.current_health = "PROTECTED"

    def get_system_health(self) -> str:
        # Never display PROTECTED when a required control is down
        if not self.subsystem_health.get("detection") or not self.subsystem_health.get("audit"):
            return "CRITICAL"
        if not all(self.subsystem_health.values()):
            return "DEGRADED"
        return self.current_health

    def create_presentation_event(
        self,
        event_id: str,
        severity: str,
        title: str,
        human_message: str,
        recommended_action: str,
        is_containment: bool = False
    ) -> Dict[str, Any]:
        """
        Creates presentation contract for Desktop Mate.
        Deterministic animation states:
        - Critical/Containment: DEFEND (triggers sword draw and strike)
        - High: WARNING
        - Medium: NOTICE
        - Low: IDLE
        """
        if is_containment:
            anim = "CONTAINED"
        elif severity == "CRITICAL":
            anim = "DEFEND"
        elif severity == "CONTAINING":
            anim = "CONTAINING"
        elif severity == "HIGH":
            anim = "WARNING"
        elif severity == "MEDIUM":
            anim = "NOTICE"
        else:
            anim = "IDLE"

        contract = DesktopPresentationContract(
            event_id=event_id,
            severity=severity,
            title=title,
            human_message=human_message,
            recommended_action=recommended_action,
            animation_state=anim,
            requires_attention=(severity in ["HIGH", "CRITICAL"]),
            service_health=self.get_system_health()
        )
        data = contract.to_dict()
        self.recent_presentation_events.insert(0, data)
        if len(self.recent_presentation_events) > 50:
            self.recent_presentation_events.pop()
        return data

    def get_recent_events(self) -> List[Dict[str, Any]]:
        return self.recent_presentation_events


desktop_ipc_service = DesktopIpcService()
