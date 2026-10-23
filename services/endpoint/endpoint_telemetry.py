"""
Sentinel360 AI - Endpoint Telemetry & Local Execution Broker
Emulates process lineage, parent-child relationships, network destinations, and sensitive file touches.
"""

from typing import Dict, Any, List, Optional
from datetime import datetime, timezone
import uuid


class EndpointTelemetryService:
    def __init__(self):
        self.enrolled_devices: Dict[str, Dict[str, Any]] = {
            "dev_mac_9918": {
                "device_id": "dev_mac_9918",
                "hostname": "alice-mbp.corp.local",
                "os": "macOS 15.2 (Darwin)",
                "status": "HEALTHY",
                "agent_version": "2.4.0-rust",
                "last_heartbeat": datetime.now(timezone.utc).isoformat()
            },
            "dev_win_4011": {
                "device_id": "dev_win_4011",
                "hostname": "finance-node-01.corp.local",
                "os": "Windows 11 Pro",
                "status": "HEALTHY",
                "agent_version": "2.4.0-rust",
                "last_heartbeat": datetime.now(timezone.utc).isoformat()
            }
        }

    def inspect_process_event(
        self,
        device_id: str,
        parent_process: str,
        child_process: str,
        command_line: str,
        user: str
    ) -> Dict[str, Any]:
        """
        Inspects process spawn telemetry against suspicious parent-child pairings
        """
        suspicious_parents = ["node.exe", "python.exe", "w3wp.exe", "java.exe", "nginx", "python3"]
        suspicious_children = ["cmd.exe", "powershell.exe", "bash", "sh", "zsh", "whoami", "curl", "nc"]

        p_clean = parent_process.lower()
        c_clean = child_process.lower()

        is_suspicious = False
        risk_score = 15.0

        if any(sp in p_clean for sp in suspicious_parents) and any(sc in c_clean for sc in suspicious_children):
            is_suspicious = True
            risk_score = 82.0

        return {
            "is_suspicious": is_suspicious,
            "risk_score": risk_score,
            "device_id": device_id,
            "parent_process": parent_process,
            "child_process": child_process,
            "command_line": command_line,
            "user": user,
            "attack_technique": "T1059.001" if is_suspicious else None
        }

    def inspect_file_touch(self, device_id: str, file_path: str, action: str) -> Dict[str, Any]:
        sensitive_patterns = [".aws/credentials", "id_rsa", ".ssh/id_ed25519", "master.key", "sam.db"]
        is_sensitive = any(pat in file_path.lower() for pat in sensitive_patterns)
        return {
            "is_sensitive_file": is_sensitive,
            "risk_score": 85.0 if is_sensitive else 10.0,
            "device_id": device_id,
            "file_path": file_path,
            "action": action,
            "attack_technique": "T1555.003" if is_sensitive else None
        }


endpoint_service = EndpointTelemetryService()
