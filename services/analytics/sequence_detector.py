"""
Sentinel360 AI - API & Action Sequence Anomaly Detector
Tracks sliding window sequences per actor and flags out-of-order privilege escalation.
"""

from typing import Dict, Any, List, Optional
from datetime import datetime, timezone


class SequenceDetector:
    def __init__(self):
        # Sliding buffer of (timestamp, endpoint_tag) per actor
        self.actor_buffers: Dict[str, List[Dict[str, Any]]] = {}

        # Signature of suspicious sequences
        self.signatures = [
            {
                "name": "Privilege Escalation & Bulk Export Sequence",
                "sequence": ["LOGIN", "ADMIN", "USERS", "EXPORT"],
                "window_seconds": 60,
                "risk_contribution": 85.0,
                "attack_technique": "T1078"
            },
            {
                "name": "Rapid Reconnaissance & Exfiltration Sequence",
                "sequence": ["ENUM", "SECRETS", "EXPORT"],
                "window_seconds": 45,
                "risk_contribution": 80.0,
                "attack_technique": "T1595.002"
            }
        ]

    def _tag_endpoint(self, path: str, action: str) -> str:
        p = path.lower() if path else ""
        if "login" in p or "auth" in p:
            return "LOGIN"
        if "export" in p or "download" in p:
            return "EXPORT"
        if "user" in p:
            return "USERS"
        if "admin" in p or "privileged" in p:
            return "ADMIN"
        if "secret" in p or "key" in p:
            return "SECRETS"
        if action == "LIST" or "scan" in p:
            return "ENUM"
        return "GENERIC"

    def record_and_evaluate(self, actor: str, path: str, action: str) -> Optional[Dict[str, Any]]:
        tag = self._tag_endpoint(path, action)
        now = datetime.now(timezone.utc).timestamp()

        if actor not in self.actor_buffers:
            self.actor_buffers[actor] = []

        buffer = self.actor_buffers[actor]
        buffer.append({"tag": tag, "timestamp": now, "path": path})

        # Trim events older than 120 seconds
        self.actor_buffers[actor] = [e for e in buffer if now - e["timestamp"] <= 120]
        recent_tags = [e["tag"] for e in self.actor_buffers[actor]]

        # Match against signatures
        for sig in self.signatures:
            target_seq = sig["sequence"]
            # Subsequence check
            it = iter(recent_tags)
            if all(item in it for item in target_seq):
                # Matched sequence!
                return {
                    "matched_sequence": " -> ".join(target_seq),
                    "signature_name": sig["name"],
                    "risk_contribution": sig["risk_contribution"],
                    "attack_technique": sig["attack_technique"],
                    "window_seconds": sig["window_seconds"]
                }

        return None


sequence_detector = SequenceDetector()
