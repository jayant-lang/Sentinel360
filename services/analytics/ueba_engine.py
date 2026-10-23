"""
Sentinel360 AI - UEBA & Peer-Group Behavioral Baseline Engine
Tracks statistical baselines per identity, device, workload, and peer group cohort.
"""

from typing import Dict, Any, List, Optional
from datetime import datetime, timezone
import math


class BehavioralBaseline:
    def __init__(self, entity_id: str, peer_group: str = "general_employee"):
        self.entity_id = entity_id
        self.peer_group = peer_group
        self.known_ips: set = set()
        self.known_devices: set = set()
        self.typical_login_hours: List[int] = [8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18]
        self.export_records_history: List[int] = [50, 120, 80, 200, 150]
        self.daily_api_call_counts: List[int] = [120, 145, 110, 130, 160]

    @property
    def avg_export_volume(self) -> float:
        return sum(self.export_records_history) / max(len(self.export_records_history), 1)

    @property
    def std_export_volume(self) -> float:
        avg = self.avg_export_volume
        variance = sum((x - avg) ** 2 for x in self.export_records_history) / max(len(self.export_records_history), 1)
        return math.sqrt(variance) or 10.0


class UEBAEngine:
    def __init__(self):
        self.baselines: Dict[str, BehavioralBaseline] = {
            "usr_dev_4421": BehavioralBaseline("usr_dev_4421", peer_group="engineering"),
            "usr_finance_09": BehavioralBaseline("usr_finance_09", peer_group="finance"),
            "agent_sales_support": BehavioralBaseline("agent_sales_support", peer_group="ai_agents")
        }
        # Prepopulate known context
        self.baselines["usr_dev_4421"].known_ips.add("10.0.4.15")
        self.baselines["usr_dev_4421"].known_devices.add("dev_mac_9918")

    def get_or_create_baseline(self, entity_id: str, peer_group: str = "general_employee") -> BehavioralBaseline:
        if entity_id not in self.baselines:
            self.baselines[entity_id] = BehavioralBaseline(entity_id, peer_group)
        return self.baselines[entity_id]

    def evaluate_behavior(self, event: Dict[str, Any]) -> Dict[str, Any]:
        """
        Evaluates an event against historical entity baseline and peer group cohort.
        Returns behavioral anomaly score [0, 100] and list of anomalies.
        """
        actor = event.get("actor_identity", "unknown")
        baseline = self.get_or_create_baseline(actor)

        anomalies = []
        anomaly_score = 0.0

        # Check IP novelty
        source = event.get("source") or {}
        ip = source.get("ip") if isinstance(source, dict) else (source if isinstance(source, str) else None)
        if ip and ip not in baseline.known_ips and len(baseline.known_ips) > 0:
            anomalies.append({
                "type": "NEW_SOURCE_IP",
                "detail": f"Observed new IP {ip} not present in entity 30-day baseline",
                "severity_contribution": 25.0
            })
            anomaly_score += 25.0

        # Check Device novelty
        device = event.get("device_id")
        if device and device not in baseline.known_devices and len(baseline.known_devices) > 0:
            anomalies.append({
                "type": "NEW_DEVICE_OBSERVED",
                "detail": f"Device {device} previously unseen for actor {actor}",
                "severity_contribution": 20.0
            })
            anomaly_score += 20.0

        # Check Data Volume (Z-score anomaly)
        evidence = event.get("evidence") or {}
        records_requested = 0
        if isinstance(evidence, dict):
            records_requested = evidence.get("records_requested") or evidence.get("records_exported") or 0

        if records_requested > 0:
            avg = baseline.avg_export_volume
            std = baseline.std_export_volume
            z_score = (records_requested - avg) / std if std > 0 else 0
            if z_score > 3.0:
                anomalies.append({
                    "type": "VOLUME_SPIKE_ZSCORE",
                    "detail": f"Requested {records_requested} records (Z-score: {z_score:.2f}, baseline avg: {avg:.1f})",
                    "severity_contribution": min(45.0, z_score * 8.0)
                })
                anomaly_score += min(45.0, z_score * 8.0)

        # Peer-group comparison
        if baseline.peer_group == "engineering" and event.get("target_resource") == "/api/v1/finance/salaries":
            anomalies.append({
                "type": "PEER_GROUP_ROLE_DEVIATION",
                "detail": "Engineering cohort member accessed confidential payroll ledger",
                "severity_contribution": 35.0
            })
            anomaly_score += 35.0

        bounded_score = min(100.0, anomaly_score)
        return {
            "behavioral_score": bounded_score,
            "has_anomaly": len(anomalies) > 0,
            "anomalies": anomalies,
            "peer_group": baseline.peer_group
        }


ueba_engine = UEBAEngine()
