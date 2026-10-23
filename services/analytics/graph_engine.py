"""
Sentinel360 AI - Security Graph & Attack-Path Analysis Engine
Uses NetworkX for topology modeling, rare-edge frequency calculation, and attack-path reachability.
"""

from typing import Dict, Any, List, Optional, Tuple
import networkx as nx
from datetime import datetime, timezone


class SecurityGraphEngine:
    def __init__(self):
        self.graph = nx.MultiDiGraph()
        self.edge_history_counts: Dict[str, int] = {}
        self._init_enterprise_baseline_topology()

    def _init_enterprise_baseline_topology(self):
        """Initializes default enterprise topology nodes and crown-jewel assets"""
        nodes = [
            ("usr_dev_4421", {"type": "Human", "label": "Dev Lead (Alice)", "role": "engineer", "risk": "low"}),
            ("usr_ciso_01", {"type": "Human", "label": "CISO (Marcus)", "role": "admin", "risk": "low"}),
            ("agent_sales_support", {"type": "Agent", "label": "Sales Assistant Agent", "model": "GPT-4o", "risk": "medium"}),
            ("agent_finance_bot", {"type": "Agent", "label": "Finance Ops Agent", "model": "Claude-3.5", "risk": "low"}),
            ("dev_mac_9918", {"type": "Device", "label": "Alice MacBook Pro", "os": "macOS 15.2", "compliant": True}),
            ("dev_win_4011", {"type": "Device", "label": "Finance Desktop", "os": "Windows 11", "compliant": True}),
            ("ip_10_0_4_15", {"type": "IP", "label": "Internal Corporate IP", "internal": True}),
            ("ip_198_51_100_77", {"type": "IP", "label": "Threat IP (APT-29)", "internal": False, "malicious": True}),
            ("api_customer_export", {"type": "API", "label": "/api/v1/customers/export", "method": "POST"}),
            ("api_admin_users", {"type": "API", "label": "/api/v1/admin/users", "method": "GET"}),
            ("tool_query_db", {"type": "Tool", "label": "execute_query_tool", "scope": "READ_ONLY"}),
            ("tool_send_email", {"type": "Tool", "label": "send_external_email", "scope": "NETWORK_EGRESS"}),
            ("db_customer_pii", {"type": "Database", "label": "Customer PII Vault", "classification": "CRITICAL", "crown_jewel": True}),
            ("db_financial_ledger", {"type": "Database", "label": "Financial Ledger", "classification": "CRITICAL", "crown_jewel": True}),
            ("secret_aws_prod_key", {"type": "Secret", "label": "Prod AWS Master Key", "classification": "CRITICAL", "crown_jewel": True}),
            ("cloud_aws_prod", {"type": "Cloud Account", "label": "AWS Production Account", "env": "prod"})
        ]
        for node_id, attrs in nodes:
            self.graph.add_node(node_id, **attrs)

        # Baseline legitimate edges
        baseline_edges = [
            ("usr_dev_4421", "dev_mac_9918", "AUTHENTICATED", {"timestamp": "2026-09-01T00:00:00Z"}),
            ("dev_mac_9918", "ip_10_0_4_15", "CONNECTED_TO", {"timestamp": "2026-09-01T00:00:00Z"}),
            ("agent_sales_support", "tool_query_db", "USED_TOOL", {"timestamp": "2026-09-01T00:00:00Z"}),
            ("agent_finance_bot", "db_financial_ledger", "ACCESSED", {"timestamp": "2026-09-01T00:00:00Z"}),
            ("usr_ciso_01", "api_admin_users", "CALLED", {"timestamp": "2026-09-01T00:00:00Z"})
        ]
        for u, v, rel, attrs in baseline_edges:
            self.add_or_update_edge(u, v, rel, attrs)

    def add_or_update_edge(self, source: str, target: str, relationship: str, attrs: Dict[str, Any]) -> Tuple[bool, float]:
        """
        Adds an edge and evaluates its rarity.
        Returns: (is_rare_edge, rarity_score [0, 100])
        """
        if not self.graph.has_node(source):
            self.graph.add_node(source, type="Unknown", label=source)
        if not self.graph.has_node(target):
            self.graph.add_node(target, type="Resource", label=target)

        edge_key = f"{source}::{relationship}::{target}"
        current_count = self.edge_history_counts.get(edge_key, 0)
        self.edge_history_counts[edge_key] = current_count + 1

        attrs["relationship"] = relationship
        attrs["last_seen"] = datetime.now(timezone.utc).isoformat()
        attrs["weight"] = 1.0 / (current_count + 1)
        self.graph.add_edge(source, target, key=relationship, **attrs)

        # Calculate rarity score: first time is 80+ rarity, drops exponentially
        if current_count == 0:
            is_rare = True
            rarity_score = 85.0
        elif current_count < 3:
            is_rare = True
            rarity_score = 45.0
        else:
            is_rare = False
            rarity_score = 5.0

        return is_rare, rarity_score

    def find_attack_paths_to_crown_jewels(self, start_node: str) -> List[List[Dict[str, Any]]]:
        """
        Identifies reachable paths from an untrusted or suspicious actor to critical assets
        """
        if not self.graph.has_node(start_node):
            return []

        crown_jewels = [n for n, d in self.graph.nodes(data=True) if d.get("crown_jewel") is True or d.get("classification") == "CRITICAL"]
        found_paths = []

        for cj in crown_jewels:
            if start_node == cj:
                continue
            try:
                # Find all simple paths up to depth 4
                for path in nx.all_simple_paths(self.graph, source=start_node, target=cj, cutoff=4):
                    path_steps = []
                    for i in range(len(path) - 1):
                        u = path[i]
                        v = path[i+1]
                        edge_data = self.graph.get_edge_data(u, v)
                        rel = list(edge_data.keys())[0] if edge_data else "INTERACTED_WITH"
                        path_steps.append({
                            "from": u,
                            "from_label": self.graph.nodes[u].get("label", u),
                            "to": v,
                            "to_label": self.graph.nodes[v].get("label", v),
                            "relationship": rel
                        })
                    found_paths.append(path_steps)
            except Exception:
                continue

        return found_paths

    def export_cytoscape_elements(self) -> Dict[str, Any]:
        """
        Exports the security graph in Cytoscape.js format for high-fidelity interactive visualization
        """
        elements = []

        for node_id, data in self.graph.nodes(data=True):
            node_type = data.get("type", "Resource")
            is_crown = data.get("crown_jewel", False) or data.get("classification") == "CRITICAL"
            is_malicious = data.get("malicious", False)
            risk = data.get("risk", "normal")

            classes = [node_type.lower()]
            if is_crown:
                classes.append("crown_jewel")
            if is_malicious:
                classes.append("malicious")
            if risk in ["high", "critical"]:
                classes.append("high_risk")

            elements.append({
                "data": {
                    "id": node_id,
                    "label": data.get("label", node_id),
                    "type": node_type,
                    "classification": data.get("classification", "INTERNAL"),
                    "details": data
                },
                "classes": " ".join(classes)
            })

        for u, v, key, data in self.graph.edges(keys=True, data=True):
            elements.append({
                "data": {
                    "id": f"{u}_{key}_{v}",
                    "source": u,
                    "target": v,
                    "label": data.get("relationship", key),
                    "timestamp": data.get("last_seen", "")
                }
            })

        return {"elements": elements}


graph_engine = SecurityGraphEngine()
