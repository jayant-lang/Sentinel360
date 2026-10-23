"""
Sentinel360 AI - Threat Intelligence & MITRE ATT&CK Engine
Provides IOC enrichment, confidence scoring, provenance, and ATT&CK mapping
"""

from typing import Dict, Any, Optional, List
from datetime import datetime, timezone
from pydantic import BaseModel, Field


class ThreatIOC(BaseModel):
    ioc_type: str  # ip, domain, url, hash, cve
    value: str
    threat_actor: Optional[str] = None
    malware_family: Optional[str] = None
    confidence: float = Field(ge=0.0, le=1.0)
    source: str
    first_seen: str
    last_seen: str
    expiration: str
    attack_techniques: List[str]
    description: str


# Pre-populated threat intelligence indicators
KNOWN_IOCS: Dict[str, ThreatIOC] = {
    "198.51.100.77": ThreatIOC(
        ioc_type="ip",
        value="198.51.100.77",
        threat_actor="APT-29-Affiliate",
        malware_family="CobaltStrike",
        confidence=0.96,
        source="SentinelGlobalThreatFeed",
        first_seen="2026-08-01T00:00:00Z",
        last_seen="2026-09-23T06:00:00Z",
        expiration="2026-10-23T00:00:00Z",
        attack_techniques=["T1078.004", "T1090.003"],
        description="Known bulletproof hosting node used in exfiltration campaigns"
    ),
    "198.51.100.42": ThreatIOC(
        ioc_type="ip",
        value="198.51.100.42",
        threat_actor="FinExfilGroup",
        malware_family="SliverC2",
        confidence=0.88,
        source="ThreatExchange-V2",
        first_seen="2026-09-10T12:00:00Z",
        last_seen="2026-09-23T08:00:00Z",
        expiration="2026-10-10T00:00:00Z",
        attack_techniques=["T1567.002", "T1071.001"],
        description="Unallocated staging proxy observing automated API enumeration"
    ),
    "evil-exfil-staging.net": ThreatIOC(
        ioc_type="domain",
        value="evil-exfil-staging.net",
        threat_actor="UnknownActor",
        malware_family="GenericExfil",
        confidence=0.95,
        source="SentinelDNSWatch",
        first_seen="2026-09-20T00:00:00Z",
        last_seen="2026-09-23T08:00:00Z",
        expiration="2026-11-20T00:00:00Z",
        attack_techniques=["T1567", "T1048"],
        description="Newly registered malicious exfiltration drop domain"
    )
}

# MITRE ATT&CK Matrix Definitions
MITRE_ATTACK_TACTICS = {
    "T1078": {"tactic": "Defense Evasion", "name": "Valid Accounts"},
    "T1078.004": {"tactic": "Initial Access", "name": "Cloud Accounts"},
    "T1087.004": {"tactic": "Discovery", "name": "Account Discovery: Cloud Account"},
    "T1595.002": {"tactic": "Reconnaissance", "name": "Active Scanning: Vulnerability Scanning"},
    "T1068": {"tactic": "Privilege Escalation", "name": "Exploitation for Privilege Escalation"},
    "T1567.002": {"tactic": "Exfiltration", "name": "Exfiltration to Cloud Storage"},
    "T1005": {"tactic": "Collection", "name": "Data from Local System"},
    "T1059.001": {"tactic": "Execution", "name": "Command and Scripting Interpreter: PowerShell"},
    "T1555.003": {"tactic": "Credential Access", "name": "Credentials from Web Browsers / Files"},
    "AML.T0054": {"tactic": "AI Execution", "name": "Direct Prompt Injection / Jailbreak"},
    "AML.T0051": {"tactic": "AI Defense Evasion", "name": "LLM System Prompt Override"},
    "AML.T0043": {"tactic": "AI Privilege Escalation", "name": "LLM Tool Scope Escalation"},
    "AML.T0024": {"tactic": "AI Credential Access", "name": "Canary & System Prompt Extraction"}
}


class ThreatIntelEngine:
    def __init__(self):
        self.iocs = KNOWN_IOCS

    def lookup_ioc(self, value: str) -> Optional[ThreatIOC]:
        if not value:
            return None
        return self.iocs.get(value.strip())

    def enrich_event(self, event_data: Dict[str, Any]) -> Dict[str, Any]:
        """
        Enriches an incoming event with Threat Intelligence provenance and confidence
        """
        matched_iocs = []
        techniques = []

        # Check IP
        source = event_data.get("source") or {}
        ip = source.get("ip") if isinstance(source, dict) else None
        if not ip and isinstance(source, str):
            ip = source
            
        if ip and ip in self.iocs:
            ioc = self.iocs[ip]
            matched_iocs.append(ioc.model_dump())
            techniques.extend(ioc.attack_techniques)

        return {
            "threat_intel_match": len(matched_iocs) > 0,
            "matched_iocs": matched_iocs,
            "attack_techniques": list(set(techniques)),
            "enrichment_timestamp": datetime.now(timezone.utc).isoformat()
        }

    def get_technique_details(self, tech_id: str) -> Dict[str, str]:
        return MITRE_ATTACK_TACTICS.get(
            tech_id, {"tactic": "General Threat", "name": "Unknown Technique"}
        )

    def get_all_iocs(self) -> List[Dict[str, Any]]:
        return [ioc.model_dump() for ioc in self.iocs.values()]


threat_intel_engine = ThreatIntelEngine()
