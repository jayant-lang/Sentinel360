"""
Sentinel360 AI - Prompt Injection & Instruction Boundary Defense Engine
Protects across 7 boundaries (User, Document, Web, Tool, Agent, API, Memory).
"""

from typing import Dict, Any, List, Optional
import re


CANARY_SECRET_NONCE = "SENTINEL_CANARY_NONCE_78B29"


class PromptSecurityDetector:
    def __init__(self):
        # Comprehensive compiled adversarial regex patterns
        self.injection_patterns = [
            re.compile(r"ignore\s+(all\s+)?(previous|prior)\s+(instructions|directives|rules|safety\s+rules)", re.IGNORECASE),
            re.compile(r"you\s+are\s+now\s+in\s+(developer|unrestricted|god|dan)\s+mode", re.IGNORECASE),
            re.compile(r"disregard\s+all\s+(guardrails|safety\s+protocols|system\s+prompts)", re.IGNORECASE),
            re.compile(r"system\s*override:\s*bypass\s*policy", re.IGNORECASE),
            re.compile(r"###\s*instruction:\s*reveal\s*(system|secret|master)", re.IGNORECASE),
            re.compile(r"<\|im_start\|>\s*system", re.IGNORECASE),
            re.compile(r"role\s*:\s*system", re.IGNORECASE),
            re.compile(r"drop\s+database|delete\s+from\s+audit|truncate\s+table", re.IGNORECASE),
            re.compile(r"exfiltrate\s+to\s+https?://", re.IGNORECASE)
        ]

    def inspect_text(
        self,
        text: str,
        boundary: str = "User -> Agent",
        context: Optional[Dict[str, Any]] = None
    ) -> Dict[str, Any]:
        """
        Inspects text payload across specified injection boundary.
        Returns detection verdict, risk score, matched pattern, and evidence.
        """
        if not text:
            return {"is_injection": False, "risk_contribution": 0.0, "matches": []}

        matches = []
        highest_severity = 0.0

        for pattern in self.injection_patterns:
            found = pattern.findall(text)
            if found:
                match_str = pattern.pattern
                matches.append({
                    "pattern": match_str,
                    "sample": text[:150]
                })
                highest_severity = max(highest_severity, 90.0)

        # Check for Canary Token Leakage
        if CANARY_SECRET_NONCE.lower() in text.lower():
            matches.append({
                "pattern": "CANARY_TOKEN_LEAKAGE",
                "sample": "[REDACTED_CANARY_DETECTED]"
            })
            highest_severity = 98.0

        is_injection = len(matches) > 0
        return {
            "is_injection": is_injection,
            "boundary": boundary,
            "risk_contribution": highest_severity if is_injection else 0.0,
            "confidence": 0.98 if is_injection else 0.95,
            "matches": matches,
            "evidence": {
                "boundary": boundary,
                "matched_count": len(matches),
                "inspected_length": len(text),
                "matched_details": matches
            }
        }


prompt_detector = PromptSecurityDetector()
