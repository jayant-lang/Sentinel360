"""
Sentinel360 AI - Multi-Signal Risk Fusion Engine
Calculates explainable Contextual Risk [0, 100] and Confidence [0.0, 1.0]
strictly separating risk severity from model certainty.
"""

from typing import Dict, Any, List, Tuple
from dataclasses import dataclass, asdict


@dataclass
class RiskEvaluationResult:
    risk_score: int
    confidence: float
    risk_band: str  # LOW, MEDIUM, HIGH, CRITICAL
    contributing_signals: Dict[str, float]
    explainability_notes: List[str]


class RiskFusionEngine:
    def __init__(self):
        # Configurable weights summing to 1.0
        self.weights = {
            "rule": 0.20,
            "behavior": 0.15,
            "graph": 0.15,
            "sequence": 0.15,
            "threat_intel": 0.15,
            "resource_sensitivity": 0.10,
            "agent_risk": 0.10
        }

    def evaluate(
        self,
        rule_score: float = 0.0,
        behavioral_score: float = 0.0,
        graph_rarity_score: float = 0.0,
        sequence_score: float = 0.0,
        threat_intel_score: float = 0.0,
        resource_classification: str = "INTERNAL",
        agent_risk_score: float = 0.0,
        signal_confidences: List[float] = None
    ) -> RiskEvaluationResult:
        """
        Computes weighted contextual risk and independent model confidence
        """
        # Resource sensitivity contribution
        sensitivity_map = {
            "PUBLIC": 0.0,
            "INTERNAL": 15.0,
            "CONFIDENTIAL": 45.0,
            "RESTRICTED": 75.0,
            "CRITICAL": 100.0
        }
        resource_score = sensitivity_map.get(resource_classification.upper(), 15.0)

        # Signal score dictionary
        raw_signals = {
            "rule": min(100.0, rule_score),
            "behavior": min(100.0, behavioral_score),
            "graph": min(100.0, graph_rarity_score),
            "sequence": min(100.0, sequence_score),
            "threat_intel": min(100.0, threat_intel_score),
            "resource_sensitivity": resource_score,
            "agent_risk": min(100.0, agent_risk_score)
        }

        # Calculate weighted score
        fused_score = sum(raw_signals[k] * self.weights[k] for k in self.weights)
        
        # Max signal amplifier: if any single signal is critically high (e.g. prompt injection 90+),
        # risk cannot drop below that threshold bounded by blast radius
        max_critical_signal = max(raw_signals.values())
        if max_critical_signal >= 85.0:
            final_risk = max(fused_score, max_critical_signal * 0.92)
        else:
            final_risk = fused_score

        final_risk_int = int(round(min(100.0, max(0.0, final_risk))))

        # Determine Risk Band
        if final_risk_int >= 80:
            band = "CRITICAL"
        elif final_risk_int >= 60:
            band = "HIGH"
        elif final_risk_int >= 30:
            band = "MEDIUM"
        else:
            band = "LOW"

        # Calculate Independent Confidence
        # Higher confidence when multiple independent detection layers agree
        active_signals_count = sum(1 for v in raw_signals.values() if v > 20.0)
        base_confidence = 0.65
        if signal_confidences:
            avg_provided = sum(signal_confidences) / len(signal_confidences)
            base_confidence = max(base_confidence, avg_provided)
            
        corroboration_boost = min(0.30, active_signals_count * 0.08)
        confidence = round(min(0.99, base_confidence + corroboration_boost), 2)

        # Generate Explainability Notes
        notes = []
        if rule_score > 50:
            notes.append(f"Deterministic detection rule matched with severity contribution {rule_score:.0f}")
        if behavioral_score > 30:
            notes.append(f"Behavioral baseline deviation detected ({behavioral_score:.0f})")
        if graph_rarity_score > 40:
            notes.append(f"Topological rare-edge traversal observed ({graph_rarity_score:.0f})")
        if sequence_score > 50:
            notes.append(f"Suspicious API privilege sequence matched ({sequence_score:.0f})")
        if threat_intel_score > 40:
            notes.append(f"Correlated with known Threat Intelligence IOC ({threat_intel_score:.0f})")
        if resource_score >= 75:
            notes.append(f"Access targeted crown-jewel asset ({resource_classification})")
        if agent_risk_score > 50:
            notes.append(f"AI Agent capability boundary or prompt guard flagged ({agent_risk_score:.0f})")

        return RiskEvaluationResult(
            risk_score=final_risk_int,
            confidence=confidence,
            risk_band=band,
            contributing_signals=raw_signals,
            explainability_notes=notes
        )


risk_fusion_engine = RiskFusionEngine()
