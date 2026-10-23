"""
Unit tests for Multi-Signal Risk Fusion Engine
"""
import pytest
from services.analytics.risk_fusion import risk_fusion_engine


def test_benign_event_scoring():
    res = risk_fusion_engine.evaluate(
        rule_score=0.0,
        behavioral_score=5.0,
        graph_rarity_score=5.0,
        sequence_score=0.0,
        threat_intel_score=0.0,
        resource_classification="PUBLIC"
    )
    assert res.risk_score < 30
    assert res.risk_band == "LOW"
    assert res.confidence >= 0.60


def test_composite_critical_scoring():
    res = risk_fusion_engine.evaluate(
        rule_score=85.0,
        behavioral_score=75.0,
        graph_rarity_score=85.0,
        sequence_score=80.0,
        threat_intel_score=85.0,
        resource_classification="CRITICAL",
        signal_confidences=[0.95]
    )
    assert res.risk_score >= 80
    assert res.risk_band == "CRITICAL"
    assert res.confidence >= 0.90
    assert len(res.explainability_notes) >= 3


def test_risk_confidence_separation():
    # High score with single unverified anomalous parameter has lower confidence than multi-layer agreement
    res_single = risk_fusion_engine.evaluate(
        rule_score=85.0,
        behavioral_score=0.0,
        graph_rarity_score=0.0,
        sequence_score=0.0,
        threat_intel_score=0.0,
        resource_classification="INTERNAL"
    )
    assert res_single.risk_score >= 70
    assert res_single.confidence < 0.85
