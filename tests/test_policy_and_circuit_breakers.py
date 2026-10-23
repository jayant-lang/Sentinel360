"""
Unit tests for Policy Engine, Approval Gates, and Global Kill Switch
"""
import pytest
from services.policy_engine import policy_engine


def test_automated_containment_for_high_risk():
    policy_engine.global_kill_switch_active = False
    decision = policy_engine.evaluate_action_policy(
        risk_score=75,
        confidence=0.92,
        proposed_action="QUARANTINE_TOKEN",
        actor="usr_test_01",
        target_resource="/api/v1/resource"
    )
    assert decision["automated"] is True
    assert decision["decision"] == "AUTO_AUTHORIZED"


def test_human_approval_required_for_destructive_action():
    policy_engine.global_kill_switch_active = False
    decision = policy_engine.evaluate_action_policy(
        risk_score=95,
        confidence=0.98,
        proposed_action="DISABLE_ACCOUNT",
        actor="usr_test_01",
        target_resource="db_customer_pii"
    )
    assert decision["automated"] is False
    assert decision["requires_approval"] is True
    assert decision["decision"] == "QUEUED_FOR_HUMAN_APPROVAL"
    assert "approval_id" in decision


def test_global_kill_switch_blocks_all_automated_actions():
    policy_engine.set_global_kill_switch(True, operator="ciso_admin", reason="Test Lockout")
    try:
        decision = policy_engine.evaluate_action_policy(
            risk_score=85,
            confidence=0.95,
            proposed_action="QUARANTINE_TOKEN",
            actor="usr_test_01",
            target_resource="/api/v1/resource"
        )
        assert decision["automated"] is False
        assert decision["decision"] == "BLOCKED_BY_KILL_SWITCH"
    finally:
        policy_engine.set_global_kill_switch(False, operator="ciso_admin", reason="Reset")
