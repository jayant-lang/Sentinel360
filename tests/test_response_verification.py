"""
Unit tests for Response Execution and Post-Condition Independent Verification
"""
import pytest
from services.response_engine import response_engine


def test_token_quarantine_and_verification():
    res = response_engine.execute_and_verify_containment(
        action_type="QUARANTINE_TOKEN",
        target="tok_test_actor_4421",
        incident_id="inc_test_01"
    )
    assert res["execution_success"] is True
    assert res["verification_checked"] is True
    assert res["verification_passed"] is True
    assert response_engine.is_target_contained("tok_test_actor_4421")


def test_agent_sandbox_isolation_verification():
    res = response_engine.execute_and_verify_containment(
        action_type="ISOLATE_AGENT_SANDBOX",
        target="agent_rogue_99",
        incident_id="inc_test_02"
    )
    assert res["execution_success"] is True
    assert res["verification_passed"] is True
    assert response_engine.is_target_contained("agent_rogue_99")
