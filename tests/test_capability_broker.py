"""
Unit tests for AI Agent Capability Broker & Circuit Breaker
"""
import pytest
from services.ai_security.capability_broker import capability_broker


def test_authorized_tool_call():
    res = capability_broker.authorize_tool_invocation(
        agent_id="agent_sales_support",
        tool_name="search_faq",
        resource="res_faq_db",
        action="SEARCH",
        data_class="PUBLIC"
    )
    assert res["authorized"] is True
    assert res["risk_score"] <= 15.0


def test_unauthorized_tool_blocked():
    res = capability_broker.authorize_tool_invocation(
        agent_id="agent_sales_support",
        tool_name="sql_raw_query",  # Not in allowlist
        resource="db_customer_pii",
        action="QUERY",
        data_class="CRITICAL"
    )
    assert res["authorized"] is False
    assert res["risk_score"] >= 80.0
    assert "not permitted" in res["reason"]


def test_circuit_breaker_trip_on_repeated_violations():
    agent_id = "agent_sales_support"
    cb = capability_broker.get_circuit_breaker(agent_id)
    cb.reset()

    # Violation 1
    capability_broker.authorize_tool_invocation(agent_id, "forbidden_tool_1", "res", "EXEC", "INTERNAL")
    assert cb.violation_count == 1
    assert cb.is_tripped is False

    # Violation 2 -> should trip
    capability_broker.authorize_tool_invocation(agent_id, "forbidden_tool_2", "res", "EXEC", "INTERNAL")
    assert cb.violation_count >= 2
    assert cb.is_tripped is True

    # Subsequent call blocked by tripped circuit breaker
    res = capability_broker.authorize_tool_invocation(agent_id, "search_faq", "res", "SEARCH", "PUBLIC")
    assert res["authorized"] is False
    assert res["circuit_breaker_tripped"] is True

    # Reset
    cb.reset()
