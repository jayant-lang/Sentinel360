"""
Tests for Real End-to-End Ingestion, SQLite Storage, and Audit Chaining
"""
import pytest
from services.main import process_live_event
from services.database import get_db_connection


def test_real_live_event_processing():
    raw_event = {
        "event_type": "API_CALL",
        "actor_identity": "test_operator",
        "actor_type": "human",
        "action": "READ_RECORDS",
        "target_resource": "/api/v1/customers",
        "resource_classification": "INTERNAL",
        "evidence": {"query": "SELECT id FROM customers LIMIT 10"}
    }
    result = process_live_event(raw_event)
    assert "event_id" in result
    assert "risk_score" in result
    assert "audit_hash" in result
    assert len(result["audit_hash"]) == 64

    # Verify stored in SQLite
    conn = get_db_connection()
    row = conn.execute("SELECT * FROM canonical_events WHERE event_id = ?;", (result["event_id"],)).fetchone()
    assert row is not None
    assert row["actor_identity"] == "test_operator"
    # Clean up test event so live database is not polluted
    with conn:
        conn.execute("DELETE FROM canonical_events WHERE event_id = ?;", (result["event_id"],))
        conn.execute("DELETE FROM alerts WHERE event_id = ?;", (result["event_id"],))
    conn.close()
