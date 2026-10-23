"""
Unit tests for Canonical Event Schema and Normalization
"""
import pytest
from services.canonical_event import normalize_raw_event, ResourceClassification, ActorType


def test_canonical_event_normalization():
    raw = {
        "event_id": "test_evt_01",
        "actor_id": "usr_dev_4421",
        "actor_type": "human",
        "resource": "/api/v1/customers/export",
        "resource_classification": "CRITICAL",
        "metadata": {
            "source_ip": "198.51.100.77",
            "device_id": "dev_test_01",
            "records_requested": 50000
        }
    }
    canonical = normalize_raw_event(raw)
    assert canonical.event_id == "test_evt_01"
    assert canonical.actor_identity == "usr_dev_4421"
    assert canonical.actor_type == ActorType.HUMAN
    assert canonical.resource_classification == ResourceClassification.CRITICAL
    assert canonical.target_resource == "/api/v1/customers/export"
    assert canonical.source == {"ip": "198.51.100.77"}
    assert canonical.device_id == "dev_test_01"


def test_canonical_event_defaults():
    raw = {"action": "QUERY"}
    canonical = normalize_raw_event(raw)
    assert canonical.event_id.startswith("evt_")
    assert canonical.actor_identity == "unknown_actor"
    assert canonical.resource_classification == ResourceClassification.INTERNAL
    assert canonical.schema_version == "2.0"
