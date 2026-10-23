"""
Unit tests for Cryptographic SHA-256 Tamper-Evident Hash Chain Audit
"""
import pytest
from services.audit_service import audit_service


def test_audit_hash_chain_integrity():
    # Verify initial ledger state
    check = audit_service.verify_ledger_integrity()
    assert check["verified"] is True
    assert check["tamper_detected"] is False

    # Add blocks
    b1 = audit_service.record_entry("evt_01", "TEST_ACTION", "admin", "APPROVED", {"detail": "block1"})
    b2 = audit_service.record_entry("evt_02", "TEST_ACTION", "admin", "APPROVED", {"detail": "block2"})

    assert b2.previous_hash == b1.block_hash

    # Verify chain
    check2 = audit_service.verify_ledger_integrity()
    assert check2["verified"] is True
    assert check2["total_blocks"] >= 3


def test_audit_tamper_detection():
    # Record block
    b = audit_service.record_entry("evt_tamper_test", "ACTION", "actor", "ALLOW", {"amount": 100})
    
    # Intentionally corrupt previous block's payload digest
    corrupted_index = b.index
    original_digest = b.payload_digest
    b.payload_digest = "deadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeef"

    # Integrity verification must catch this tamper!
    tamper_result = audit_service.verify_ledger_integrity()
    assert tamper_result["verified"] is False
    assert tamper_result["tamper_detected_at_index"] == corrupted_index

    # Revert for subsequent tests
    b.payload_digest = original_digest
    b.block_hash = b.calculate_hash()
    assert audit_service.verify_ledger_integrity()["verified"] is True
