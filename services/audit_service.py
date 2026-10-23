"""
Sentinel360 AI - Tamper-Evident Hash-Chained Audit Service
Maintains an append-only ledger using SHA-256 cryptographic chaining.
"""

from typing import Dict, Any, List, Optional
import hashlib
import json
from datetime import datetime, timezone
import uuid


GENESIS_HASH = "0000000000000000000000000000000000000000000000000000000000000000"


class AuditBlock:
    def __init__(
        self,
        index: int,
        timestamp: str,
        event_id: str,
        action: str,
        actor: str,
        decision: str,
        payload_digest: str,
        previous_hash: str
    ):
        self.index = index
        self.timestamp = timestamp
        self.event_id = event_id
        self.action = action
        self.actor = actor
        self.decision = decision
        self.payload_digest = payload_digest
        self.previous_hash = previous_hash
        self.block_hash = self.calculate_hash()

    def calculate_hash(self) -> str:
        content = f"{self.index}:{self.timestamp}:{self.event_id}:{self.action}:{self.actor}:{self.decision}:{self.payload_digest}:{self.previous_hash}"
        return hashlib.sha256(content.encode("utf-8")).hexdigest()

    def to_dict(self) -> Dict[str, Any]:
        return {
            "index": self.index,
            "timestamp": self.timestamp,
            "event_id": self.event_id,
            "action": self.action,
            "actor": self.actor,
            "decision": self.decision,
            "payload_digest": self.payload_digest,
            "previous_hash": self.previous_hash,
            "block_hash": self.block_hash
        }


class AuditService:
    def __init__(self):
        self.chain: List[AuditBlock] = []
        self._init_genesis()

    def _init_genesis(self):
        genesis = AuditBlock(
            index=0,
            timestamp="2026-09-23T00:00:00Z",
            event_id="evt_genesis",
            action="INITIALIZE_SENTINEL360_AUDIT_LEDGER",
            actor="SYSTEM_BOOTSTRAP",
            decision="LEDGER_SEALED",
            payload_digest=hashlib.sha256(b"SENTINEL360_GENESIS_PAYLOAD").hexdigest(),
            previous_hash=GENESIS_HASH
        )
        self.chain.append(genesis)

    def record_entry(
        self,
        event_id: str,
        action: str,
        actor: str,
        decision: str,
        payload: Any
    ) -> AuditBlock:
        """
        Appends an immutable audit block cryptographically chained to the previous block
        """
        last_block = self.chain[-1]
        timestamp = datetime.now(timezone.utc).isoformat()
        payload_json = json.dumps(payload, sort_keys=True) if payload else "{}"
        payload_digest = hashlib.sha256(payload_json.encode("utf-8")).hexdigest()

        new_block = AuditBlock(
            index=len(self.chain),
            timestamp=timestamp,
            event_id=event_id,
            action=action,
            actor=actor,
            decision=decision,
            payload_digest=payload_digest,
            previous_hash=last_block.block_hash
        )
        self.chain.append(new_block)
        return new_block

    def verify_ledger_integrity(self) -> Dict[str, Any]:
        """
        Walks the entire cryptographic hash chain to detect any tampering or deletion
        """
        if not self.chain:
            return {"verified": False, "reason": "Empty audit chain"}

        for i in range(1, len(self.chain)):
            current = self.chain[i]
            prev = self.chain[i - 1]

            # Verify previous hash link
            if current.previous_hash != prev.block_hash:
                return {
                    "verified": False,
                    "tamper_detected_at_index": i,
                    "reason": f"Hash chain broken at index {i}: expected previous_hash {prev.block_hash}, got {current.previous_hash}"
                }

            # Verify current block's hash validity
            computed_hash = current.calculate_hash()
            if current.block_hash != computed_hash:
                return {
                    "verified": False,
                    "tamper_detected_at_index": i,
                    "reason": f"Content altered at index {i}: stored hash {current.block_hash} does not match computed {computed_hash}"
                }

        return {
            "verified": True,
            "total_blocks": len(self.chain),
            "head_hash": self.chain[-1].block_hash,
            "tamper_detected": False,
            "verified_at": datetime.now(timezone.utc).isoformat()
        }

    def get_logs(self, limit: int = 50) -> List[Dict[str, Any]]:
        return [b.to_dict() for b in reversed(self.chain[-limit:])]


audit_service = AuditService()
