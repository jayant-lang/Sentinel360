"""
Sentinel360 AI - Real SQLite Database Persistence Layer
Stores canonical events, alerts, incidents, policies, audit ledger, and endpoint telemetry.
Zero fake data. Persistent across server restarts.
"""

import sqlite3
import json
import os
from datetime import datetime, timezone
from typing import Dict, Any, List, Optional
import hashlib

DB_DIR = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "data")
DB_PATH = os.path.join(DB_DIR, "sentinel360.db")
AUDIT_LOG_PATH = os.path.join(DB_DIR, "audit_chain.jsonl")


def get_db_connection() -> sqlite3.Connection:
    os.makedirs(DB_DIR, exist_ok=True)
    conn = sqlite3.connect(DB_PATH, check_same_thread=False)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA journal_mode=WAL;")
    conn.execute("PRAGMA foreign_keys=ON;")
    return conn


def init_database():
    """Initializes all production schema tables if they do not exist."""
    conn = get_db_connection()
    with conn:
        # 1. Canonical Events Table
        conn.execute("""
            CREATE TABLE IF NOT EXISTS canonical_events (
                event_id TEXT PRIMARY KEY,
                timestamp TEXT NOT NULL,
                tenant_id TEXT NOT NULL,
                event_type TEXT NOT NULL,
                actor_identity TEXT NOT NULL,
                actor_type TEXT NOT NULL,
                source_ip TEXT,
                device_id TEXT,
                session_id TEXT,
                action TEXT NOT NULL,
                target_resource TEXT NOT NULL,
                resource_classification TEXT NOT NULL,
                evidence_json TEXT,
                risk_score INTEGER DEFAULT 0,
                risk_band TEXT DEFAULT 'LOW',
                created_at TEXT NOT NULL
            );
        """)

        # 2. Alerts Table
        conn.execute("""
            CREATE TABLE IF NOT EXISTS alerts (
                alert_id TEXT PRIMARY KEY,
                incident_id TEXT,
                event_id TEXT,
                timestamp TEXT NOT NULL,
                severity TEXT NOT NULL,
                risk_score INTEGER NOT NULL,
                confidence REAL NOT NULL,
                title TEXT NOT NULL,
                human_message TEXT NOT NULL,
                attack_techniques TEXT,
                recommended_action TEXT NOT NULL,
                response_state TEXT NOT NULL,
                evidence_json TEXT,
                audit_hash TEXT
            );
        """)

        # 3. Incidents Table
        conn.execute("""
            CREATE TABLE IF NOT EXISTS incidents (
                incident_id TEXT PRIMARY KEY,
                title TEXT NOT NULL,
                severity TEXT NOT NULL,
                risk_score INTEGER NOT NULL,
                confidence REAL NOT NULL,
                status TEXT NOT NULL,
                actors_json TEXT NOT NULL,
                assets_json TEXT NOT NULL,
                detection_sources_json TEXT NOT NULL,
                attack_techniques_json TEXT NOT NULL,
                timeline_json TEXT NOT NULL,
                evidence_json TEXT NOT NULL,
                policy_decision_json TEXT,
                containment_record_json TEXT,
                created_at TEXT NOT NULL,
                updated_at TEXT NOT NULL
            );
        """)

        # 4. Tamper-Evident SHA-256 Audit Ledger Table
        conn.execute("""
            CREATE TABLE IF NOT EXISTS audit_ledger (
                block_index INTEGER PRIMARY KEY,
                timestamp TEXT NOT NULL,
                event_id TEXT NOT NULL,
                action TEXT NOT NULL,
                actor TEXT NOT NULL,
                decision TEXT NOT NULL,
                payload_digest TEXT NOT NULL,
                previous_hash TEXT NOT NULL,
                block_hash TEXT NOT NULL UNIQUE
            );
        """)

        # 5. AI Agent Manifests Table
        conn.execute("""
            CREATE TABLE IF NOT EXISTS agent_manifests (
                agent_id TEXT PRIMARY KEY,
                identity TEXT NOT NULL,
                model_name TEXT NOT NULL,
                allowed_tools_json TEXT NOT NULL,
                allowed_resources_json TEXT NOT NULL,
                network_policy TEXT NOT NULL,
                data_classification_scope_json TEXT NOT NULL,
                max_risk INTEGER NOT NULL,
                token_budget INTEGER NOT NULL,
                circuit_breaker_tripped INTEGER DEFAULT 0,
                violation_count INTEGER DEFAULT 0,
                last_violation TEXT,
                updated_at TEXT NOT NULL
            );
        """)

        # 6. Policy Rules Table
        conn.execute("""
            CREATE TABLE IF NOT EXISTS policy_rules (
                rule_id TEXT PRIMARY KEY,
                name TEXT NOT NULL,
                risk_band TEXT NOT NULL,
                min_score INTEGER NOT NULL,
                max_score INTEGER NOT NULL,
                actions_json TEXT NOT NULL,
                approval_required INTEGER NOT NULL,
                enabled INTEGER DEFAULT 1
            );
        """)

        # 7. Approvals Queue Table
        conn.execute("""
            CREATE TABLE IF NOT EXISTS approval_queue (
                approval_id TEXT PRIMARY KEY,
                incident_id TEXT,
                action_type TEXT NOT NULL,
                target TEXT NOT NULL,
                reason TEXT NOT NULL,
                requested_by TEXT NOT NULL,
                status TEXT NOT NULL,
                risk_score INTEGER NOT NULL,
                decided_by TEXT,
                decided_at TEXT,
                comments TEXT,
                created_at TEXT NOT NULL
            );
        """)

        # 8. System State & Kill Switch
        conn.execute("""
            CREATE TABLE IF NOT EXISTS system_config (
                key TEXT PRIMARY KEY,
                value TEXT NOT NULL,
                updated_at TEXT NOT NULL
            );
        """)

        # 9. Banned Threat Sources & Attackers Table
        conn.execute("""
            CREATE TABLE IF NOT EXISTS banned_threat_sources (
                ban_id TEXT PRIMARY KEY,
                source_type TEXT NOT NULL,
                source_value TEXT NOT NULL,
                reason TEXT NOT NULL,
                associated_pid INTEGER,
                action_taken TEXT NOT NULL,
                status TEXT NOT NULL DEFAULT 'BANNED',
                banned_at TEXT NOT NULL
            );
        """)


        # Initialize Genesis Audit Block if empty
        cursor = conn.execute("SELECT COUNT(*) as cnt FROM audit_ledger;")
        if cursor.fetchone()["cnt"] == 0:
            genesis_time = datetime.now(timezone.utc).isoformat()
            genesis_hash = "0000000000000000000000000000000000000000000000000000000000000000"
            content = f"0:{genesis_time}:evt_genesis:LEDGER_GENESIS:SYSTEM:INIT:GENESIS_DIGEST:{genesis_hash}"
            block_hash = hashlib.sha256(content.encode("utf-8")).hexdigest()
            conn.execute("""
                INSERT INTO audit_ledger (block_index, timestamp, event_id, action, actor, decision, payload_digest, previous_hash, block_hash)
                VALUES (0, ?, 'evt_genesis', 'LEDGER_GENESIS', 'SYSTEM', 'INIT', 'GENESIS_DIGEST', ?, ?);
            """, (genesis_time, genesis_hash, block_hash))

        # Default system config
        conn.execute("""
            INSERT OR IGNORE INTO system_config (key, value, updated_at)
            VALUES ('global_kill_switch', 'false', ?);
        """, (datetime.now(timezone.utc).isoformat(),))

    conn.close()


init_database()
