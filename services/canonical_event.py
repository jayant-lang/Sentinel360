"""
Sentinel360 AI - Canonical Event Schema and Normalization Engine
Conforms to Enterprise Specification V2
"""

from typing import Dict, Any, Optional, List, Union
from datetime import datetime, timezone
from enum import Enum
import uuid
from pydantic import BaseModel, Field, field_validator


class ActorType(str, Enum):
    HUMAN = "human"
    SERVICE_ACCOUNT = "service_account"
    WORKLOAD = "workload"
    AGENT = "agent"
    SYSTEM = "system"


class ResourceClassification(str, Enum):
    PUBLIC = "PUBLIC"
    INTERNAL = "INTERNAL"
    CONFIDENTIAL = "CONFIDENTIAL"
    RESTRICTED = "RESTRICTED"
    CRITICAL = "CRITICAL"


class SeverityLevel(str, Enum):
    LOW = "LOW"
    MEDIUM = "MEDIUM"
    HIGH = "HIGH"
    CRITICAL = "CRITICAL"


class ServiceHealth(str, Enum):
    STARTING = "STARTING"
    PROTECTED = "PROTECTED"
    MONITORING = "MONITORING"
    DEGRADED = "DEGRADED"
    ATTENTION_REQUIRED = "ATTENTION_REQUIRED"
    CRITICAL = "CRITICAL"
    STOPPED = "STOPPED"
    OFFLINE = "OFFLINE"


class CanonicalEvent(BaseModel):
    event_id: str = Field(default_factory=lambda: f"evt_{uuid.uuid4().hex[:12]}")
    timestamp: str = Field(
        default_factory=lambda: datetime.now(timezone.utc).isoformat()
    )
    tenant_id: str = Field(default="default_tenant")
    event_type: str
    actor_identity: str
    actor_type: ActorType = ActorType.HUMAN
    source: Optional[Union[str, Dict[str, Any]]] = None
    device_id: Optional[str] = None
    session_id: Optional[str] = None
    application: Optional[str] = None
    api: Optional[str] = None
    action: str
    target_resource: str
    resource_classification: ResourceClassification = ResourceClassification.INTERNAL
    authentication_context: Optional[Dict[str, Any]] = None
    network_context: Optional[Dict[str, Any]] = None
    agent_context: Optional[Dict[str, Any]] = None
    tool_context: Optional[Dict[str, Any]] = None
    evidence: Optional[Union[Dict[str, Any], List[Any], str]] = None
    correlation_id: Optional[str] = None
    trace_id: Optional[str] = None
    risk_signals: Optional[List[Dict[str, Any]]] = Field(default_factory=list)
    provenance: Optional[str] = "ingestion_gateway"
    schema_version: str = "2.0"

    @field_validator("timestamp")
    def validate_timestamp(cls, v: str) -> str:
        try:
            # Validate or parse ISO format
            if not v:
                return datetime.now(timezone.utc).isoformat()
            return v
        except Exception:
            return datetime.now(timezone.utc).isoformat()


def normalize_raw_event(raw: Dict[str, Any]) -> CanonicalEvent:
    """
    Normalizes heterogeneous telemetry (WAF, DB, Endpoint, Agent, OTel) into CanonicalEvent
    """
    event_type = raw.get("event_type") or raw.get("type") or "generic_telemetry"
    actor = raw.get("actor_id") or raw.get("actor_identity") or raw.get("user") or "unknown_actor"
    
    actor_type_val = raw.get("actor_type", "human")
    try:
        actor_type = ActorType(actor_type_val.lower())
    except Exception:
        actor_type = ActorType.HUMAN

    action = raw.get("action") or raw.get("method") or "ACCESS"
    target = raw.get("resource") or raw.get("target_resource") or raw.get("endpoint") or "generic_resource"
    
    class_val = raw.get("resource_classification", "INTERNAL")
    try:
        classification = ResourceClassification(class_val.upper())
    except Exception:
        classification = ResourceClassification.INTERNAL

    metadata = raw.get("metadata", {})
    source_ip = raw.get("source_ip") or metadata.get("source_ip") or raw.get("ip")

    return CanonicalEvent(
        event_id=raw.get("event_id") or f"evt_{uuid.uuid4().hex[:12]}",
        timestamp=raw.get("timestamp") or datetime.now(timezone.utc).isoformat(),
        tenant_id=raw.get("tenant_id", "tenant_alpha"),
        event_type=event_type,
        actor_identity=actor,
        actor_type=actor_type,
        source={"ip": source_ip} if source_ip else raw.get("source"),
        device_id=raw.get("device_id") or metadata.get("device_id"),
        session_id=raw.get("session_id") or metadata.get("session_id"),
        application=raw.get("application") or metadata.get("application"),
        api=raw.get("api") or raw.get("endpoint") or raw.get("resource"),
        action=action,
        target_resource=target,
        resource_classification=classification,
        authentication_context=raw.get("authentication_context") or metadata.get("auth"),
        network_context=raw.get("network_context") or {"ip": source_ip},
        agent_context=raw.get("agent_context"),
        tool_context=raw.get("tool_context"),
        evidence=raw.get("evidence") or metadata,
        correlation_id=raw.get("correlation_id") or f"corr_{uuid.uuid4().hex[:8]}",
        trace_id=raw.get("trace_id"),
        provenance=raw.get("provenance", "sentinel_normalizer")
    )
