export type Severity = 'LOW' | 'MEDIUM' | 'HIGH' | 'CRITICAL';
export type ServiceHealthState = 'STARTING' | 'PROTECTED' | 'MONITORING' | 'DEGRADED' | 'ATTENTION_REQUIRED' | 'CRITICAL' | 'STOPPED' | 'OFFLINE';

export interface Alert {
  alert_id?: string;
  incident_id: string;
  event_ids: string[];
  severity: Severity;
  risk_score: number;
  confidence: number;
  title: string;
  human_message: string;
  evidence: any[];
  attack_techniques: string[];
  recommended_action: string;
  response_state: string;
  requires_attention: boolean;
  timestamp: string;
  audit_block_hash?: string;
}

export interface Incident {
  incident_id: string;
  title: string;
  severity: Severity;
  risk_score: number;
  confidence: number;
  status: 'INVESTIGATING' | 'CONTAINING' | 'CONTAINED' | 'CLOSED';
  actors: string[];
  assets: string[];
  detection_sources: string[];
  attack_techniques: string[];
  timeline: {
    timestamp: string;
    stage: string;
    description: string;
  }[];
  evidence: any[];
  policy_decision: any;
  containment_record?: any;
  created_at: string;
}

export interface AuditBlock {
  index: number;
  timestamp: string;
  event_id: string;
  action: string;
  actor: string;
  decision: string;
  payload_digest: string;
  previous_hash: string;
  block_hash: string;
}

export interface DesktopPresentationPacket {
  event_id: string;
  severity: Severity;
  title: string;
  human_message: string;
  recommended_action: string;
  animation_state: 'IDLE' | 'ANALYZING' | 'NOTICE' | 'WARNING' | 'DEFEND' | 'SUCCESS' | 'CRITICAL';
  requires_attention: boolean;
  service_health: ServiceHealthState;
  timestamp: string;
}

export interface SecurityEvent {
  event_id: string;
  timestamp: string;
  event_type: string;
  category: string;
  severity: Severity;
  risk_score: number;
  confidence: number;
  source: any;
  actor: string;
  target: string;
  evidence: any;
  detection_reason: string;
  policy_decision: string;
  response_action: string;
  response_state: string;
  containment_result?: any;
  verification_result: string;
  correlation_id: string;
}

export interface SystemHealth {
  service_health: ServiceHealthState;
  subsystems?: Record<string, { status: string; details: string }>;
  kill_switch_active: boolean;
  active_incidents_count?: number;
  host_telemetry?: any;
  metrics?: any;
  timestamp: string;
}

export interface PendingApproval {
  approval_id: string;
  incident_id: string;
  action_type: string;
  target: string;
  reason: string;
  requested_by: string;
  status: 'PENDING' | 'APPROVED' | 'REJECTED';
  risk_score: number;
  created_at: string;
}

export interface ThreatIOC {
  ioc_type: string;
  value: string;
  threat_actor?: string;
  malware_family?: string;
  confidence: number;
  source: string;
  attack_techniques: string[];
  description: string;
}
