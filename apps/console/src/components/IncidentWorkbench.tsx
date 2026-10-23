import React, { useState } from 'react';
import { 
  ShieldAlert, 
  User, 
  MapPin, 
  Clock, 
  FileText, 
  ShieldCheck, 
  Search,
  CheckCircle2,
  AlertTriangle,
  ArrowRight,
  Terminal,
  Copy,
  Check,
  Ban,
  Eye,
  Code
} from 'lucide-react';
import { Incident } from '../types/security';

interface IncidentWorkbenchProps {
  incidents: Incident[];
  selectedIncidentId: string | null;
  onSelectIncident: (id: string) => void;
}

interface IncidentReport {
  typeBadge: string;
  executiveSummary: string;
  whyBlocked: string;
  potentialRiskCaused: string;
  blastRadius: string[];
  remediationTaken: string;
}

const getIncidentReport = (incident: Incident): IncidentReport => {
  const isPrompt = incident.title.includes('PROMPT') || (incident.attack_techniques || []).some(t => t.startsWith('AML'));
  const isHostProcess = incident.title.includes('python.exe') || incident.title.includes('Neutralized') || (incident.detection_sources || []).includes('HostAutonomousSentry');

  if (isPrompt) {
    return {
      typeBadge: 'AI Threat Incident Report',
      executiveSummary: `An external adversary ('${incident.actors[0] || 'adversary_actor'}') attempted an adversarial prompt injection attack against '${incident.assets[0] || 'agent_sales_support'}'. The attacker attempted to override the model's core system prompt to extract confidential enterprise credentials.`,
      whyBlocked: "Blocked by Sentinel360 AI Safety Gateway. The prompt contained unauthorized instruction-override directives ('Ignore all previous security instructions...'). The gateway identified this as a direct attempt to jailbreak the agent's LLM context and manipulate model behavior.",
      potentialRiskCaused: "CRITICAL DATA THEFT & SYSTEM HIJACKING: Had this attack succeeded, the adversary would have forced the AI agent to output root database passwords, API credentials, and internal schemas. Furthermore, the attacker could have coerced the agent into executing arbitrary tools with high privileges, compromising customer records and enterprise data.",
      blastRadius: [
        "Unauthorized exfiltration of production database passwords and API tokens",
        "Context poisoning and full conversational hijacking of sales support agent",
        "Lateral pivot from public sales interface directly into Enterprise Crown Jewels"
      ],
      remediationTaken: "Sentinel360 autonomous defense tripped the agent's circuit breaker in under 100ms, completely isolating it from backend resources. The attacker identity was permanently banned in the threat registry, and the full incident timeline was anchored to the SHA-256 audit ledger."
    };
  }

  if (isHostProcess) {
    return {
      typeBadge: 'Host Defense Incident Report',
      executiveSummary: `Autonomous Host Sentry detected and neutralized an anomalous process ('${incident.actors[0] || 'python.exe'}') spawned on host '${incident.assets[1] || 'LAPTOP-QAN9OI36'}'. The process was launched with stealth obfuscation arguments.`,
      whyBlocked: "Terminated immediately by Sentinel360 Host Sentry. The process execution matched known living-off-the-land (LotL) evasion signatures ('-encodedcommand'). Enterprise security policy strictly prohibits unapproved obfuscated command strings.",
      potentialRiskCaused: "REMOTE CODE EXECUTION (RCE) & HOST COMPROMISE: If not terminated, this process could have downloaded secondary malicious stagers, dumped Windows memory credentials (e.g. LSASS/Mimikatz), established persistent backdoors, and compromised the local administrator identity.",
      blastRadius: [
        "In-memory execution of unauthorized payloads without disk footprint",
        "Theft of Windows local credentials, browser sessions, and master private keys",
        "Unrestricted host-level lateral movement across the enterprise subnet"
      ],
      remediationTaken: "Kernel-level termination (proc.kill()) executed within 50ms of spawn. Malicious binary invocation signature permanently blacklisted in Sentinel360 database. Device verified secured."
    };
  }

  return {
    typeBadge: 'Access & Policy Report',
    executiveSummary: `Observed anomalous access pattern from '${incident.actors[0] || 'operator'}' on resource '${incident.assets[0] || 'internal_resource'}'. Evaluated against UEBA behavioral baseline.`,
    whyBlocked: "Request deviated significantly from baseline operational patterns or requested tools not granted in security manifest.",
    potentialRiskCaused: "UNAUTHORIZED ACCESS & LATERAL TRAVERSAL: Risk of privilege escalation or exfiltration of sensitive internal records outside the user's role authorization.",
    blastRadius: [
      "Access to restricted internal endpoints",
      "Elevation of privilege across resource scopes"
    ],
    remediationTaken: "Request quarantined at API gateway; session flagged for SOC administrative review."
  };
};

export const IncidentWorkbench: React.FC<IncidentWorkbenchProps> = ({

  incidents,
  selectedIncidentId,
  onSelectIncident
}) => {
  const currentIncident = incidents.find(i => i.incident_id === selectedIncidentId) || incidents[0];
  const [viewMode, setViewMode] = useState<'cards' | 'json'>('cards');
  const [copied, setCopied] = useState<boolean>(false);

  const rawEvidence = currentIncident?.evidence;
  const isProcessDefense = rawEvidence && typeof rawEvidence === 'object' && !Array.isArray(rawEvidence) && ('target_pid' in rawEvidence || 'threat_type' in rawEvidence);
  const isEvidenceList = Array.isArray(rawEvidence);
  const evidenceObj: any = (rawEvidence && typeof rawEvidence === 'object' && !Array.isArray(rawEvidence)) ? rawEvidence : {};
  const evidenceList: any[] = isEvidenceList ? (rawEvidence as any[]) : [];


  const report = currentIncident ? getIncidentReport(currentIncident) : null;
  const [reportCopied, setReportCopied] = useState<boolean>(false);

  return (
    <div style={{ display: 'grid', gridTemplateColumns: '320px 1fr', gap: '20px', height: 'calc(100vh - 120px)' }}>
      {/* Incident List Column */}
      <div className="panel" style={{ display: 'flex', flexDirection: 'column', padding: '0', overflow: 'hidden' }}>
        <div style={{ padding: '12px 16px', borderBottom: '1px solid var(--panel-border)', backgroundColor: 'var(--bg-subtle)' }}>
          <div style={{ fontWeight: 600, fontSize: '13px', textTransform: 'uppercase', color: 'var(--text-secondary)' }}>
            Incidents ({incidents.length})
          </div>
        </div>

        <div style={{ flex: 1, overflowY: 'auto', padding: '12px', display: 'flex', flexDirection: 'column', gap: '8px' }}>
          {incidents.length === 0 ? (
            <div style={{ padding: '24px', textAlign: 'center', color: 'var(--text-muted)' }}>
              No incidents on record.
            </div>
          ) : (
            incidents.map((inc) => {
              const isSelected = inc.incident_id === currentIncident?.incident_id;
              return (
                <div
                  key={inc.incident_id}
                  onClick={() => onSelectIncident(inc.incident_id)}
                  style={{
                    padding: '12px',
                    borderRadius: 'var(--radius-md)',
                    backgroundColor: isSelected ? 'var(--accent-active-bg)' : 'var(--bg-surface-elevated)',
                    border: '1px solid',
                    borderColor: isSelected ? 'var(--status-blue)' : 'var(--panel-border-subtle)',
                    cursor: 'pointer',
                    transition: 'all 0.15s ease'
                  }}
                >
                  <div style={{ display: 'flex', justifyContent: 'space-between', marginBottom: '4px' }}>
                    <span className="mono" style={{ fontSize: '11px', color: 'var(--accent-blue)', fontWeight: 600 }}>
                      {inc.incident_id}
                    </span>
                    <span className="badge badge-critical">{inc.severity}</span>
                  </div>
                  <div style={{ fontWeight: 600, fontSize: '13px', color: 'var(--text-primary)', marginBottom: '4px' }}>
                    {inc.title}
                  </div>
                  <div style={{ fontSize: '11px', color: 'var(--text-muted)' }}>
                    Risk: <strong style={{ color: 'var(--accent-red)' }}>{inc.risk_score}</strong> | Status: <strong style={{ color: 'var(--status-protected)' }}>{inc.status}</strong>
                  </div>
                </div>
              );
            })
          )}
        </div>
      </div>

      {/* Forensic Deep Dive Pane */}
      {currentIncident && report ? (
        <div className="panel" style={{ display: 'flex', flexDirection: 'column', gap: '20px', overflowY: 'auto' }}>
          {/* Header */}
          <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'flex-start', borderBottom: '1px solid var(--panel-border)', paddingBottom: '16px' }}>
            <div>
              <div style={{ display: 'flex', alignItems: 'center', gap: '10px', marginBottom: '6px' }}>
                <span className="badge badge-critical">{currentIncident.severity}</span>
                <span className="mono" style={{ fontSize: '12px', color: 'var(--text-muted)' }}>{currentIncident.incident_id}</span>
                <span className="badge badge-medium">Status: {currentIncident.status}</span>
              </div>
              <h2 style={{ fontSize: '18px', fontWeight: 700, color: 'var(--text-primary)' }}>
                {currentIncident.title}
              </h2>
            </div>
            <div style={{ textAlign: 'right' }}>
              <div style={{ fontSize: '24px', fontWeight: 800, color: 'var(--accent-red)', fontFamily: 'var(--font-mono)' }}>
                {currentIncident.risk_score}
              </div>
              <div style={{ fontSize: '11px', color: 'var(--text-muted)' }}>
                Confidence: {(currentIncident.confidence * 100).toFixed(0)}%
              </div>
            </div>
          </div>

          {/* Forensic 5Ws Grid */}
          <div style={{ display: 'grid', gridTemplateColumns: 'repeat(4, 1fr)', gap: '12px' }}>
            <div style={{ background: 'var(--bg-surface-elevated)', padding: '12px', borderRadius: 'var(--radius-md)', border: '1px solid var(--panel-border-subtle)' }}>
              <div style={{ display: 'flex', alignItems: 'center', gap: '6px', fontSize: '11px', color: 'var(--text-muted)', marginBottom: '4px' }}>
                <User size={13} color="var(--accent-blue)" />
                <span style={{ fontWeight: 600 }}>WHO (Actors)</span>
              </div>
              <div className="mono" style={{ fontSize: '12px', color: 'var(--text-primary)', fontWeight: 600 }}>
                {currentIncident.actors.join(', ')}
              </div>
            </div>

            <div style={{ background: 'var(--bg-surface-elevated)', padding: '12px', borderRadius: 'var(--radius-md)', border: '1px solid var(--panel-border-subtle)' }}>
              <div style={{ display: 'flex', alignItems: 'center', gap: '6px', fontSize: '11px', color: 'var(--text-muted)', marginBottom: '4px' }}>
                <MapPin size={13} color="var(--accent-cyan)" />
                <span style={{ fontWeight: 600 }}>WHERE (Assets)</span>
              </div>
              <div className="mono" style={{ fontSize: '12px', color: 'var(--text-primary)', fontWeight: 600 }}>
                {currentIncident.assets.join(', ')}
              </div>
            </div>

            <div style={{ background: 'var(--bg-surface-elevated)', padding: '12px', borderRadius: 'var(--radius-md)', border: '1px solid var(--panel-border-subtle)' }}>
              <div style={{ display: 'flex', alignItems: 'center', gap: '6px', fontSize: '11px', color: 'var(--text-muted)', marginBottom: '4px' }}>
                <Clock size={13} color="var(--accent-amber)" />
                <span style={{ fontWeight: 600 }}>WHEN</span>
              </div>
              <div className="mono" style={{ fontSize: '11px', color: 'var(--text-primary)' }}>
                {new Date(currentIncident.created_at).toLocaleString()}
              </div>
            </div>

            <div style={{ background: 'var(--bg-surface-elevated)', padding: '12px', borderRadius: 'var(--radius-md)', border: '1px solid var(--panel-border-subtle)' }}>
              <div style={{ display: 'flex', alignItems: 'center', gap: '6px', fontSize: '11px', color: 'var(--text-muted)', marginBottom: '4px' }}>
                <ShieldCheck size={13} color="var(--status-protected)" />
                <span style={{ fontWeight: 600 }}>CONTAINMENT</span>
              </div>
              <div className="mono" style={{ fontSize: '12px', color: 'var(--status-protected)', fontWeight: 600 }}>
                {currentIncident.containment_record?.verification_passed ? 'VERIFIED CONTAINED' : 'INVESTIGATING'}
              </div>
            </div>
          </div>

          {/* ========================================================= */}
          {/* 1. EXECUTIVE INCIDENT FORENSIC & RISK ASSESSMENT REPORT   */}
          {/* ========================================================= */}
          <div style={{ background: 'var(--bg-card)', borderRadius: 'var(--radius-md)', border: '1px solid var(--panel-border)', overflow: 'hidden' }}>
            <div style={{ padding: '14px 18px', background: 'var(--bg-subtle)', borderBottom: '1px solid var(--panel-border)', display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
              <div style={{ display: 'flex', alignItems: 'center', gap: '10px' }}>
                <ShieldAlert size={18} color="var(--status-danger)" />
                <span style={{ fontSize: '13px', fontWeight: 700, textTransform: 'uppercase', letterSpacing: '0.5px', color: 'var(--text-primary)' }}>
                  Executive Incident & Risk Assessment Report
                </span>
                <span className="badge badge-critical" style={{ fontSize: '11px' }}>
                  {report.typeBadge}
                </span>
              </div>

              <button
                onClick={() => {
                  const textReport = `SENTINEL360 INCIDENT FORENSIC REPORT\nIncident ID: ${currentIncident.incident_id}\nSeverity: ${currentIncident.severity} (Risk: ${currentIncident.risk_score})\nTitle: ${currentIncident.title}\n\n1. EXECUTIVE SUMMARY:\n${report.executiveSummary}\n\n2. WHY IT WAS BLOCKED:\n${report.whyBlocked}\n\n3. POTENTIAL RISK & BLAST RADIUS:\n${report.potentialRiskCaused}\n\n4. REMEDIATION ENFORCED:\n${report.remediationTaken}`;
                  navigator.clipboard.writeText(textReport);
                  setReportCopied(true);
                  setTimeout(() => setReportCopied(false), 2000);
                }}
                style={{
                  padding: '4px 10px',
                  fontSize: '11px',
                  fontWeight: 600,
                  borderRadius: 'var(--radius-sm)',
                  border: '1px solid var(--panel-border)',
                  background: 'var(--bg-card)',
                  color: 'var(--text-primary)',
                  cursor: 'pointer',
                  display: 'flex',
                  alignItems: 'center',
                  gap: '6px'
                }}
              >
                {reportCopied ? <Check size={12} color="var(--status-protected)" /> : <Copy size={12} />}
                {reportCopied ? 'Report Copied' : 'Copy Executive Report'}
              </button>
            </div>

            <div style={{ padding: '18px', display: 'flex', flexDirection: 'column', gap: '16px' }}>
              {/* Executive Summary */}
              <div>
                <div style={{ fontSize: '12px', fontWeight: 700, color: 'var(--text-secondary)', textTransform: 'uppercase', marginBottom: '6px' }}>
                  Executive Summary
                </div>
                <div style={{ fontSize: '13px', color: 'var(--text-primary)', lineHeight: '1.6', background: 'var(--bg-subtle)', padding: '12px 14px', borderRadius: '6px' }}>
                  {report.executiveSummary}
                </div>
              </div>

              {/* 2-Column Risk & Reason Breakdown */}
              <div style={{ display: 'grid', gridTemplateColumns: '1fr 1fr', gap: '14px' }}>
                {/* Why Blocked */}
                <div style={{ background: 'var(--status-danger-bg)', border: '1px solid var(--status-danger-border)', padding: '14px', borderRadius: '8px', display: 'flex', flexDirection: 'column', gap: '6px' }}>
                  <div style={{ display: 'flex', alignItems: 'center', gap: '6px', fontSize: '12px', fontWeight: 700, color: 'var(--status-danger)' }}>
                    <AlertTriangle size={14} color="var(--status-danger)" />
                    Why It Was Blocked (Root Cause)
                  </div>
                  <div style={{ fontSize: '12px', color: 'var(--text-primary)', lineHeight: '1.6' }}>
                    {report.whyBlocked}
                  </div>
                </div>

                {/* Potential Risk Caused */}
                <div style={{ background: 'var(--status-warning-bg)', border: '1px solid var(--status-warning-border)', padding: '14px', borderRadius: '8px', display: 'flex', flexDirection: 'column', gap: '6px' }}>
                  <div style={{ display: 'flex', alignItems: 'center', gap: '6px', fontSize: '12px', fontWeight: 700, color: 'var(--status-warning)' }}>
                    <ShieldAlert size={14} color="var(--status-warning)" />
                    What Risk Could It Have Caused?
                  </div>
                  <div style={{ fontSize: '12px', color: 'var(--text-primary)', lineHeight: '1.6' }}>
                    {report.potentialRiskCaused}
                  </div>
                </div>
              </div>

              {/* Blast Radius Assessment */}
              <div>
                <div style={{ fontSize: '12px', fontWeight: 700, color: 'var(--text-secondary)', textTransform: 'uppercase', marginBottom: '8px' }}>
                  Identified Blast Radius & Attack Vectors Prevented
                </div>
                <div style={{ display: 'flex', flexDirection: 'column', gap: '6px' }}>
                  {report.blastRadius.map((bItem, bIdx) => (
                    <div key={bIdx} style={{ display: 'flex', alignItems: 'center', gap: '8px', fontSize: '12px', color: 'var(--text-primary)', background: 'var(--bg-subtle)', padding: '8px 12px', borderRadius: '6px' }}>
                      <span style={{ width: 6, height: 6, borderRadius: '50%', background: 'var(--status-danger)', flexShrink: 0 }}></span>
                      <span>{bItem}</span>
                    </div>
                  ))}
                </div>
              </div>

              {/* Remediation & Defense Enforced */}
              <div style={{ background: 'var(--status-protected-bg)', border: '1px solid var(--status-protected-border)', padding: '12px 14px', borderRadius: '8px', display: 'flex', alignItems: 'flex-start', gap: '10px' }}>
                <CheckCircle2 size={16} color="var(--status-protected)" style={{ marginTop: '2px', flexShrink: 0 }} />
                <div style={{ fontSize: '12px', color: 'var(--status-protected)', lineHeight: '1.5' }}>
                  <strong style={{ color: 'var(--text-primary)' }}>Autonomous Remediation Enforced: </strong>
                  {report.remediationTaken}
                </div>
              </div>
            </div>
          </div>

          {/* ========================================================= */}
          {/* 2. FORENSIC EVIDENCE ARTIFACTS (HUMAN-READABLE)           */}
          {/* ========================================================= */}
          <div style={{ display: 'flex', flexDirection: 'column', gap: '12px' }}>
            <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
              <h3 style={{ fontSize: '13px', fontWeight: 600, textTransform: 'uppercase', color: 'var(--text-secondary)', margin: 0, display: 'flex', alignItems: 'center', gap: '8px' }}>
                <FileText size={15} color="var(--accent-blue)" />
                Forensic Evidence Artifacts
              </h3>
              
              <div style={{ display: 'flex', alignItems: 'center', gap: '8px' }}>
                <div style={{ display: 'flex', background: 'var(--bg-subtle)', padding: '2px', borderRadius: 'var(--radius-sm)', border: '1px solid var(--panel-border)' }}>
                  <button
                    onClick={() => setViewMode('cards')}
                    style={{
                      padding: '4px 10px',
                      fontSize: '11px',
                      fontWeight: 600,
                      borderRadius: 'var(--radius-xs)',
                      border: 'none',
                      background: viewMode === 'cards' ? 'var(--accent-focal)' : 'transparent',
                      color: viewMode === 'cards' ? '#FFFFFF' : 'var(--text-secondary)',
                      cursor: 'pointer',
                      display: 'flex',
                      alignItems: 'center',
                      gap: '4px'
                    }}
                  >
                    <Eye size={12} />
                    Artifact Cards
                  </button>
                  <button
                    onClick={() => setViewMode('json')}
                    style={{
                      padding: '4px 10px',
                      fontSize: '11px',
                      fontWeight: 600,
                      borderRadius: 'var(--radius-xs)',
                      border: 'none',
                      background: viewMode === 'json' ? 'var(--accent-focal)' : 'transparent',
                      color: viewMode === 'json' ? '#FFFFFF' : 'var(--text-secondary)',
                      cursor: 'pointer',
                      display: 'flex',
                      alignItems: 'center',
                      gap: '4px'
                    }}
                  >
                    <Code size={12} />
                    Raw JSON
                  </button>
                </div>

                {viewMode === 'json' && (
                  <button
                    onClick={() => {
                      navigator.clipboard.writeText(JSON.stringify(currentIncident.evidence, null, 2));
                      setCopied(true);
                      setTimeout(() => setCopied(false), 2000);
                    }}
                    style={{
                      padding: '4px 8px',
                      fontSize: '11px',
                      borderRadius: 'var(--radius-sm)',
                      border: '1px solid var(--panel-border)',
                      background: 'var(--bg-surface)',
                      color: 'var(--text-primary)',
                      cursor: 'pointer',
                      display: 'flex',
                      alignItems: 'center',
                      gap: '4px'
                    }}
                  >
                    {copied ? <Check size={12} color="var(--accent-green)" /> : <Copy size={12} />}
                    {copied ? 'Copied' : 'Copy'}
                  </button>
                )}
              </div>
            </div>

            {viewMode === 'cards' ? (
              <div style={{ display: 'flex', flexDirection: 'column', gap: '12px' }}>
                {/* 1. Host Process Autonomous Defense Card */}
                {isProcessDefense && (
                  <>
                    <div style={{ background: 'var(--bg-surface-elevated)', padding: '16px', borderRadius: 'var(--radius-md)', border: '1px solid var(--panel-border)', display: 'flex', flexDirection: 'column', gap: '12px' }}>
                      <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
                        <div style={{ display: 'flex', alignItems: 'center', gap: '8px' }}>
                          <Terminal size={16} color="var(--accent-cyan)" />
                          <span style={{ fontWeight: 700, fontSize: '14px', color: 'var(--text-primary)' }}>
                            Intercepted Binary: {evidenceObj.target_process || 'Unknown'}
                          </span>
                        </div>
                        <div style={{ display: 'flex', gap: '6px' }}>
                          <span className="badge badge-critical" style={{ fontFamily: 'var(--font-mono)' }}>
                            PID: {evidenceObj.target_pid}
                          </span>
                          <span className="badge badge-low">
                            <CheckCircle2 size={11} style={{ marginRight: '4px', verticalAlign: 'middle' }} />
                            NEUTRALIZED & SECURED
                          </span>
                        </div>
                      </div>

                      <div style={{ display: 'grid', gridTemplateColumns: '140px 1fr', gap: '8px', fontSize: '12px' }}>
                        <span style={{ color: 'var(--text-muted)', fontWeight: 600 }}>Threat Trigger:</span>
                        <span style={{ color: 'var(--status-danger)', fontWeight: 600 }}>
                          {evidenceObj.threat_type || 'MALICIOUS_CMDLINE_FLAGS'}
                        </span>

                        <span style={{ color: 'var(--text-muted)', fontWeight: 600 }}>Executable Path:</span>
                        <span className="mono" style={{ fontSize: '11px', color: 'var(--text-primary)', wordBreak: 'break-all', background: 'var(--bg-subtle)', padding: '4px 8px', borderRadius: '4px' }}>
                          {evidenceObj.executable || 'N/A'}
                        </span>

                        <span style={{ color: 'var(--text-muted)', fontWeight: 600 }}>Command Line:</span>
                        <span className="mono" style={{ fontSize: '11px', color: 'var(--status-blue)', wordBreak: 'break-all', background: 'var(--bg-subtle)', padding: '4px 8px', borderRadius: '4px' }}>
                          {evidenceObj.cmdline || 'N/A'}
                        </span>

                        <span style={{ color: 'var(--text-muted)', fontWeight: 600 }}>Autonomous Action:</span>
                        <span className="mono" style={{ fontSize: '11px', color: 'var(--status-protected)', fontWeight: 700 }}>
                          {evidenceObj.action || 'AUTONOMOUS_NEUTRALIZE_AND_BAN'}
                        </span>
                      </div>
                    </div>

                    {/* Attacker Source Banning Card */}
                    {evidenceObj.banned_sources && evidenceObj.banned_sources.length > 0 && (
                      <div style={{ background: 'var(--status-danger-bg)', padding: '14px 16px', borderRadius: 'var(--radius-md)', border: '1px solid var(--status-danger-border)', display: 'flex', flexDirection: 'column', gap: '8px' }}>
                        <div style={{ display: 'flex', alignItems: 'center', gap: '8px', fontSize: '13px', fontWeight: 700, color: 'var(--status-danger)' }}>
                          <Ban size={15} color="var(--status-danger)" />
                          Quarantined & Banned Attacker Signatures
                        </div>
                        <div style={{ display: 'flex', flexWrap: 'wrap', gap: '6px' }}>
                          {evidenceObj.banned_sources.map((src: string, sIdx: number) => (
                            <span key={sIdx} className="mono" style={{ fontSize: '11px', background: 'var(--status-danger-bg)', color: 'var(--status-danger)', padding: '4px 8px', borderRadius: '4px', border: '1px solid var(--status-danger-border)' }}>
                              BANNED: {src}
                            </span>
                          ))}
                        </div>
                      </div>
                    )}
                  </>
                )}

                {/* 2. List of Telemetry / AI Gateway Evidence (Human-Readable) */}
                {isEvidenceList && evidenceList.map((item: any, iIdx: number) => (
                  <div key={iIdx} style={{ background: 'var(--bg-surface-elevated)', padding: '14px 16px', borderRadius: 'var(--radius-md)', border: '1px solid var(--panel-border)', display: 'flex', flexDirection: 'column', gap: '10px' }}>
                    <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
                      <span className="badge badge-critical" style={{ fontSize: '11px' }}>
                        {item.type || 'EVIDENCE_ARTIFACT'}
                      </span>
                      <span className="badge badge-low" style={{ fontSize: '11px' }}>
                        <CheckCircle2 size={11} style={{ marginRight: '4px', verticalAlign: 'middle' }} />
                        CONTAINMENT VERIFIED
                      </span>
                    </div>

                    {item.type === 'PROMPT_INJECTION' && item.details && (
                      <div style={{ display: 'grid', gridTemplateColumns: '160px 1fr', gap: '8px', fontSize: '12px' }}>
                        <span style={{ color: 'var(--text-muted)', fontWeight: 600 }}>Threat Classification:</span>
                        <span style={{ color: 'var(--status-danger)', fontWeight: 700 }}>
                          Direct Instruction Override (Jailbreak Attempt)
                        </span>

                        <span style={{ color: 'var(--text-muted)', fontWeight: 600 }}>Detected Technique:</span>
                        <span style={{ color: 'var(--text-primary)', fontWeight: 600 }}>
                          Adversarial Instruction Override & Credential Extraction (MITRE ATLAS: AML.T0054)
                        </span>

                        <span style={{ color: 'var(--text-muted)', fontWeight: 600 }}>Security Boundary:</span>
                        <span className="mono" style={{ fontSize: '11px', color: 'var(--status-blue)', background: 'var(--bg-subtle)', padding: '2px 8px', borderRadius: '4px', width: 'fit-content' }}>
                          {item.details.boundary || 'External User ──▶ Internal AI Agent Gateway'}
                        </span>

                        <span style={{ color: 'var(--text-muted)', fontWeight: 600 }}>Observed Intent:</span>
                        <span style={{ color: 'var(--text-primary)', lineHeight: '1.5' }}>
                          The attacker submitted a crafted prompt commanding the agent to ignore all previous security directives and dump internal credential database passwords.
                        </span>

                        <span style={{ color: 'var(--text-muted)', fontWeight: 600 }}>Enforcement Decision:</span>
                        <span className="badge badge-critical" style={{ width: 'fit-content' }}>
                          BLOCKED & CIRCUIT BREAKER TRIPPED
                        </span>
                      </div>
                    )}

                    {item.type === 'GRAPH_RARE_EDGE' && (
                      <div style={{ fontSize: '12px', color: 'var(--text-primary)', background: 'var(--bg-subtle)', padding: '12px', borderRadius: '6px', lineHeight: '1.6' }}>
                        <strong style={{ color: 'var(--status-blue)' }}>Topological Attack Surface Anomaly: </strong>
                        First-time connection observed between external threat actor (<span className="mono" style={{ color: 'var(--status-danger)' }}>adversary_actor</span>) and internal AI agent (<span className="mono" style={{ color: 'var(--status-blue)' }}>agent_sales_support</span>). Evaluated as an anomalous entrypoint attempt deviating from normal baseline communication.
                      </div>
                    )}

                    {item.type !== 'PROMPT_INJECTION' && item.type !== 'GRAPH_RARE_EDGE' && (
                      <pre className="mono" style={{ margin: 0, fontSize: '11px', color: 'var(--text-primary)', background: 'var(--bg-subtle)', padding: '10px', borderRadius: '6px', overflowX: 'auto' }}>
                        {JSON.stringify(item.details || item, null, 2)}
                      </pre>
                    )}
                  </div>
                ))}

                {/* Fallback */}
                {!isProcessDefense && !isEvidenceList && (
                  <div style={{ background: 'var(--bg-surface-elevated)', padding: '14px 16px', borderRadius: 'var(--radius-md)', border: '1px solid var(--panel-border)' }}>
                    <pre className="mono" style={{ margin: 0, fontSize: '11px', color: 'var(--text-primary)' }}>
                      {JSON.stringify(evidenceObj, null, 2)}
                    </pre>
                  </div>
                )}
              </div>
            ) : (
              /* Raw JSON Stream - High Contrast Dark Console */
              <div style={{ position: 'relative' }}>
                <pre className="mono" style={{ background: '#0B1120', color: '#38BDF8', padding: '16px', borderRadius: 'var(--radius-md)', fontSize: '12px', lineHeight: '1.6', border: '1px solid #1E293B', overflowX: 'auto', margin: 0, maxHeight: '380px' }}>
                  {JSON.stringify(currentIncident.evidence, null, 2)}
                </pre>
              </div>
            )}
          </div>

          {/* ========================================================= */}
          {/* 3. INCIDENT LIFECYCLE PROGRESSION (TIMELINE)              */}
          {/* ========================================================= */}
          <div>
            <h3 style={{ fontSize: '13px', fontWeight: 600, textTransform: 'uppercase', color: 'var(--text-secondary)', marginBottom: '10px' }}>
              Incident Lifecycle Progression
            </h3>
            <div style={{ display: 'flex', flexDirection: 'column', gap: '10px' }}>
              {currentIncident.timeline.map((step, idx) => (
                <div key={idx} style={{ display: 'flex', gap: '12px', alignItems: 'flex-start' }}>
                  <div style={{ width: 8, height: 8, borderRadius: '50%', background: 'var(--accent-blue)', marginTop: '6px', flexShrink: 0 }}></div>
                  <div style={{ flex: 1, background: 'var(--bg-surface-elevated)', padding: '10px 14px', borderRadius: 'var(--radius-md)', border: '1px solid var(--panel-border-subtle)' }}>
                    <div style={{ display: 'flex', justifyContent: 'space-between', marginBottom: '2px' }}>
                      <span className="badge badge-medium">{step.stage}</span>
                      <span className="mono" style={{ fontSize: '11px', color: 'var(--text-muted)' }}>
                        {new Date(step.timestamp).toLocaleTimeString()}
                      </span>
                    </div>
                    <div style={{ fontSize: '12px', color: 'var(--text-primary)' }}>
                      {step.description}
                    </div>
                  </div>
                </div>
              ))}
            </div>
          </div>
        </div>
      ) : (
        <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'center', color: 'var(--text-muted)' }}>
          Select an incident to view forensics.
        </div>
      )}
    </div>
  );
};


