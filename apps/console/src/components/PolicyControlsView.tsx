import React, { useEffect, useState } from 'react';
import { Sliders, Lock, Unlock, CheckCircle, XCircle, AlertTriangle, ShieldCheck } from 'lucide-react';
import { PendingApproval } from '../types/security';

interface PolicyControlsViewProps {
  killSwitchActive: boolean;
  onToggleKillSwitch: (active: boolean) => void;
}

export const PolicyControlsView: React.FC<PolicyControlsViewProps> = ({
  killSwitchActive,
  onToggleKillSwitch
}) => {
  const [approvals, setApprovals] = useState<PendingApproval[]>([]);
  const [operatorReason, setOperatorReason] = useState('Emergency test / review');

  const fetchApprovals = () => {
    fetch('http://127.0.0.1:8000/api/v1/approvals')
      .then(r => r.json())
      .then(d => setApprovals(d.approvals || []))
      .catch(err => console.error('Failed to load approvals:', err));
  };

  useEffect(() => {
    fetchApprovals();
  }, []);

  const handleDecision = async (approvalId: string, decision: 'APPROVED' | 'REJECTED') => {
    try {
      await fetch(`http://127.0.0.1:8000/api/v1/approvals/${approvalId}/action`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          decision: decision,
          analyst_id: 'soc_analyst_current',
          comments: `Manual decision: ${decision} from SOC console`
        })
      });
      fetchApprovals();
    } catch (err) {
      console.error('Failed to submit approval:', err);
    }
  };

  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: '20px' }}>
      {/* Kill Switch Big Banner Control */}
      <div className="panel" style={{
        border: killSwitchActive ? '2px solid var(--accent-red)' : '1px solid var(--panel-border)',
        background: killSwitchActive ? 'rgba(239, 68, 68, 0.08)' : 'var(--panel-bg)'
      }}>
        <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', flexWrap: 'wrap', gap: '16px' }}>
          <div>
            <div style={{ display: 'flex', alignItems: 'center', gap: '10px', marginBottom: '6px' }}>
              {killSwitchActive ? (
                <Lock size={20} color="var(--accent-red)" />
              ) : (
                <Unlock size={20} color="var(--accent-green)" />
              )}
              <h3 style={{ fontSize: '16px', fontWeight: 700, color: 'var(--text-primary)' }}>
                Global Autonomous-Response Kill Switch
              </h3>
            </div>
            <div style={{ fontSize: '12px', color: 'var(--text-secondary)' }}>
              Immediately halts all AI and automated containment actions across all tenants. Detection, logging, alerting, and human-gated approvals continue normally.
            </div>
          </div>

          <div style={{ display: 'flex', alignItems: 'center', gap: '12px' }}>
            <span className={`badge ${killSwitchActive ? 'badge-critical' : 'badge-low'}`} style={{ fontSize: '12px', padding: '4px 10px' }}>
              {killSwitchActive ? '● KILL SWITCH ACTIVE (LOCKED)' : '● ARMED (AUTOMATION ENABLED)'}
            </span>
            <button
              onClick={() => onToggleKillSwitch(!killSwitchActive)}
              className={`btn ${killSwitchActive ? 'btn-success' : 'btn-danger'}`}
              style={{ padding: '8px 16px', fontWeight: 600 }}
            >
              {killSwitchActive ? (
                <>
                  <Unlock size={14} />
                  <span>Resume Automation</span>
                </>
              ) : (
                <>
                  <Lock size={14} />
                  <span>Trip Global Kill Switch</span>
                </>
              )}
            </button>
          </div>
        </div>
      </div>

      {/* Human Approval Queue */}
      <div className="panel">
        <div className="panel-header">
          <div className="panel-title">
            <ShieldCheck size={16} color="var(--accent-amber)" />
            <span>Human-In-The-Loop Approval Queue ({approvals.length})</span>
          </div>
          <span style={{ fontSize: '11px', color: 'var(--text-muted)', fontFamily: 'var(--font-mono)' }}>
            HIGH-IMPACT DUAL CONTROL
          </span>
        </div>
        <div style={{ fontSize: '12px', color: 'var(--text-secondary)', marginBottom: '14px' }}>
          High-impact remediations (account deletion, permanent credential revocation, production database shutdowns) strictly require authorized SOC analyst review and cannot be executed automatically.
        </div>

        <div style={{ display: 'flex', flexDirection: 'column', gap: '10px' }}>
          {approvals.length === 0 ? (
            <div style={{ padding: '24px', textAlign: 'center', color: 'var(--text-muted)' }}>
              Queue empty. Zero containment actions awaiting human approval.
            </div>
          ) : (
            approvals.map((appr) => (
              <div
                key={appr.approval_id}
                style={{
                  backgroundColor: 'var(--bg-surface-elevated)',
                  border: '1px solid var(--panel-border)',
                  borderRadius: 'var(--radius-md)',
                  padding: '14px'
                }}
              >
                <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: '8px' }}>
                  <div style={{ display: 'flex', alignItems: 'center', gap: '8px' }}>
                    <span className="badge badge-critical">{appr.action_type}</span>
                    <span className="mono" style={{ fontSize: '12px', color: 'var(--text-muted)' }}>{appr.approval_id}</span>
                  </div>
                  <span className="mono" style={{ fontSize: '11px', color: 'var(--accent-amber)' }}>
                    Risk Score: {appr.risk_score} (CRITICAL)
                  </span>
                </div>

                <div style={{ fontSize: '13px', color: 'var(--text-primary)', marginBottom: '8px' }}>
                  Target: <strong className="mono">{appr.target}</strong> — {appr.reason}
                </div>

                <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', borderTop: '1px solid var(--panel-border-subtle)', paddingTop: '10px' }}>
                  <div style={{ fontSize: '11px', color: 'var(--text-muted)' }}>
                    Requested by: {appr.requested_by} • {new Date(appr.created_at).toLocaleTimeString()}
                  </div>
                  <div style={{ display: 'flex', gap: '8px' }}>
                    <button
                      onClick={() => handleDecision(appr.approval_id, 'REJECTED')}
                      className="btn btn-outline-danger"
                    >
                      <XCircle size={13} />
                      <span>Reject & Cancel</span>
                    </button>
                    <button
                      onClick={() => handleDecision(appr.approval_id, 'APPROVED')}
                      className="btn btn-danger"
                    >
                      <CheckCircle size={13} />
                      <span>Authorize Containment</span>
                    </button>
                  </div>
                </div>
              </div>
            ))
          )}
        </div>
      </div>
    </div>
  );
};
