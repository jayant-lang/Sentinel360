import React from 'react';
import { Shield, Layers, ExternalLink } from 'lucide-react';

export const MitreAttackMatrix: React.FC = () => {
  const tactics = [
    {
      name: 'Initial Access',
      techniques: [
        { id: 'T1078.004', name: 'Cloud Accounts', active: true, hits: 8 },
        { id: 'T1190', name: 'Exploit Public App', active: false, hits: 0 }
      ]
    },
    {
      name: 'Execution',
      techniques: [
        { id: 'T1059.001', name: 'PowerShell Execution', active: true, hits: 5 },
        { id: 'T1059.003', name: 'Unix Shell', active: false, hits: 0 }
      ]
    },
    {
      name: 'Privilege Escalation',
      techniques: [
        { id: 'T1068', name: 'Exploitation for Priv Escalation', active: true, hits: 4 },
        { id: 'T1078', name: 'Valid Accounts', active: true, hits: 12 }
      ]
    },
    {
      name: 'Credential Access',
      techniques: [
        { id: 'T1555.003', name: 'Credentials from Files', active: true, hits: 3 },
        { id: 'T1110.001', name: 'Password Guessing', active: false, hits: 0 }
      ]
    },
    {
      name: 'Discovery',
      techniques: [
        { id: 'T1087.004', name: 'Account Discovery: Cloud', active: true, hits: 7 },
        { id: 'T1595.002', name: 'Vulnerability Scanning', active: true, hits: 9 }
      ]
    },
    {
      name: 'Exfiltration',
      techniques: [
        { id: 'T1567.002', name: 'Exfil to Cloud Storage', active: true, hits: 6 },
        { id: 'T1048', name: 'Exfil Over Alt Protocol', active: false, hits: 0 }
      ]
    },
    {
      name: 'AI Agent Threats (ATLAS)',
      techniques: [
        { id: 'AML.T0054', name: 'Direct Prompt Injection', active: true, hits: 14 },
        { id: 'AML.T0051', name: 'LLM Directive Override', active: true, hits: 11 },
        { id: 'AML.T0043', name: 'Tool Capability Escalation', active: true, hits: 5 },
        { id: 'AML.T0024', name: 'Canary / Prompt Extraction', active: true, hits: 2 }
      ]
    }
  ];

  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: '20px' }}>
      <div className="panel">
        <div className="panel-header">
          <div className="panel-title">
            <Shield size={16} color="var(--accent-blue)" />
            <span>MITRE ATT&CK & ATLAS Enterprise Defense Matrix</span>
          </div>
          <span style={{ fontSize: '11px', color: 'var(--text-muted)', fontFamily: 'var(--font-mono)' }}>
            v14.1 & ATLAS v2.0
          </span>
        </div>
        <div style={{ fontSize: '12px', color: 'var(--text-secondary)' }}>
          Continuous mapping of incoming telemetry, behavioral anomalies, and prompt injection attempts against MITRE ATT&CK enterprise tactics and MITRE ATLAS AI attack techniques.
        </div>
      </div>

      <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(220px, 1fr))', gap: '16px' }}>
        {tactics.map((tactic, idx) => (
          <div key={idx} className="panel" style={{ display: 'flex', flexDirection: 'column', gap: '10px' }}>
            <div style={{ fontSize: '12px', fontWeight: 600, color: 'var(--text-primary)', borderBottom: '1px solid var(--panel-border-subtle)', paddingBottom: '6px' }}>
              {tactic.name}
            </div>

            <div style={{ display: 'flex', flexDirection: 'column', gap: '8px' }}>
              {tactic.techniques.map((tech) => (
                <div
                  key={tech.id}
                  style={{
                    backgroundColor: tech.active ? 'var(--bg-surface-elevated)' : 'var(--bg-subtle)',
                    border: '1px solid',
                    borderColor: tech.active ? (tech.id.startsWith('AML') ? 'var(--accent-purple)' : 'var(--accent-red)') : 'var(--panel-border-subtle)',
                    borderRadius: 'var(--radius-sm)',
                    padding: '8px 10px'
                  }}
                >
                  <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: '2px' }}>
                    <span className="mono" style={{ fontSize: '11px', color: tech.active ? 'var(--text-primary)' : 'var(--text-muted)', fontWeight: 600 }}>
                      {tech.id}
                    </span>
                    {tech.active && (
                      <span className="badge badge-critical" style={{ fontSize: '10px', padding: '1px 5px' }}>
                        {tech.hits} hits
                      </span>
                    )}
                  </div>
                  <div style={{ fontSize: '11px', color: tech.active ? 'var(--text-secondary)' : 'var(--text-muted)' }}>
                    {tech.name}
                  </div>
                </div>
              ))}
            </div>
          </div>
        ))}
      </div>
    </div>
  );
};
