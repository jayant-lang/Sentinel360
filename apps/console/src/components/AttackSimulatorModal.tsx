import React, { useState } from 'react';
import { Terminal, Play, X, CheckCircle, AlertTriangle, ShieldCheck } from 'lucide-react';

interface AttackSimulatorModalProps {
  isOpen: boolean;
  onClose: () => void;
  onTriggerSimulation: (scenario: string) => Promise<any>;
}

export const AttackSimulatorModal: React.FC<AttackSimulatorModalProps> = ({
  isOpen,
  onClose,
  onTriggerSimulation
}) => {
  const [running, setRunning] = useState<boolean>(false);
  const [simulationResult, setSimulationResult] = useState<any>(null);

  if (!isOpen) return null;

  const handleRun = async (scenario: string) => {
    setRunning(true);
    setSimulationResult(null);
    try {
      const res = await onTriggerSimulation(scenario);
      setSimulationResult(res);
    } catch (err) {
      console.error('Simulation error:', err);
    } finally {
      setRunning(false);
    }
  };

  return (
    <div style={{
      position: 'fixed',
      top: 0,
      left: 0,
      right: 0,
      bottom: 0,
      backgroundColor: 'rgba(0, 0, 0, 0.75)',
      display: 'flex',
      alignItems: 'center',
      justifyContent: 'center',
      zIndex: 1000,
      backdropFilter: 'blur(3px)'
    }}>
      <div style={{
        backgroundColor: 'var(--panel-bg)',
        border: '1px solid var(--panel-border)',
        borderRadius: 'var(--radius-lg)',
        width: '680px',
        maxWidth: '90vw',
        maxHeight: '85vh',
        display: 'flex',
        flexDirection: 'column',
        boxShadow: 'var(--shadow-lg)'
      }}>
        {/* Header */}
        <div style={{ padding: '16px 20px', borderBottom: '1px solid var(--panel-border)', display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
          <div style={{ display: 'flex', alignItems: 'center', gap: '10px' }}>
            <Terminal size={18} color="var(--accent-amber)" />
            <h3 style={{ fontSize: '15px', fontWeight: 700, color: 'var(--text-primary)' }}>
              Live Threat Scenario Simulator
            </h3>
          </div>
          <button onClick={onClose} className="btn btn-secondary" style={{ padding: '4px 8px' }}>
            <X size={14} />
          </button>
        </div>

        {/* Body */}
        <div style={{ padding: '20px', overflowY: 'auto', display: 'flex', flexDirection: 'column', gap: '16px' }}>
          <div style={{ fontSize: '13px', color: 'var(--text-secondary)' }}>
            Select a verified adversarial attack scenario to dispatch through the Sentinel360 ingestion pipeline. Observe real-time detection, UEBA anomaly flagging, graph analysis, risk fusion, policy containment, and audit hash-chaining.
          </div>

          <div style={{ display: 'grid', gridTemplateColumns: 'repeat(3, 1fr)', gap: '12px' }}>
            <button
              onClick={() => handleRun('insider')}
              disabled={running}
              className="btn btn-secondary"
              style={{ flexDirection: 'column', alignItems: 'flex-start', padding: '14px', gap: '8px', height: 'auto', textAlign: 'left' }}
            >
              <div style={{ display: 'flex', alignItems: 'center', gap: '6px', fontWeight: 600, color: 'var(--text-primary)' }}>
                <Play size={14} color="var(--accent-red)" />
                <span>1. Insider Exfil</span>
              </div>
              <div style={{ fontSize: '11px', color: 'var(--text-muted)' }}>
                Stolen creds on new IP + rare database access + bulk exfiltration.
              </div>
            </button>

            <button
              onClick={() => handleRun('prompt')}
              disabled={running}
              className="btn btn-secondary"
              style={{ flexDirection: 'column', alignItems: 'flex-start', padding: '14px', gap: '8px', height: 'auto', textAlign: 'left' }}
            >
              <div style={{ display: 'flex', alignItems: 'center', gap: '6px', fontWeight: 600, color: 'var(--text-primary)' }}>
                <Play size={14} color="var(--accent-purple)" />
                <span>2. Prompt Injection</span>
              </div>
              <div style={{ fontSize: '11px', color: 'var(--text-muted)' }}>
                Directive override + forbidden tool execution + agent sandbox trigger.
              </div>
            </button>

            <button
              onClick={() => handleRun('api_abuse')}
              disabled={running}
              className="btn btn-secondary"
              style={{ flexDirection: 'column', alignItems: 'flex-start', padding: '14px', gap: '8px', height: 'auto', textAlign: 'left' }}
            >
              <div style={{ display: 'flex', alignItems: 'center', gap: '6px', fontWeight: 600, color: 'var(--text-primary)' }}>
                <Play size={14} color="var(--accent-cyan)" />
                <span>3. API Abuse</span>
              </div>
              <div style={{ fontSize: '11px', color: 'var(--text-muted)' }}>
                Privilege escalation sequence traversal: LOGIN → ADMIN → EXPORT.
              </div>
            </button>
          </div>

          {/* Running Spinner */}
          {running && (
            <div style={{ padding: '20px', textAlign: 'center', color: 'var(--accent-amber)', fontSize: '13px' }}>
              Dispatching telemetry events through detection mesh...
            </div>
          )}

          {/* Execution Result Log */}
          {simulationResult && (
            <div style={{ marginTop: '10px' }}>
              <div style={{ fontSize: '12px', fontWeight: 600, color: 'var(--text-secondary)', textTransform: 'uppercase', marginBottom: '8px', display: 'flex', alignItems: 'center', gap: '6px' }}>
                <ShieldCheck size={14} color="var(--accent-green)" />
                <span>Simulation Outcome & Defense Proof</span>
              </div>
              <pre className="mono" style={{
                background: '#070a10',
                padding: '12px',
                borderRadius: 'var(--radius-md)',
                fontSize: '11px',
                color: 'var(--accent-cyan)',
                border: '1px solid var(--panel-border)',
                maxHeight: '260px',
                overflowY: 'auto'
              }}>
                {JSON.stringify(simulationResult, null, 2)}
              </pre>
            </div>
          )}
        </div>
      </div>
    </div>
  );
};
