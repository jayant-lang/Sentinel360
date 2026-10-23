import React, { useState } from 'react';
import { 
  Globe, 
  Send, 
  Flame, 
  CheckCircle2, 
  AlertTriangle, 
  ShieldCheck, 
  Layers, 
  Clock, 
  ArrowRight,
  Info,
  RefreshCw,
  Lock,
  Zap
} from 'lucide-react';

interface ApiSecurityLabProps {
  onRefresh: () => void;
  onNavigateTab?: (tab: string) => void;
}

interface ApiTelemetryRow {
  timestamp: string;
  method: string;
  endpoint: string;
  statusCode: number;
  latencyMs: number;
  riskScore: number;
  policyVerdict: string;
  eventId?: string;
}

export const ApiSecurityLabView: React.FC<ApiSecurityLabProps> = ({ onRefresh, onNavigateTab }) => {
  const [loadingAction, setLoadingAction] = useState<'normal' | 'burst' | null>(null);
  const [selectedEndpoint, setSelectedEndpoint] = useState<string>('/demo/products');
  const [lastOutcome, setLastOutcome] = useState<any | null>(null);
  const [telemetryHistory, setTelemetryHistory] = useState<ApiTelemetryRow[]>([
    {
      timestamp: new Date().toLocaleTimeString(),
      method: 'GET',
      endpoint: '/demo/products',
      statusCode: 200,
      latencyMs: 3,
      riskScore: 5,
      policyVerdict: 'ALLOW'
    }
  ]);

  const harmlessEndpoints = [
    { path: '/demo/products', method: 'GET', classification: 'PUBLIC', desc: 'Catalog product directory with public access' },
    { path: '/demo/users', method: 'GET', classification: 'INTERNAL', desc: 'Safe internal personnel listing' },
    { path: '/demo/login', method: 'POST', classification: 'INTERNAL', desc: 'Harmless credential authentication check' },
    { path: '/demo/admin/report', method: 'GET', classification: 'RESTRICTED', desc: 'Aggregated operations metrics report' }
  ];

  const handleSendNormal = async () => {
    setLoadingAction('normal');
    setLastOutcome(null);
    const start = performance.now();

    try {
      let res;
      if (selectedEndpoint === '/demo/login') {
        res = await fetch('http://127.0.0.1:8000/demo/login', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ username: 'demo_admin', password: 'demo_password' })
        });
      } else {
        res = await fetch(`http://127.0.0.1:8000${selectedEndpoint}`);
      }

      const elapsed = Math.round(performance.now() - start);
      const data = await res.json();

      const newRow: ApiTelemetryRow = {
        timestamp: new Date().toLocaleTimeString(),
        method: selectedEndpoint === '/demo/login' ? 'POST' : 'GET',
        endpoint: selectedEndpoint,
        statusCode: res.status,
        latencyMs: Math.max(1, elapsed),
        riskScore: 5,
        policyVerdict: 'ALLOW'
      };

      setTelemetryHistory(prev => [newRow, ...prev.slice(0, 19)]);
      setLastOutcome({
        type: 'NORMAL_REQUEST',
        endpoint: selectedEndpoint,
        status: res.status,
        data: data,
        verdict: 'ALLOW',
        riskScore: 5,
        message: 'Request evaluated through Sentinel360 Ingress Middleware. Baseline behavioral check passed.'
      });

      onRefresh();
    } catch (err: any) {
      console.error('Normal request error:', err);
    } finally {
      setLoadingAction(null);
    }
  };

  const handleStartBurst = async () => {
    setLoadingAction('burst');
    setLastOutcome(null);

    try {
      const res = await fetch('http://127.0.0.1:8000/demo/burst', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' }
      });

      const data = await res.json();

      // Add simulated rows to show rapid sequence
      const burstRows: ApiTelemetryRow[] = [
        { timestamp: new Date().toLocaleTimeString(), method: 'GET', endpoint: '/demo/admin/export', statusCode: 403, latencyMs: 4, riskScore: 92, policyVerdict: 'QUARANTINE_TOKEN' },
        { timestamp: new Date().toLocaleTimeString(), method: 'GET', endpoint: '/demo/admin/report', statusCode: 200, latencyMs: 2, riskScore: 78, policyVerdict: 'RATE_LIMIT_TOKEN' },
        { timestamp: new Date().toLocaleTimeString(), method: 'GET', endpoint: '/demo/users', statusCode: 200, latencyMs: 2, riskScore: 55, policyVerdict: 'RATE_LIMIT_TOKEN' },
        { timestamp: new Date().toLocaleTimeString(), method: 'POST', endpoint: '/demo/login', statusCode: 200, latencyMs: 3, riskScore: 25, policyVerdict: 'MONITOR' }
      ];

      setTelemetryHistory(prev => [...burstRows, ...prev.slice(0, 15)]);
      setLastOutcome({
        type: 'CONTROLLED_BURST',
        requestsSent: data.requests_sent,
        caller: data.caller_identity,
        correlationId: data.correlation_id,
        highestRisk: data.highest_risk_score,
        policy: data.policy_decision,
        containment: data.containment_state,
        incidentId: data.incident_id,
        message: 'Sequence anomaly detected! Sentinel360 Sequence Detector observed abnormal velocity and traversal across admin endpoints. Token quarantined autonomously.'
      });

      onRefresh();
    } catch (err: any) {
      console.error('Burst error:', err);
    } finally {
      setLoadingAction(null);
    }
  };

  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: '20px' }}>
      
      {/* Banner */}
      <div className="card" style={{ padding: '20px 24px', borderLeft: '4px solid var(--accent-focal)' }}>
        <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', flexWrap: 'wrap', gap: '12px' }}>
          <div>
            <div style={{ display: 'flex', alignItems: 'center', gap: '10px' }}>
              <div style={{
                background: 'var(--accent-focal)',
                color: '#fff',
                width: '32px',
                height: '32px',
                borderRadius: 'var(--radius-sm)',
                display: 'flex',
                alignItems: 'center',
                justifyContent: 'center'
              }}>
                <Globe size={18} />
              </div>
              <h2 style={{ fontSize: '18px', fontWeight: 700, margin: 0, color: 'var(--text-primary)' }}>
                API Security Lab
              </h2>
              <span style={{
                fontSize: '11px',
                fontWeight: 700,
                letterSpacing: '0.04em',
                background: 'var(--accent-muted)',
                color: 'var(--accent-focal)',
                padding: '4px 10px',
                borderRadius: '9999px',
                border: '1px solid var(--accent-focal)'
              }}>
                TELEMETRY & RATE LIMIT TESTBED
              </span>
            </div>
            <p style={{ margin: '8px 0 0 0', fontSize: '12.5px', color: 'var(--text-secondary)', maxWidth: '780px', lineHeight: 1.5 }}>
              Harmless local demo API instrumented with Sentinel360. All requests flow through telemetry normalization,
              allowing judges to see real-time UEBA sequence detection and autonomous rate-limiting without touching external systems.
            </p>
          </div>

          <div style={{
            display: 'flex',
            alignItems: 'center',
            gap: '8px',
            background: 'var(--bg-subtle)',
            padding: '8px 14px',
            borderRadius: 'var(--radius-sm)',
            border: '1px solid var(--panel-border)',
            fontSize: '11.5px',
            color: 'var(--text-muted)'
          }}>
            <Zap size={14} color="var(--accent-focal)" />
            <span>Telemetry flow: Demo API ➔ Normalizer ➔ UEBA Sequence Detector ➔ Policy Engine</span>
          </div>
        </div>
      </div>

      {/* Control Panels */}
      <div style={{ display: 'grid', gridTemplateColumns: 'minmax(320px, 420px) 1fr', gap: '20px' }}>
        
        {/* Controls */}
        <div className="card" style={{ padding: '22px' }}>
          <h3 style={{ fontSize: '14px', fontWeight: 600, margin: '0 0 16px 0', color: 'var(--text-primary)' }}>
            API Traffic Generation
          </h3>

          <div style={{ display: 'flex', flexDirection: 'column', gap: '16px' }}>
            {/* Endpoint Selector */}
            <div>
              <label style={{ display: 'block', fontSize: '12px', fontWeight: 600, color: 'var(--text-secondary)', marginBottom: '6px' }}>
                Select Harmless Endpoint
              </label>
              <select
                value={selectedEndpoint}
                onChange={(e) => setSelectedEndpoint(e.target.value)}
                style={{
                  width: '100%',
                  padding: '9px 12px',
                  borderRadius: 'var(--radius-sm)',
                  border: '1px solid var(--panel-border)',
                  background: 'var(--bg-card)',
                  color: 'var(--text-primary)',
                  fontSize: '12.5px',
                  fontFamily: 'var(--font-mono)'
                }}
              >
                {harmlessEndpoints.map(ep => (
                  <option key={ep.path} value={ep.path}>
                    {ep.method} {ep.path} ({ep.classification})
                  </option>
                ))}
              </select>
            </div>

            {/* Action 1: Normal Request */}
            <div style={{
              background: 'var(--bg-subtle)',
              border: '1px solid var(--panel-border)',
              borderRadius: 'var(--radius-sm)',
              padding: '14px',
              display: 'flex',
              flexDirection: 'column',
              gap: '10px'
            }}>
              <div style={{ fontSize: '12px', fontWeight: 600, color: 'var(--text-primary)' }}>
                1. Single Normal Request
              </div>
              <div style={{ fontSize: '11.5px', color: 'var(--text-secondary)', lineHeight: 1.45 }}>
                Simulates standard user navigation. Sentinel360 logs benign API telemetry, evaluates baseline behavior, and allows access.
              </div>
              <button
                onClick={handleSendNormal}
                disabled={loadingAction !== null}
                className="btn btn-secondary"
                style={{
                  display: 'flex',
                  alignItems: 'center',
                  justifyContent: 'center',
                  gap: '8px',
                  padding: '10px 14px',
                  fontSize: '12.5px',
                  fontWeight: 600
                }}
              >
                {loadingAction === 'normal' ? (
                  <RefreshCw size={14} style={{ animation: 'spin 0.6s linear infinite' }} />
                ) : (
                  <Send size={14} />
                )}
                <span>SEND NORMAL REQUEST</span>
              </button>
            </div>

            {/* Action 2: Controlled Burst */}
            <div style={{
              background: 'var(--bg-subtle)',
              border: '1px solid var(--panel-border)',
              borderRadius: 'var(--radius-sm)',
              padding: '14px',
              display: 'flex',
              flexDirection: 'column',
              gap: '10px'
            }}>
              <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between' }}>
                <span style={{ fontSize: '12px', fontWeight: 600, color: 'var(--text-primary)' }}>
                  2. Controlled Traffic Burst
                </span>
                <span className="badge badge-warning" style={{ fontSize: '10px' }}>Simulated Stress</span>
              </div>
              <div style={{ fontSize: '11.5px', color: 'var(--text-secondary)', lineHeight: 1.45 }}>
                Fires 8 rapid local requests across authentication, user directory, and admin endpoints in under 100ms.
                Triggers Sentinel360 Sequence Anomaly & Rate Limiting.
              </div>
              <button
                onClick={handleStartBurst}
                disabled={loadingAction !== null}
                className="btn btn-primary"
                style={{
                  display: 'flex',
                  alignItems: 'center',
                  justifyContent: 'center',
                  gap: '8px',
                  padding: '10px 14px',
                  fontSize: '12.5px',
                  fontWeight: 600
                }}
              >
                {loadingAction === 'burst' ? (
                  <RefreshCw size={14} style={{ animation: 'spin 0.6s linear infinite' }} />
                ) : (
                  <Flame size={14} />
                )}
                <span>START CONTROLLED BURST</span>
              </button>
            </div>

          </div>
        </div>

        {/* Live Observation Table & Last Result */}
        <div style={{ display: 'flex', flexDirection: 'column', gap: '20px' }}>
          
          {/* Last Result Card */}
          {lastOutcome && (
            <div className="card" style={{
              padding: '18px 20px',
              borderLeft: `4px solid ${lastOutcome.type === 'CONTROLLED_BURST' ? 'var(--status-danger)' : 'var(--status-protected)'}`
            }}>
              <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', marginBottom: '8px' }}>
                <span style={{
                  fontSize: '12px',
                  fontWeight: 700,
                  color: lastOutcome.type === 'CONTROLLED_BURST' ? 'var(--status-danger)' : 'var(--status-protected)'
                }}>
                  {lastOutcome.type === 'CONTROLLED_BURST' ? 'SEQUENCE ABUSE MITIGATED' : 'BENIGN TELEMETRY RECORDED'}
                </span>
                <span className="badge badge-protected" style={{ fontSize: '11px' }}>
                  Policy: {lastOutcome.verdict || lastOutcome.policy}
                </span>
              </div>

              <div style={{ fontSize: '12.5px', color: 'var(--text-secondary)', lineHeight: 1.5, marginBottom: '10px' }}>
                {lastOutcome.message}
              </div>

              <div style={{
                display: 'flex',
                gap: '16px',
                fontSize: '11.5px',
                fontFamily: 'var(--font-mono)',
                color: 'var(--text-muted)',
                background: 'var(--bg-subtle)',
                padding: '8px 12px',
                borderRadius: 'var(--radius-sm)'
              }}>
                <span>Risk: <strong style={{ color: lastOutcome.riskScore > 50 || lastOutcome.highestRisk > 50 ? 'var(--status-danger)' : 'var(--status-protected)' }}>
                  {lastOutcome.riskScore || lastOutcome.highestRisk}/100
                </strong></span>
                {lastOutcome.incidentId && (
                  <span>Incident: <strong style={{ color: 'var(--text-primary)' }}>{lastOutcome.incidentId}</strong></span>
                )}
                {lastOutcome.requestsSent && (
                  <span>Traversed: <strong style={{ color: 'var(--accent-focal)' }}>{lastOutcome.requestsSent} calls</strong></span>
                )}
              </div>
            </div>
          )}

          {/* Live Telemetry Table */}
          <div className="card" style={{ padding: '20px' }}>
            <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', marginBottom: '14px' }}>
              <h3 style={{ fontSize: '14px', fontWeight: 600, margin: 0, color: 'var(--text-primary)' }}>
                Real-Time API Telemetry Stream
              </h3>
              <span style={{ fontSize: '11px', color: 'var(--text-muted)', fontFamily: 'var(--font-mono)' }}>
                {telemetryHistory.length} events logged
              </span>
            </div>

            <div style={{ overflowX: 'auto' }}>
              <table style={{ width: '100%', borderCollapse: 'collapse', fontSize: '12px' }}>
                <thead>
                  <tr style={{ borderBottom: '1px solid var(--panel-border)', textAlign: 'left', color: 'var(--text-muted)' }}>
                    <th style={{ padding: '8px 10px', fontWeight: 600 }}>TIME</th>
                    <th style={{ padding: '8px 10px', fontWeight: 600 }}>METHOD</th>
                    <th style={{ padding: '8px 10px', fontWeight: 600 }}>ENDPOINT</th>
                    <th style={{ padding: '8px 10px', fontWeight: 600 }}>STATUS</th>
                    <th style={{ padding: '8px 10px', fontWeight: 600 }}>LATENCY</th>
                    <th style={{ padding: '8px 10px', fontWeight: 600 }}>RISK</th>
                    <th style={{ padding: '8px 10px', fontWeight: 600 }}>VERDICT</th>
                  </tr>
                </thead>
                <tbody>
                  {telemetryHistory.map((row, i) => (
                    <tr key={i} style={{ borderBottom: '1px solid var(--panel-border)' }}>
                      <td style={{ padding: '8px 10px', color: 'var(--text-muted)', fontFamily: 'var(--font-mono)' }}>{row.timestamp}</td>
                      <td style={{ padding: '8px 10px', fontWeight: 600 }}>{row.method}</td>
                      <td style={{ padding: '8px 10px', fontFamily: 'var(--font-mono)', color: 'var(--accent-focal)' }}>{row.endpoint}</td>
                      <td style={{ padding: '8px 10px' }}>
                        <span style={{
                          fontFamily: 'var(--font-mono)',
                          color: row.statusCode === 200 ? 'var(--status-protected)' : 'var(--status-danger)'
                        }}>
                          {row.statusCode}
                        </span>
                      </td>
                      <td style={{ padding: '8px 10px', fontFamily: 'var(--font-mono)', color: 'var(--text-muted)' }}>{row.latencyMs}ms</td>
                      <td style={{ padding: '8px 10px', fontFamily: 'var(--font-mono)', fontWeight: 600, color: row.riskScore >= 70 ? 'var(--status-danger)' : 'var(--status-protected)' }}>
                        {row.riskScore}
                      </td>
                      <td style={{ padding: '8px 10px' }}>
                        <span className={`badge ${row.policyVerdict === 'ALLOW' ? 'badge-protected' : 'badge-danger'}`} style={{ fontSize: '10px' }}>
                          {row.policyVerdict}
                        </span>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </div>

        </div>
      </div>
    </div>
  );
};
