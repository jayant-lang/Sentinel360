import React, { useEffect, useState } from 'react';
import { FileCheck2, CheckCircle2, AlertOctagon, RefreshCw, KeyRound, Shield } from 'lucide-react';
import { AuditBlock } from '../types/security';

export const AuditLedgerView: React.FC = () => {
  const [logs, setLogs] = useState<AuditBlock[]>([]);
  const [verificationResult, setVerificationResult] = useState<any>(null);
  const [isVerifying, setIsVerifying] = useState<boolean>(false);

  const fetchLogs = () => {
    fetch('http://127.0.0.1:8000/api/v1/audit/logs?limit=50')
      .then(r => r.json())
      .then(d => setLogs(d.logs || []))
      .catch(err => console.error('Failed to load audit logs:', err));
  };

  const handleVerify = async () => {
    setIsVerifying(true);
    try {
      const res = await fetch('http://127.0.0.1:8000/api/v1/audit/verify', { method: 'POST' });
      const data = await res.json();
      setVerificationResult(data);
    } catch (err) {
      console.error('Verification failed:', err);
    } finally {
      setIsVerifying(false);
    }
  };

  useEffect(() => {
    fetchLogs();
    handleVerify();
  }, []);

  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: '20px' }}>
      {/* Verification Status Header Banner */}
      <div className="panel" style={{ background: 'var(--panel-bg)' }}>
        <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', flexWrap: 'wrap', gap: '16px' }}>
          <div>
            <div style={{ display: 'flex', alignItems: 'center', gap: '10px', marginBottom: '6px' }}>
              <FileCheck2 size={20} color="var(--accent-green)" />
              <h3 style={{ fontSize: '16px', fontWeight: 700, color: 'var(--text-primary)' }}>
                Tamper-Evident SHA-256 Cryptographic Audit Ledger
              </h3>
            </div>
            <div style={{ fontSize: '12px', color: 'var(--text-secondary)' }}>
              Append-only immutable record of all telemetry evaluations, policy decisions, and containment actions. Each block is cryptographically bound to the hash of the previous block.
            </div>
          </div>

          <div style={{ display: 'flex', alignItems: 'center', gap: '12px' }}>
            {verificationResult && (
              <span className={`badge ${verificationResult.verified ? 'badge-low' : 'badge-critical'}`} style={{ fontSize: '12px', padding: '4px 10px' }}>
                {verificationResult.verified ? '✔ LEDGER INTEGRITY VERIFIED (0 TAMPERING)' : '✖ TAMPERING DETECTED!'}
              </span>
            )}
            <button
              onClick={handleVerify}
              disabled={isVerifying}
              className="btn btn-secondary"
            >
              <RefreshCw size={13} className={isVerifying ? 'animate-spin' : ''} />
              <span>Verify Chain Integrity</span>
            </button>
          </div>
        </div>
      </div>

      {/* Ledger Table */}
      <div className="panel">
        <div className="panel-header">
          <div className="panel-title">
            <KeyRound size={16} color="var(--accent-blue)" />
            <span>Chained Audit Blocks ({logs.length})</span>
          </div>
        </div>

        <div className="table-container">
          <table className="data-table">
            <thead>
              <tr>
                <th>Block #</th>
                <th>Timestamp</th>
                <th>Action & Decision</th>
                <th>Actor</th>
                <th>Event ID</th>
                <th>Previous Hash (SHA-256)</th>
                <th>Block Hash (SHA-256)</th>
              </tr>
            </thead>
            <tbody>
              {logs.map((block) => (
                <tr key={block.index}>
                  <td className="mono" style={{ fontWeight: 700, color: 'var(--accent-cyan)' }}>
                    #{block.index}
                  </td>
                  <td className="mono" style={{ fontSize: '11px', color: 'var(--text-muted)' }}>
                    {new Date(block.timestamp).toLocaleTimeString()}
                  </td>
                  <td>
                    <div style={{ fontWeight: 600, color: 'var(--text-primary)' }}>{block.action}</div>
                    <span className="badge badge-medium" style={{ fontSize: '10px' }}>{block.decision}</span>
                  </td>
                  <td className="mono" style={{ color: 'var(--text-secondary)' }}>{block.actor}</td>
                  <td className="mono" style={{ fontSize: '11px', color: 'var(--text-muted)' }}>{block.event_id}</td>
                  <td className="mono" style={{ fontSize: '10px', color: 'var(--text-muted)' }} title={block.previous_hash}>
                    {block.previous_hash.slice(0, 14)}...
                  </td>
                  <td className="mono" style={{ fontSize: '10px', color: 'var(--accent-green)', fontWeight: 600 }} title={block.block_hash}>
                    {block.block_hash.slice(0, 14)}...
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </div>
    </div>
  );
};
