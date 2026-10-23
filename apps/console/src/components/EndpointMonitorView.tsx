import React, { useEffect, useState } from 'react';
import { Cpu, Network, ShieldAlert, RefreshCw, Play, CheckCircle2 } from 'lucide-react';

export const EndpointMonitorView: React.FC = () => {
  const [processes, setProcesses] = useState<any[]>([]);
  const [connections, setConnections] = useState<any[]>([]);
  const [hostInfo, setHostInfo] = useState<any>(null);
  const [isScanning, setIsScanning] = useState<boolean>(false);
  const [scanResult, setScanResult] = useState<any>(null);
  const [activeSubTab, setActiveSubTab] = useState<'processes' | 'connections'>('processes');

  const fetchEndpointData = async () => {
    try {
      const [procRes, connRes, hostRes] = await Promise.all([
        fetch('http://127.0.0.1:8000/api/v1/endpoint/processes?limit=60').then(r => r.json()),
        fetch('http://127.0.0.1:8000/api/v1/endpoint/connections?limit=40').then(r => r.json()),
        fetch('http://127.0.0.1:8000/api/v1/endpoint/host').then(r => r.json())
      ]);
      setProcesses(procRes.processes || []);
      setConnections(connRes.connections || []);
      setHostInfo(hostRes);
    } catch (err) {
      console.error('Failed to load endpoint telemetry:', err);
    }
  };

  const runProcessScan = async () => {
    setIsScanning(true);
    try {
      const res = await fetch('http://127.0.0.1:8000/api/v1/endpoint/scan-processes', { method: 'POST' });
      const data = await res.json();
      setScanResult(data);
    } catch (err) {
      console.error('Scan failed:', err);
    } finally {
      setIsScanning(false);
    }
  };

  useEffect(() => {
    fetchEndpointData();
  }, []);

  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: '16px' }}>
      {/* Header Panel */}
      <div className="panel">
        <div className="panel-header">
          <div className="panel-title">
            <Cpu size={15} color="var(--accent-active)" />
            <span>Host Endpoint Telemetry & Process Monitor</span>
          </div>
          <div style={{ display: 'flex', gap: '8px' }}>
            <button
              onClick={runProcessScan}
              disabled={isScanning}
              className="btn btn-primary"
            >
              <Play size={12} />
              <span>{isScanning ? 'Scanning Processes...' : 'Run Process Anomaly Scan'}</span>
            </button>
            <button onClick={fetchEndpointData} className="btn btn-secondary">
              <RefreshCw size={12} />
              <span>Refresh</span>
            </button>
          </div>
        </div>

        {hostInfo && (
          <div style={{ display: 'flex', gap: '20px', flexWrap: 'wrap', fontSize: '12px', color: 'var(--text-secondary)' }}>
            <div>Host: <strong className="mono" style={{ color: 'var(--text-primary)' }}>{hostInfo.hostname}</strong></div>
            <div>OS: <span style={{ color: 'var(--text-primary)' }}>{hostInfo.os_version}</span></div>
            <div>User: <span className="mono" style={{ color: 'var(--text-primary)' }}>{hostInfo.current_user}</span></div>
            <div>CPU: <strong className="mono" style={{ color: 'var(--text-primary)' }}>{hostInfo.cpu_percent}%</strong></div>
            <div>RAM: <strong className="mono" style={{ color: 'var(--text-primary)' }}>{hostInfo.memory_percent}%</strong></div>
          </div>
        )}
      </div>

      {/* Anomaly Scan Results if triggered */}
      {scanResult && (
        <div className="panel" style={{ border: scanResult.anomalies_detected > 0 ? '1px solid var(--status-danger)' : '1px solid var(--status-protected)' }}>
          <div style={{ display: 'flex', alignItems: 'center', gap: '8px', marginBottom: '8px' }}>
            {scanResult.anomalies_detected > 0 ? (
              <ShieldAlert size={16} color="var(--status-danger)" />
            ) : (
              <CheckCircle2 size={16} color="var(--status-protected)" />
            )}
            <strong style={{ fontSize: '13px' }}>
              Process Scan Complete: {scanResult.anomalies_detected} Anomaly Detected
            </strong>
          </div>
          {scanResult.anomalies_detected === 0 ? (
            <div style={{ fontSize: '12px', color: 'var(--text-secondary)' }}>
              All running host processes inspected. Zero suspicious shell execution, temp directory binaries, or credential dumping flags observed.
            </div>
          ) : (
            <div style={{ display: 'flex', flexDirection: 'column', gap: '6px' }}>
              {scanResult.details.map((anom: any, idx: number) => (
                <div key={idx} style={{ background: 'var(--bg-canvas)', padding: '8px 12px', borderRadius: 'var(--radius-xs)', fontSize: '12px' }}>
                  <span className="badge badge-danger mono">PID {anom.pid}</span> <strong style={{ color: 'var(--text-primary)' }}>{anom.process_name}</strong>: {anom.detail}
                </div>
              ))}
            </div>
          )}
        </div>
      )}

      {/* Sub Tabs */}
      <div style={{ display: 'flex', gap: '8px', borderBottom: '1px solid var(--panel-border)', paddingBottom: '8px' }}>
        <button
          onClick={() => setActiveSubTab('processes')}
          className={`btn ${activeSubTab === 'processes' ? 'btn-primary' : 'btn-secondary'}`}
        >
          <span>Running Processes ({processes.length})</span>
        </button>
        <button
          onClick={() => setActiveSubTab('connections')}
          className={`btn ${activeSubTab === 'connections' ? 'btn-primary' : 'btn-secondary'}`}
        >
          <span>Active Network Sockets ({connections.length})</span>
        </button>
      </div>

      {/* Data Table */}
      {activeSubTab === 'processes' ? (
        <div className="panel" style={{ padding: 0, overflow: 'hidden' }}>
          <div className="table-container" style={{ maxHeight: '500px', overflowY: 'auto' }}>
            <table className="data-table">
              <thead>
                <tr>
                  <th>PID</th>
                  <th>Process Name</th>
                  <th>Username</th>
                  <th>CPU %</th>
                  <th>RAM %</th>
                  <th>Command Line</th>
                  <th>Started At</th>
                </tr>
              </thead>
              <tbody>
                {processes.map((p) => (
                  <tr key={p.pid}>
                    <td className="mono" style={{ fontWeight: 600, color: 'var(--accent-active)' }}>{p.pid}</td>
                    <td style={{ fontWeight: 600, color: 'var(--text-primary)' }}>{p.name}</td>
                    <td className="mono" style={{ fontSize: '11px', color: 'var(--text-secondary)' }}>{p.username}</td>
                    <td className="mono">{p.cpu_percent}%</td>
                    <td className="mono">{p.memory_percent}%</td>
                    <td className="mono" style={{ fontSize: '11px', color: 'var(--text-muted)' }} title={p.cmdline}>
                      {p.cmdline ? (p.cmdline.length > 70 ? p.cmdline.slice(0, 70) + '...' : p.cmdline) : '-'}
                    </td>
                    <td className="mono" style={{ fontSize: '11px', color: 'var(--text-muted)' }}>
                      {p.started_at ? new Date(p.started_at).toLocaleTimeString() : '-'}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      ) : (
        <div className="panel" style={{ padding: 0, overflow: 'hidden' }}>
          <div className="table-container" style={{ maxHeight: '500px', overflowY: 'auto' }}>
            <table className="data-table">
              <thead>
                <tr>
                  <th>PID</th>
                  <th>Process</th>
                  <th>Protocol</th>
                  <th>Local Address</th>
                  <th>Remote Address</th>
                  <th>Status</th>
                </tr>
              </thead>
              <tbody>
                {connections.map((c, i) => (
                  <tr key={i}>
                    <td className="mono" style={{ color: 'var(--accent-active)' }}>{c.pid || '-'}</td>
                    <td style={{ fontWeight: 600, color: 'var(--text-primary)' }}>{c.process_name}</td>
                    <td className="mono">{c.type} ({c.family})</td>
                    <td className="mono" style={{ color: 'var(--text-secondary)' }}>{c.local_address}</td>
                    <td className="mono" style={{ color: 'var(--text-muted)' }}>{c.remote_address}</td>
                    <td>
                      <span className={`badge ${c.status === 'LISTEN' ? 'badge-protected' : 'badge-neutral'}`}>
                        {c.status}
                      </span>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      )}
    </div>
  );
};
