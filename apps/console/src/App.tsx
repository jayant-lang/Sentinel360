import React, { useState, useEffect, useCallback } from 'react';
import { Navigation } from './components/Navigation';
import { SecurityOverview } from './components/SecurityOverview';
import { LiveTelemetryView } from './components/LiveTelemetryView';
import { EndpointMonitorView } from './components/EndpointMonitorView';
import { AiAgentGatewayView } from './components/AiAgentGatewayView';
import { AttackPathGraph } from './components/AttackPathGraph';
import { IncidentWorkbench } from './components/IncidentWorkbench';
import { PolicyControlsView } from './components/PolicyControlsView';
import { AuditLedgerView } from './components/AuditLedgerView';
import { AgentFleetView } from './components/AgentFleetView';
import { SecurityTestLabView } from './components/SecurityTestLabView';
import { ApiSecurityLabView } from './components/ApiSecurityLabView';
import { DesktopCompanion } from './components/companion/DesktopCompanion';
import { Alert, Incident, SystemHealth, DesktopPresentationPacket } from './types/security';
import { RefreshCw, Lock, Sun, Moon, Zap } from 'lucide-react';

export const App: React.FC = () => {
  const [activeTab, setActiveTab] = useState<string>('overview');
  const [alerts, setAlerts] = useState<Alert[]>([]);
  const [incidents, setIncidents] = useState<Incident[]>([]);
  const [systemHealth, setSystemHealth] = useState<SystemHealth | null>(null);
  const [presentationEvents, setPresentationEvents] = useState<DesktopPresentationPacket[]>([]);
  const [selectedIncidentId, setSelectedIncidentId] = useState<string | null>(null);
  const [theme, setTheme] = useState<'studio' | 'dark'>(() => {
    return (localStorage.getItem('sentinel_theme') as 'studio' | 'dark') || 'studio';
  });
  const [isRefreshing, setIsRefreshing] = useState<boolean>(false);
  const [latencyMs, setLatencyMs] = useState<number>(3);

  // Apply theme to document root
  useEffect(() => {
    document.documentElement.setAttribute('data-theme', theme);
    localStorage.setItem('sentinel_theme', theme);
  }, [theme]);

  const toggleTheme = () => {
    setTheme(prev => prev === 'studio' ? 'dark' : 'studio');
  };

  // Ultra-fast unified fetch (< 5ms response time)
  const fetchFastOverview = useCallback(async () => {
    const start = performance.now();
    try {
      setIsRefreshing(true);
      const res = await fetch('http://127.0.0.1:8000/api/v1/fast-overview');
      if (!res.ok) throw new Error(`HTTP error: ${res.status}`);
      const data = await res.json();
      
      setAlerts(data.alerts || []);
      setIncidents(data.incidents || []);
      setSystemHealth({
        service_health: data.service_health,
        kill_switch_active: data.kill_switch_active,
        host_telemetry: data.host_telemetry,
        metrics: data.metrics,
        timestamp: data.timestamp
      });
      setPresentationEvents(data.presentation_events || []);
      const end = performance.now();
      setLatencyMs(Math.max(1, Math.round(end - start)));
    } catch (err) {
      console.error('Failed to fetch fast telemetry:', err);
    } finally {
      setIsRefreshing(false);
    }
  }, []);

  useEffect(() => {
    fetchFastOverview();

    let ws: WebSocket;
    let reconnectTimeout: any;

    const connectWs = () => {
      try {
        ws = new WebSocket('ws://127.0.0.1:8000/ws/alerts');
        ws.onmessage = () => {
          // Instant real-time update on message
          fetchFastOverview();
        };
        ws.onerror = () => {
          ws.close();
        };
        ws.onclose = () => {
          reconnectTimeout = setTimeout(connectWs, 3000);
        };
      } catch (e) {
        console.log('WebSocket polling active');
      }
    };

    connectWs();

    // Fast background refresh every 2.5s for live hardware/CPU updates
    const interval = setInterval(fetchFastOverview, 2500);

    return () => {
      clearInterval(interval);
      clearTimeout(reconnectTimeout);
      if (ws) ws.close();
    };
  }, [fetchFastOverview]);

  const handleToggleKillSwitch = async (active: boolean) => {
    try {
      await fetch('http://127.0.0.1:8000/api/v1/policies/kill-switch', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ active, operator: 'ciso_admin', reason: 'Toggled via SOC Console' })
      });
      fetchFastOverview();
    } catch (err) {
      console.error('Failed to toggle kill switch:', err);
    }
  };

  return (
    <div className="app-container">
      {/* Sidebar Navigation */}
      <Navigation
        activeTab={activeTab}
        setActiveTab={setActiveTab}
        systemHealth={systemHealth}
      />

      {/* Main Operations Console Content Area */}
      <div className="main-content">
        {/* Top Header Bar */}
        <header className="top-bar">
          <div style={{ display: 'flex', alignItems: 'center', gap: '12px' }}>
            <span style={{ fontWeight: 600, fontSize: '13.5px', color: 'var(--text-primary)' }}>
              {activeTab === 'overview' && 'Security Operations Overview'}
              {activeTab === 'test-lab' && 'Security Test Lab • Controlled Simulations'}
              {activeTab === 'ai-gateway' && 'Sentinel360 Demo Agent • Live AI Defense Flow'}
              {activeTab === 'api-lab' && 'API Security Lab • Telemetry & Rate Limiting'}
              {activeTab === 'agent-fleet' && 'Agent Fleet Operations & Individual Activity Tracker'}
              {activeTab === 'telemetry' && 'Live Ingestion & Canonical Telemetry'}
              {activeTab === 'endpoint' && 'Host Endpoint & Process Monitor'}
              {activeTab === 'graph' && 'Topological Security Graph'}
              {activeTab === 'incidents' && 'Incident Investigation & Response Workbench'}
              {activeTab === 'policies' && 'Policy Engine & Autonomous Kill Switch'}
              {activeTab === 'audit' && 'Cryptographic SHA-256 Audit Ledger'}
            </span>

            {/* Fast Timing Indicator */}
            <span style={{
              display: 'inline-flex',
              alignItems: 'center',
              gap: '4px',
              fontSize: '11px',
              fontFamily: 'var(--font-mono)',
              color: 'var(--status-protected)',
              background: 'var(--status-protected-bg)',
              border: '1px solid var(--status-protected-border)',
              padding: '2px 8px',
              borderRadius: '9999px',
              fontWeight: 500
            }}>
              <Zap size={11} />
              <span>{latencyMs}ms Mesh</span>
            </span>
          </div>

          <div style={{ display: 'flex', alignItems: 'center', gap: '10px' }}>
            {systemHealth?.kill_switch_active && (
              <span className="badge badge-danger" style={{ gap: '4px' }}>
                <Lock size={11} />
                <span>KILL SWITCH ENGAGED</span>
              </span>
            )}

            {/* Theme Toggle (Studio 60-30-10 vs Dark) */}
            <button
              onClick={toggleTheme}
              className="btn btn-secondary"
              style={{ padding: '6px 10px', fontSize: '11.5px', display: 'flex', alignItems: 'center', gap: '6px' }}
              title="Toggle 60-30-10 Color Mode"
            >
              {theme === 'studio' ? (
                <>
                  <Moon size={13} color="var(--text-secondary)" />
                  <span>Obsidian</span>
                </>
              ) : (
                <>
                  <Sun size={13} color="#F59E0B" />
                  <span>60-30-10 Studio</span>
                </>
              )}
            </button>

            {/* Refresh Button */}
            <button
              onClick={fetchFastOverview}
              className="btn btn-secondary"
              style={{ padding: '6px 10px' }}
              title="Refresh Telemetry"
            >
              <RefreshCw size={13} className={isRefreshing ? 'spin' : ''} style={{ animation: isRefreshing ? 'spin 0.6s linear infinite' : 'none' }} />
            </button>
          </div>
        </header>

        {/* Tab Body View */}
        <main className="content-body">
          {activeTab === 'overview' && (
            <SecurityOverview
              alerts={alerts}
              incidents={incidents}
              systemHealth={systemHealth}
              onSelectIncident={(id) => { setSelectedIncidentId(id); setActiveTab('incidents'); }}
              onNavigateTab={(tab) => setActiveTab(tab)}
            />
          )}

          {activeTab === 'test-lab' && (
            <SecurityTestLabView
              onRefresh={fetchFastOverview}
              onNavigateTab={(tab) => setActiveTab(tab)}
            />
          )}

          {activeTab === 'ai-gateway' && (
            <AiAgentGatewayView onRefresh={fetchFastOverview} />
          )}

          {activeTab === 'api-lab' && (
            <ApiSecurityLabView
              onRefresh={fetchFastOverview}
              onNavigateTab={(tab) => setActiveTab(tab)}
            />
          )}

          {activeTab === 'agent-fleet' && <AgentFleetView />}

          {activeTab === 'telemetry' && <LiveTelemetryView />}

          {activeTab === 'endpoint' && <EndpointMonitorView />}

          {activeTab === 'graph' && <AttackPathGraph />}

          {activeTab === 'incidents' && (
            <IncidentWorkbench
              incidents={incidents}
              selectedIncidentId={selectedIncidentId}
              onSelectIncident={setSelectedIncidentId}
            />
          )}

          {activeTab === 'policies' && (
            <PolicyControlsView
              killSwitchActive={systemHealth?.kill_switch_active || false}
              onToggleKillSwitch={handleToggleKillSwitch}
            />
          )}

          {activeTab === 'audit' && <AuditLedgerView />}
        </main>
      </div>

      {/* Floating Desktop Security Companion */}
      <DesktopCompanion
        presentationEvents={presentationEvents}
        currentHealth={systemHealth?.service_health || 'PROTECTED'}
        onOpenConsoleTab={(tab) => setActiveTab(tab)}
      />
    </div>
  );
};
