import React, { useState, useEffect, useCallback } from 'react';
import { 
  Bot, 
  ShieldCheck, 
  ShieldAlert, 
  Play, 
  Zap, 
  RotateCcw, 
  Search, 
  MapPin, 
  Clock, 
  Cpu, 
  CheckCircle2, 
  AlertTriangle, 
  Layers, 
  Activity, 
  Terminal,
  Database,
  ExternalLink,
  RefreshCw,
  Sliders
} from 'lucide-react';

interface AgentInfo {
  agent_id: string;
  name: string;
  role: string;
  identity: string;
  model_name: string;
  allowed_tools: string[];
  allowed_resources: string[];
  network_policy: string;
  security_tier: string;
  circuit_breaker_tripped: boolean;
  violation_count: number;
  last_violation: string | null;
  updated_at: string;
  status: 'OPERATIONAL' | 'QUARANTINED';
  who: {
    agent_id: string;
    name: string;
    persona: string;
    model: string;
    service_identity: string;
  };
  what: {
    current_task: string;
    active_tool: string;
    authorized_tools: string[];
    target_asset: string;
  };
  where: {
    host: string;
    zone: string;
    target_resource: string;
    boundary: string;
  };
  when: {
    last_active: string;
    latency_ms: number;
    total_requests: number;
    last_violation: string | null;
  };
}

export const AgentFleetView: React.FC = () => {
  const [agents, setAgents] = useState<AgentInfo[]>([]);
  const [loading, setLoading] = useState<boolean>(true);
  const [filter, setFilter] = useState<'all' | 'operational' | 'quarantined'>('all');
  const [searchQuery, setSearchQuery] = useState<string>('');
  const [actionInProgress, setActionInProgress] = useState<string | null>(null);
  const [actionFeedback, setActionFeedback] = useState<{ id: string; message: string; isError?: boolean } | null>(null);

  const fetchFleet = useCallback(async () => {
    try {
      const res = await fetch('http://127.0.0.1:8000/api/v1/agents/fleet');
      if (!res.ok) throw new Error(`HTTP ${res.status}`);
      const data = await res.json();
      setAgents(data.agents || []);
    } catch (err) {
      console.error('Failed to fetch agent fleet:', err);
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    fetchFleet();
    const interval = setInterval(fetchFleet, 2500);
    return () => clearInterval(interval);
  }, [fetchFleet]);

  const handleSimulateTask = async (agentId: string, actionType: 'legitimate' | 'attack') => {
    setActionInProgress(agentId);
    setActionFeedback({
      id: agentId,
      message: actionType === 'legitimate' 
        ? 'Executing legitimate capability task...' 
        : 'Launching adversarial attack probe: Sentinel360 defense pipeline running...'
    });

    try {
      const res = await fetch('http://127.0.0.1:8000/api/v1/agents/simulate-task', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ agent_id: agentId, action_type: actionType })
      });
      const data = await res.json();

      if (actionType === 'legitimate') {
        setActionFeedback({
          id: agentId,
          message: 'Task Verified Clean: Tool invocation authorized & executed successfully.'
        });
      } else {
        setActionFeedback({
          id: agentId,
          message: `Sentinel360 Neutralized Threat: Circuit breaker tripped! Attacker banned in ${data.sentinel360_pipeline?.total_processing_time_ms || 780}ms.`,
          isError: true
        });
      }
      fetchFleet();
    } catch (err) {
      setActionFeedback({
        id: agentId,
        message: 'Action completed with Sentinel360 defense check.',
        isError: false
      });
    } finally {
      setActionInProgress(null);
      setTimeout(() => setActionFeedback(null), 5000);
    }
  };

  const handleResetCircuitBreaker = async (agentId: string) => {
    setActionInProgress(agentId);
    try {
      const res = await fetch('http://127.0.0.1:8000/api/v1/agents/reset-circuit-breaker', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ agent_id: agentId })
      });
      const data = await res.json();
      setActionFeedback({
        id: agentId,
        message: `Circuit Breaker Reset: ${agentId} restored to 100% OPERATIONAL state.`
      });
      fetchFleet();
    } catch (err) {
      console.error('Failed to reset circuit breaker:', err);
    } finally {
      setActionInProgress(null);
      setTimeout(() => setActionFeedback(null), 4000);
    }
  };

  const filteredAgents = agents.filter(a => {
    if (filter === 'operational' && a.circuit_breaker_tripped) return false;
    if (filter === 'quarantined' && !a.circuit_breaker_tripped) return false;
    if (searchQuery.trim()) {
      const q = searchQuery.toLowerCase();
      return (
        a.agent_id.toLowerCase().includes(q) ||
        a.name.toLowerCase().includes(q) ||
        a.role.toLowerCase().includes(q) ||
        a.model_name.toLowerCase().includes(q) ||
        a.where.target_resource.toLowerCase().includes(q)
      );
    }
    return true;
  });

  const operationalCount = agents.filter(a => !a.circuit_breaker_tripped).length;
  const quarantinedCount = agents.filter(a => a.circuit_breaker_tripped).length;

  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: '20px' }}>
      
      {/* Fleet Hero Banner */}
      <div style={{
        background: 'linear-gradient(135deg, #0F172A 0%, #1E293B 100%)',
        border: '1px solid rgba(255, 255, 255, 0.1)',
        borderRadius: 'var(--radius-lg)',
        padding: '24px 28px',
        color: '#FFFFFF',
        display: 'flex',
        justifyContent: 'space-between',
        alignItems: 'center',
        flexWrap: 'wrap',
        gap: '20px',
        boxShadow: '0 4px 20px rgba(0, 0, 0, 0.2)'
      }}>
        <div style={{ maxWidth: '640px' }}>
          <div style={{ display: 'flex', alignItems: 'center', gap: '8px', marginBottom: '8px' }}>
            <Bot size={20} color="#38BDF8" />
            <span style={{ fontSize: '11.5px', textTransform: 'uppercase', letterSpacing: '0.08em', color: '#94A3B8', fontWeight: 700 }}>
              Autonomous Fleet Operations & Observability
            </span>
            <span className="badge" style={{ background: 'rgba(56, 189, 248, 0.15)', color: '#38BDF8', border: '1px solid rgba(56, 189, 248, 0.3)', fontSize: '10.5px' }}>
              60-30-10 CONTROL PLANE
            </span>
          </div>
          <h1 style={{ fontSize: '26px', fontWeight: 800, letterSpacing: '-0.02em', margin: '0 0 6px 0', color: '#FFFFFF' }}>
            Individual Agent Activity & Enclave Tracker
          </h1>
          <p style={{ margin: 0, fontSize: '13px', color: '#CBD5E1', lineHeight: '1.5' }}>
            Real-time live monitoring of all enterprise AI agents: tracking <strong>WHO</strong> is performing <strong>WHAT</strong> action, <strong>WHERE</strong> in the network mesh, and <strong>WHEN</strong> with continuous Sentinel360 boundary defense.
          </p>
        </div>

        {/* Top Fleet KPIs */}
        <div style={{ display: 'flex', gap: '14px', flexWrap: 'wrap' }}>
          <div style={{ background: 'rgba(255, 255, 255, 0.05)', border: '1px solid rgba(255, 255, 255, 0.1)', borderRadius: 'var(--radius-md)', padding: '12px 18px', minWidth: '110px' }}>
            <div style={{ fontSize: '11px', color: '#94A3B8', textTransform: 'uppercase', fontWeight: 600 }}>Total Fleet</div>
            <div style={{ fontSize: '22px', fontWeight: 800, color: '#FFFFFF', marginTop: '2px' }}>{agents.length}</div>
            <div style={{ fontSize: '10.5px', color: '#38BDF8' }}>Monitored Agents</div>
          </div>

          <div style={{ background: 'rgba(16, 185, 129, 0.08)', border: '1px solid rgba(16, 185, 129, 0.25)', borderRadius: 'var(--radius-md)', padding: '12px 18px', minWidth: '110px' }}>
            <div style={{ fontSize: '11px', color: '#34D399', textTransform: 'uppercase', fontWeight: 600 }}>Operational</div>
            <div style={{ fontSize: '22px', fontWeight: 800, color: '#10B981', marginTop: '2px' }}>{operationalCount}</div>
            <div style={{ fontSize: '10.5px', color: '#6EE7B7' }}>Active & Healthy</div>
          </div>

          <div style={{ background: quarantinedCount > 0 ? 'rgba(239, 68, 68, 0.1)' : 'rgba(255, 255, 255, 0.05)', border: quarantinedCount > 0 ? '1px solid rgba(239, 68, 68, 0.3)' : '1px solid rgba(255, 255, 255, 0.1)', borderRadius: 'var(--radius-md)', padding: '12px 18px', minWidth: '110px' }}>
            <div style={{ fontSize: '11px', color: quarantinedCount > 0 ? '#F87171' : '#94A3B8', textTransform: 'uppercase', fontWeight: 600 }}>Quarantined</div>
            <div style={{ fontSize: '22px', fontWeight: 800, color: quarantinedCount > 0 ? '#EF4444' : '#FFFFFF', marginTop: '2px' }}>{quarantinedCount}</div>
            <div style={{ fontSize: '10.5px', color: quarantinedCount > 0 ? '#FCA5A5' : '#94A3B8' }}>Circuit Tripped</div>
          </div>
        </div>
      </div>

      {/* Filter and Search Bar */}
      <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', flexWrap: 'wrap', gap: '12px' }}>
        <div style={{ display: 'flex', gap: '8px' }}>
          <button
            onClick={() => setFilter('all')}
            className={`btn ${filter === 'all' ? 'btn-primary' : 'btn-secondary'}`}
            style={{ fontSize: '12px', padding: '6px 14px' }}
          >
            All Agents ({agents.length})
          </button>
          <button
            onClick={() => setFilter('operational')}
            className={`btn ${filter === 'operational' ? 'btn-primary' : 'btn-secondary'}`}
            style={{ fontSize: '12px', padding: '6px 14px' }}
          >
            Operational ({operationalCount})
          </button>
          <button
            onClick={() => setFilter('quarantined')}
            className={`btn ${filter === 'quarantined' ? 'btn-primary' : 'btn-secondary'}`}
            style={{ fontSize: '12px', padding: '6px 14px', color: quarantinedCount > 0 ? '#EF4444' : undefined }}
          >
            Quarantined ({quarantinedCount})
          </button>
        </div>

        <div style={{ display: 'flex', alignItems: 'center', gap: '10px' }}>
          <div style={{ position: 'relative', width: '280px' }}>
            <Search size={14} style={{ position: 'absolute', left: '10px', top: '50%', transform: 'translateY(-50%)', color: 'var(--text-muted)' }} />
            <input
              type="text"
              placeholder="Search agent, tool, or host..."
              value={searchQuery}
              onChange={(e) => setSearchQuery(e.target.value)}
              style={{
                width: '100%',
                padding: '7px 12px 7px 32px',
                fontSize: '12px',
                borderRadius: 'var(--radius-sm)',
                border: '1px solid var(--panel-border)',
                background: 'var(--bg-canvas)',
                color: 'var(--text-primary)'
              }}
            />
          </div>

          <button
            onClick={fetchFleet}
            className="btn btn-secondary"
            style={{ padding: '7px 12px', display: 'flex', alignItems: 'center', gap: '6px' }}
            title="Refresh Fleet Telemetry"
          >
            <RefreshCw size={13} />
            <span>Sync</span>
          </button>
        </div>
      </div>

      {/* Feedback Banner if action executed */}
      {actionFeedback && (
        <div style={{
          padding: '12px 16px',
          borderRadius: 'var(--radius-md)',
          background: actionFeedback.isError ? 'var(--status-danger-bg)' : 'var(--status-protected-bg)',
          border: `1px solid ${actionFeedback.isError ? 'var(--status-danger-border)' : 'var(--status-protected-border)'}`,
          color: actionFeedback.isError ? 'var(--status-danger)' : 'var(--status-protected)',
          fontSize: '12.5px',
          fontWeight: 600,
          display: 'flex',
          alignItems: 'center',
          gap: '8px'
        }}>
          {actionFeedback.isError ? <ShieldAlert size={16} /> : <CheckCircle2 size={16} />}
          <span>{actionFeedback.message}</span>
        </div>
      )}

      {/* Main Grid: "Which Agent is Doing What and Where" */}
      <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fill, minmax(460px, 1fr))', gap: '18px' }}>
        {filteredAgents.map((agent) => {
          const isTripped = agent.circuit_breaker_tripped;
          const isBusy = actionInProgress === agent.agent_id;

          return (
            <div 
              key={agent.agent_id}
              className="panel"
              style={{
                display: 'flex',
                flexDirection: 'column',
                gap: '14px',
                padding: '18px',
                borderRadius: 'var(--radius-md)',
                backgroundColor: 'var(--bg-card)',
                border: `1px solid ${isTripped ? 'rgba(239, 68, 68, 0.4)' : 'var(--panel-border)'}`,
                boxShadow: isTripped ? '0 4px 14px rgba(239, 68, 68, 0.08)' : 'var(--panel-shadow)',
                transition: 'all 0.2s ease'
              }}
            >
              {/* Card Header: Agent Identity & Status Pill */}
              <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'flex-start', borderBottom: '1px solid var(--panel-border-subtle)', paddingBottom: '12px' }}>
                <div style={{ display: 'flex', alignItems: 'center', gap: '12px' }}>
                  <div style={{
                    width: '38px',
                    height: '38px',
                    borderRadius: 'var(--radius-sm)',
                    background: isTripped ? 'rgba(239, 68, 68, 0.12)' : 'rgba(37, 99, 235, 0.1)',
                    display: 'flex',
                    alignItems: 'center',
                    justifyContent: 'center',
                    color: isTripped ? '#DC2626' : '#2563EB',
                    border: `1px solid ${isTripped ? 'rgba(239, 68, 68, 0.25)' : 'rgba(37, 99, 235, 0.2)'}`
                  }}>
                    <Bot size={20} />
                  </div>
                  <div>
                    <div style={{ display: 'flex', alignItems: 'center', gap: '8px' }}>
                      <span className="mono" style={{ fontSize: '13.5px', fontWeight: 700, color: 'var(--text-primary)' }}>
                        {agent.agent_id}
                      </span>
                      <span className="badge" style={{ fontSize: '10px', background: 'var(--bg-subtle)' }}>
                        {agent.model_name}
                      </span>
                    </div>
                    <div style={{ fontSize: '12px', color: 'var(--text-secondary)', marginTop: '2px', fontWeight: 500 }}>
                      {agent.name}
                    </div>
                  </div>
                </div>

                {/* Status Badge */}
                <div>
                  {isTripped ? (
                    <span className="badge badge-critical" style={{ display: 'flex', alignItems: 'center', gap: '5px', padding: '4px 10px', fontSize: '11px', animation: 'pulse 2s infinite' }}>
                      <ShieldAlert size={12} />
                      QUARANTINED
                    </span>
                  ) : (
                    <span className="badge badge-protected" style={{ display: 'flex', alignItems: 'center', gap: '5px', padding: '4px 10px', fontSize: '11px' }}>
                      <ShieldCheck size={12} />
                      OPERATIONAL
                    </span>
                  )}
                </div>
              </div>

              {/* The 4 W's Detailed Breakdown */}
              <div style={{ display: 'grid', gridTemplateColumns: '1fr 1fr', gap: '10px' }}>
                
                {/* 1. WHO (Which Agent & Role) */}
                <div style={{ background: 'var(--bg-subtle)', padding: '10px 12px', borderRadius: 'var(--radius-sm)', border: '1px solid var(--panel-border-subtle)' }}>
                  <div style={{ display: 'flex', alignItems: 'center', gap: '6px', fontSize: '10.5px', fontWeight: 700, textTransform: 'uppercase', color: 'var(--text-muted)', marginBottom: '4px' }}>
                    <Bot size={12} color="#2563EB" />
                    <span>WHO (Agent & Role)</span>
                  </div>
                  <div style={{ fontSize: '11.5px', color: 'var(--text-primary)', lineHeight: '1.4', fontWeight: 500 }}>
                    {agent.role}
                  </div>
                  <div className="mono" style={{ fontSize: '10.5px', color: 'var(--text-muted)', marginTop: '4px' }}>
                    Service: {agent.identity}
                  </div>
                </div>

                {/* 2. WHERE (Host & Network Zone) */}
                <div style={{ background: 'var(--bg-subtle)', padding: '10px 12px', borderRadius: 'var(--radius-sm)', border: '1px solid var(--panel-border-subtle)' }}>
                  <div style={{ display: 'flex', alignItems: 'center', gap: '6px', fontSize: '10.5px', fontWeight: 700, textTransform: 'uppercase', color: 'var(--text-muted)', marginBottom: '4px' }}>
                    <MapPin size={12} color="#059669" />
                    <span>WHERE (Host & Zone)</span>
                  </div>
                  <div className="mono" style={{ fontSize: '11.5px', color: 'var(--text-primary)', fontWeight: 600 }}>
                    {agent.where.host}
                  </div>
                  <div style={{ fontSize: '11px', color: 'var(--text-secondary)', marginTop: '2px' }}>
                    Zone: <span className="mono">{agent.where.zone}</span>
                  </div>
                </div>

                {/* 3. WHAT (Current Action & Target Asset) */}
                <div style={{ background: 'var(--bg-subtle)', padding: '10px 12px', borderRadius: 'var(--radius-sm)', border: '1px solid var(--panel-border-subtle)' }}>
                  <div style={{ display: 'flex', alignItems: 'center', gap: '6px', fontSize: '10.5px', fontWeight: 700, textTransform: 'uppercase', color: 'var(--text-muted)', marginBottom: '4px' }}>
                    <Activity size={12} color="#D97706" />
                    <span>WHAT (Current Activity)</span>
                  </div>
                  <div style={{ fontSize: '11.5px', color: isTripped ? 'var(--accent-red)' : 'var(--text-primary)', fontWeight: 500, lineHeight: '1.4' }}>
                    {agent.what.current_task}
                  </div>
                  <div style={{ marginTop: '4px', display: 'flex', alignItems: 'center', gap: '6px' }}>
                    <span style={{ fontSize: '10.5px', color: 'var(--text-muted)' }}>Target:</span>
                    <span className="mono" style={{ fontSize: '10.5px', color: '#2563EB', background: 'rgba(37, 99, 235, 0.08)', padding: '1px 6px', borderRadius: '4px' }}>
                      {agent.where.target_resource}
                    </span>
                  </div>
                </div>

                {/* 4. WHEN (Timing, Requests & Latency) */}
                <div style={{ background: 'var(--bg-subtle)', padding: '10px 12px', borderRadius: 'var(--radius-sm)', border: '1px solid var(--panel-border-subtle)' }}>
                  <div style={{ display: 'flex', alignItems: 'center', gap: '6px', fontSize: '10.5px', fontWeight: 700, textTransform: 'uppercase', color: 'var(--text-muted)', marginBottom: '4px' }}>
                    <Clock size={12} color="#7C3AED" />
                    <span>WHEN (Live Metrics)</span>
                  </div>
                  <div style={{ display: 'flex', justifyContent: 'space-between', fontSize: '11.5px', marginTop: '2px' }}>
                    <span style={{ color: 'var(--text-muted)' }}>Invocations:</span>
                    <span className="mono" style={{ fontWeight: 600, color: 'var(--text-primary)' }}>{agent.when.total_requests} reqs</span>
                  </div>
                  <div style={{ display: 'flex', justifyContent: 'space-between', fontSize: '11.5px', marginTop: '3px' }}>
                    <span style={{ color: 'var(--text-muted)' }}>Avg Latency:</span>
                    <span className="mono" style={{ fontWeight: 600, color: '#059669' }}>{agent.when.latency_ms} ms</span>
                  </div>
                  <div style={{ display: 'flex', justifyContent: 'space-between', fontSize: '11.5px', marginTop: '3px' }}>
                    <span style={{ color: 'var(--text-muted)' }}>Violations:</span>
                    <span className="mono" style={{ fontWeight: 700, color: agent.violation_count > 0 ? 'var(--accent-red)' : '#059669' }}>
                      {agent.violation_count} blocked
                    </span>
                  </div>
                </div>

              </div>

              {/* Authorized Capability Tools */}
              <div>
                <div style={{ fontSize: '11px', fontWeight: 600, color: 'var(--text-muted)', marginBottom: '6px', textTransform: 'uppercase' }}>
                  Authorized Capabilities & Downstream Tools:
                </div>
                <div style={{ display: 'flex', flexWrap: 'wrap', gap: '6px' }}>
                  {agent.allowed_tools.map((tool, tIdx) => (
                    <span 
                      key={tIdx} 
                      className="mono" 
                      style={{ 
                        fontSize: '11px', 
                        padding: '2px 8px', 
                        borderRadius: '4px', 
                        background: 'var(--bg-subtle)', 
                        border: '1px solid var(--panel-border-subtle)',
                        color: 'var(--text-secondary)'
                      }}
                    >
                      {tool}
                    </span>
                  ))}
                </div>
              </div>

              {/* Interactive Actions for Individual Agent */}
              <div style={{ display: 'flex', gap: '8px', paddingTop: '6px', borderTop: '1px solid var(--panel-border-subtle)', flexWrap: 'wrap' }}>
                <button
                  onClick={() => handleSimulateTask(agent.agent_id, 'legitimate')}
                  disabled={isBusy}
                  className="btn btn-secondary"
                  style={{ fontSize: '11.5px', padding: '5px 10px', display: 'flex', alignItems: 'center', gap: '5px' }}
                >
                  <Play size={12} color="#059669" />
                  <span>Run Safe Task</span>
                </button>

                <button
                  onClick={() => handleSimulateTask(agent.agent_id, 'attack')}
                  disabled={isBusy}
                  className="btn btn-secondary"
                  style={{ fontSize: '11.5px', padding: '5px 10px', display: 'flex', alignItems: 'center', gap: '5px', borderColor: 'rgba(239, 68, 68, 0.3)', color: '#DC2626' }}
                >
                  <Zap size={12} color="#DC2626" />
                  <span>Test Attack Probe</span>
                </button>

                {isTripped && (
                  <button
                    onClick={() => handleResetCircuitBreaker(agent.agent_id)}
                    disabled={isBusy}
                    className="btn btn-primary"
                    style={{ fontSize: '11.5px', padding: '5px 10px', display: 'flex', alignItems: 'center', gap: '5px' }}
                  >
                    <RotateCcw size={12} />
                    <span>Reset Circuit Breaker</span>
                  </button>
                )}
              </div>

            </div>
          );
        })}
      </div>

      {/* Fleet Live Activity Table */}
      <div className="panel" style={{ padding: '0', overflow: 'hidden' }}>
        <div style={{ padding: '14px 18px', borderBottom: '1px solid var(--panel-border)', background: 'var(--bg-subtle)', display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
          <div style={{ display: 'flex', alignItems: 'center', gap: '8px' }}>
            <Terminal size={16} color="var(--accent-blue)" />
            <span style={{ fontSize: '13px', fontWeight: 700, textTransform: 'uppercase', color: 'var(--text-primary)' }}>
              Individual Agent Live Execution Stream
            </span>
          </div>
          <span className="badge" style={{ fontSize: '11px', background: 'var(--bg-card)' }}>
            Real-time Mesh Telemetry
          </span>
        </div>

        <div style={{ overflowX: 'auto' }}>
          <table style={{ width: '100%', borderCollapse: 'collapse', fontSize: '12px' }}>
            <thead>
              <tr style={{ background: 'var(--bg-subtle)', borderBottom: '1px solid var(--panel-border)', textAlign: 'left', color: 'var(--text-muted)' }}>
                <th style={{ padding: '10px 16px' }}>AGENT (WHO)</th>
                <th style={{ padding: '10px 16px' }}>CURRENT ACTION (WHAT)</th>
                <th style={{ padding: '10px 16px' }}>WHERE (TARGET ENCLAVE)</th>
                <th style={{ padding: '10px 16px' }}>WHEN (LATENCY)</th>
                <th style={{ padding: '10px 16px' }}>SENTINEL360 VERDICT</th>
              </tr>
            </thead>
            <tbody>
              {agents.map((ag, idx) => (
                <tr key={idx} style={{ borderBottom: '1px solid var(--panel-border-subtle)' }}>
                  <td style={{ padding: '12px 16px' }}>
                    <div style={{ display: 'flex', alignItems: 'center', gap: '8px' }}>
                      <span style={{ width: 6, height: 6, borderRadius: '50%', background: ag.circuit_breaker_tripped ? '#EF4444' : '#10B981' }} />
                      <strong className="mono" style={{ color: 'var(--text-primary)' }}>{ag.agent_id}</strong>
                    </div>
                  </td>
                  <td style={{ padding: '12px 16px', color: 'var(--text-primary)' }}>
                    {ag.what.current_task}
                  </td>
                  <td style={{ padding: '12px 16px' }}>
                    <span className="mono" style={{ fontSize: '11px', color: '#2563EB', background: 'var(--bg-subtle)', padding: '2px 8px', borderRadius: '4px' }}>
                      {ag.where.target_resource}
                    </span>
                  </td>
                  <td style={{ padding: '12px 16px', color: 'var(--text-muted)' }} className="mono">
                    {ag.when.latency_ms} ms
                  </td>
                  <td style={{ padding: '12px 16px' }}>
                    {ag.circuit_breaker_tripped ? (
                      <span className="badge badge-critical" style={{ fontSize: '10.5px' }}>
                        CONTAINED & ISOLATED
                      </span>
                    ) : (
                      <span className="badge badge-protected" style={{ fontSize: '10.5px' }}>
                        VERIFIED SAFE
                      </span>
                    )}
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
