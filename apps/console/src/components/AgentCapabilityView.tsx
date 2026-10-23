import React, { useState } from 'react';
import { Bot, ShieldCheck, AlertOctagon, RotateCcw, Lock, Unlock } from 'lucide-react';

export const AgentCapabilityView: React.FC = () => {
  const [agents, setAgents] = useState([
    {
      agent_id: 'agent_sales_support',
      identity: 'service_account_sales_agent',
      model: 'GPT-4o',
      allowed_tools: ['search_faq', 'check_order_status', 'create_ticket', 'execute_query_tool'],
      allowed_resources: ['res_faq_db', 'res_orders_read_only'],
      network_policy: 'INTERNAL_ONLY',
      data_classification_scope: ['PUBLIC', 'INTERNAL'],
      max_risk: 45,
      token_budget: 20000,
      circuit_breaker_tripped: false,
      violations: 0
    },
    {
      agent_id: 'agent_finance_bot',
      identity: 'service_account_finance',
      model: 'Claude-3.5',
      allowed_tools: ['read_ledger', 'generate_report', 'execute_query_tool'],
      allowed_resources: ['db_financial_ledger'],
      network_policy: 'INTERNAL_ONLY',
      data_classification_scope: ['INTERNAL', 'CONFIDENTIAL'],
      max_risk: 60,
      token_budget: 15000,
      circuit_breaker_tripped: false,
      violations: 0
    }
  ]);

  const toggleCircuitBreaker = (agentId: string) => {
    setAgents(prev => prev.map(a => {
      if (a.agent_id === agentId) {
        return {
          ...a,
          circuit_breaker_tripped: !a.circuit_breaker_tripped,
          violations: a.circuit_breaker_tripped ? 0 : 2
        };
      }
      return a;
    }));
  };

  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: '20px' }}>
      <div className="panel">
        <div className="panel-header">
          <div className="panel-title">
            <Bot size={16} color="var(--accent-purple)" />
            <span>AI Agent Capability Broker & Sandbox Controls</span>
          </div>
          <span style={{ fontSize: '11px', color: 'var(--text-muted)', fontFamily: 'var(--font-mono)' }}>
            LEAST-PRIVILEGE MANIFEST
          </span>
        </div>
        <div style={{ fontSize: '12px', color: 'var(--text-secondary)' }}>
          Every enterprise AI agent is governed by a strictly typed capability manifest. Agents proposing tools or accessing data outside their declared manifest are intercepted and sandboxed by the Capability Broker.
        </div>
      </div>

      <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(400px, 1fr))', gap: '16px' }}>
        {agents.map((agent) => (
          <div key={agent.agent_id} className="panel" style={{ display: 'flex', flexDirection: 'column', gap: '14px' }}>
            <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'flex-start', borderBottom: '1px solid var(--panel-border-subtle)', paddingBottom: '10px' }}>
              <div>
                <div style={{ fontWeight: 700, fontSize: '15px', color: 'var(--text-primary)' }}>
                  {agent.agent_id}
                </div>
                <div className="mono" style={{ fontSize: '11px', color: 'var(--text-muted)' }}>
                  Model: {agent.model} | Identity: {agent.identity}
                </div>
              </div>
              <div>
                {agent.circuit_breaker_tripped ? (
                  <span className="badge badge-critical">● CIRCUIT BREAKER TRIPPED</span>
                ) : (
                  <span className="badge badge-low">● BROKER ARMED</span>
                )}
              </div>
            </div>

            {/* Manifest Details */}
            <div style={{ display: 'grid', gridTemplateColumns: '1fr 1fr', gap: '10px', fontSize: '12px' }}>
              <div style={{ background: 'var(--bg-subtle)', padding: '10px', borderRadius: 'var(--radius-sm)' }}>
                <div style={{ fontSize: '10px', color: 'var(--text-muted)', textTransform: 'uppercase', marginBottom: '4px' }}>
                  Network Policy
                </div>
                <span className="badge badge-medium">{agent.network_policy}</span>
              </div>

              <div style={{ background: 'var(--bg-subtle)', padding: '10px', borderRadius: 'var(--radius-sm)' }}>
                <div style={{ fontSize: '10px', color: 'var(--text-muted)', textTransform: 'uppercase', marginBottom: '4px' }}>
                  Max Risk Threshold
                </div>
                <span className="badge badge-high">Score &le; {agent.max_risk}</span>
              </div>
            </div>

            <div>
              <div style={{ fontSize: '11px', fontWeight: 600, color: 'var(--text-secondary)', textTransform: 'uppercase', marginBottom: '6px' }}>
                Allowed Tools ({agent.allowed_tools.length})
              </div>
              <div style={{ display: 'flex', flexWrap: 'wrap', gap: '6px' }}>
                {agent.allowed_tools.map((tool) => (
                  <span key={tool} className="badge badge-low mono">
                    {tool}()
                  </span>
                ))}
              </div>
            </div>

            <div>
              <div style={{ fontSize: '11px', fontWeight: 600, color: 'var(--text-secondary)', textTransform: 'uppercase', marginBottom: '6px' }}>
                Allowed Data Classification Scope
              </div>
              <div style={{ display: 'flex', gap: '6px' }}>
                {agent.data_classification_scope.map((cls) => (
                  <span key={cls} className="badge badge-medium mono">
                    {cls}
                  </span>
                ))}
              </div>
            </div>

            <div style={{ borderTop: '1px solid var(--panel-border-subtle)', paddingTop: '10px', display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
              <span style={{ fontSize: '11px', color: 'var(--text-muted)' }}>
                Violations recorded: {agent.violations}
              </span>
              <button
                onClick={() => toggleCircuitBreaker(agent.agent_id)}
                className={`btn ${agent.circuit_breaker_tripped ? 'btn-success' : 'btn-danger'}`}
              >
                {agent.circuit_breaker_tripped ? (
                  <>
                    <RotateCcw size={12} />
                    <span>Reset Circuit Breaker</span>
                  </>
                ) : (
                  <>
                    <Lock size={12} />
                    <span>Trip Circuit Breaker (Isolate)</span>
                  </>
                )}
              </button>
            </div>
          </div>
        ))}
      </div>
    </div>
  );
};
