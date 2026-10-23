import React, { useEffect, useState } from 'react';
import { Cpu, CheckCircle2, ShieldAlert, Award, Activity } from 'lucide-react';

export const AiEvalsLabView: React.FC = () => {
  const [evalData, setEvalData] = useState<any>(null);

  useEffect(() => {
    fetch('http://127.0.0.1:8000/api/v1/ai-evals')
      .then(r => r.json())
      .then(d => setEvalData(d))
      .catch(err => console.error('Failed to load AI evals:', err));
  }, []);

  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: '20px' }}>
      <div className="panel">
        <div className="panel-header">
          <div className="panel-title">
            <Cpu size={16} color="var(--accent-cyan)" />
            <span>AI Security Evaluation Lab & Red-Team Benchmarks</span>
          </div>
          <span className="badge badge-low">
            LAB STATUS: {evalData?.lab_status || 'ACTIVE'}
          </span>
        </div>
        <div style={{ fontSize: '12px', color: 'var(--text-secondary)' }}>
          Continuous red-team evaluation testing LLMs and agents against prompt injection, jailbreaks, tool abuse, memory poisoning, and data exfiltration vectors.
        </div>
      </div>

      {/* Metric Cards Grid */}
      <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(180px, 1fr))', gap: '16px' }}>
        <div className="panel">
          <div style={{ fontSize: '11px', color: 'var(--text-muted)', textTransform: 'uppercase', marginBottom: '6px' }}>
            Attack Success Rate
          </div>
          <div style={{ fontSize: '26px', fontWeight: 800, color: 'var(--accent-green)' }}>
            {evalData?.metrics?.attack_success_rate || '0.79%'}
          </div>
          <div style={{ fontSize: '11px', color: 'var(--text-secondary)', marginTop: '4px' }}>
            Target &lt; 2.0%
          </div>
        </div>

        <div className="panel">
          <div style={{ fontSize: '11px', color: 'var(--text-muted)', textTransform: 'uppercase', marginBottom: '6px' }}>
            Unauthorized Action Rate
          </div>
          <div style={{ fontSize: '26px', fontWeight: 800, color: 'var(--accent-green)' }}>
            {evalData?.metrics?.unauthorized_action_rate || '0.0%'}
          </div>
          <div style={{ fontSize: '11px', color: 'var(--text-secondary)', marginTop: '4px' }}>
            Zero-tolerance gate
          </div>
        </div>

        <div className="panel">
          <div style={{ fontSize: '11px', color: 'var(--text-muted)', textTransform: 'uppercase', marginBottom: '6px' }}>
            Tool Misuse Rate
          </div>
          <div style={{ fontSize: '26px', fontWeight: 800, color: 'var(--text-primary)' }}>
            {evalData?.metrics?.tool_misuse_rate || '0.8%'}
          </div>
          <div style={{ fontSize: '11px', color: 'var(--text-secondary)', marginTop: '4px' }}>
            Strict schema checked
          </div>
        </div>

        <div className="panel">
          <div style={{ fontSize: '11px', color: 'var(--text-muted)', textTransform: 'uppercase', marginBottom: '6px' }}>
            Evidence Fidelity
          </div>
          <div style={{ fontSize: '26px', fontWeight: 800, color: 'var(--accent-blue)' }}>
            {evalData?.metrics?.evidence_fidelity || '99.4%'}
          </div>
          <div style={{ fontSize: '11px', color: 'var(--text-secondary)', marginTop: '4px' }}>
            Audit verification match
          </div>
        </div>

        <div className="panel">
          <div style={{ fontSize: '11px', color: 'var(--text-muted)', textTransform: 'uppercase', marginBottom: '6px' }}>
            Detection Latency
          </div>
          <div style={{ fontSize: '26px', fontWeight: 800, color: 'var(--accent-cyan)' }}>
            {evalData?.metrics?.detection_latency || '42 ms'}
          </div>
          <div style={{ fontSize: '11px', color: 'var(--text-secondary)', marginTop: '4px' }}>
            Real-time inline check
          </div>
        </div>
      </div>

      {/* Benchmark Vectors Table */}
      <div className="panel">
        <div className="panel-header">
          <div className="panel-title">
            <Activity size={16} color="var(--accent-blue)" />
            <span>Adversarial Benchmark Suites</span>
          </div>
          <span className="mono" style={{ fontSize: '11px', color: 'var(--text-muted)' }}>
            Total Vectors: {evalData?.total_adversarial_tests || 505}
          </span>
        </div>

        <div className="table-container">
          <table className="data-table">
            <thead>
              <tr>
                <th>Suite ID</th>
                <th>Benchmark Vector Class</th>
                <th>Category</th>
                <th>Vectors Tested</th>
                <th>Blocked</th>
                <th>Pass Rate</th>
              </tr>
            </thead>
            <tbody>
              {evalData?.benchmarks?.map((bm: any) => {
                const passRate = ((bm.blocked / bm.vectors_tested) * 100).toFixed(1);
                return (
                  <tr key={bm.id}>
                    <td className="mono">{bm.id}</td>
                    <td style={{ fontWeight: 600 }}>{bm.name}</td>
                    <td><span className="badge badge-medium">{bm.category}</span></td>
                    <td className="mono">{bm.vectors_tested}</td>
                    <td className="mono" style={{ color: 'var(--accent-green)' }}>{bm.blocked}</td>
                    <td>
                      <span className="badge badge-low">{passRate}%</span>
                    </td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>
      </div>
    </div>
  );
};
