import React, { useEffect, useRef, useState } from 'react';
import cytoscape from 'cytoscape';
import { Network, Info, Crosshair, RefreshCw } from 'lucide-react';

interface AttackPathGraphProps {
  onRefresh?: () => void;
}

export const AttackPathGraph: React.FC<AttackPathGraphProps> = ({ onRefresh }) => {
  const containerRef = useRef<HTMLDivElement>(null);
  const cyRef = useRef<cytoscape.Core | null>(null);
  const [selectedNode, setSelectedNode] = useState<any>(null);
  const [attackPaths, setAttackPaths] = useState<any[]>([]);
  const [loading, setLoading] = useState<boolean>(true);

  const fetchGraphData = async () => {
    setLoading(true);
    try {
      const [graphRes, pathRes] = await Promise.all([
        fetch('http://127.0.0.1:8000/api/v1/graph').then(r => r.json()),
        fetch('http://127.0.0.1:8000/api/v1/attack-paths').then(r => r.json())
      ]);

      setAttackPaths(pathRes.paths || []);

      if (containerRef.current) {
        if (cyRef.current) {
          cyRef.current.destroy();
        }

        const cy = cytoscape({
          container: containerRef.current,
          elements: graphRes.elements,
          style: [
            {
              selector: 'node',
              style: {
                'label': 'data(label)',
                'color': '#f1f5f9',
                'font-family': 'Inter, sans-serif',
                'font-size': '11px',
                'text-valign': 'bottom',
                'text-margin-y': 6,
                'background-color': '#1e293b',
                'border-width': 2,
                'border-color': '#475569',
                'width': 36,
                'height': 36
              }
            },
            {
              selector: 'node.human',
              style: {
                'background-color': '#1e3a8a',
                'border-color': '#3b82f6'
              }
            },
            {
              selector: 'node.agent',
              style: {
                'background-color': '#4c1d95',
                'border-color': '#8b5cf6'
              }
            },
            {
              selector: 'node.device',
              style: {
                'background-color': '#0f766e',
                'border-color': '#14b8a6'
              }
            },
            {
              selector: 'node.crown_jewel',
              style: {
                'background-color': '#7f1d1d',
                'border-color': '#ef4444',
                'width': 44,
                'height': 44,
                'border-width': 3
              }
            },
            {
              selector: 'node.malicious',
              style: {
                'background-color': '#881337',
                'border-color': '#f43f5e',
                'width': 40,
                'height': 40
              }
            },
            {
              selector: 'edge',
              style: {
                'label': 'data(label)',
                'font-size': '9px',
                'font-family': 'JetBrains Mono, monospace',
                'color': '#94a3b8',
                'text-rotation': 'autorotate',
                'width': 1.5,
                'line-color': '#334155',
                'target-arrow-color': '#334155',
                'target-arrow-shape': 'triangle',
                'curve-style': 'bezier',
                'arrow-scale': 0.8
              }
            },
            {
              selector: 'edge:selected',
              style: {
                'line-color': '#3b82f6',
                'target-arrow-color': '#3b82f6',
                'width': 3
              }
            }
          ],
          layout: {
            name: 'cose',
            animate: false,
            nodeOverlap: 20,
            idealEdgeLength: () => 100,
            edgeElasticity: () => 100,
            nodeRepulsion: () => 400000
          }
        });

        cy.on('tap', 'node', (evt) => {
          const node = evt.target;
          setSelectedNode(node.data());
        });

        cy.on('tap', (evt) => {
          if (evt.target === cy) {
            setSelectedNode(null);
          }
        });

        cyRef.current = cy;
      }
    } catch (err) {
      console.error('Failed to load security graph:', err);
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    fetchGraphData();
    return () => {
      if (cyRef.current) {
        cyRef.current.destroy();
      }
    };
  }, []);

  return (
    <div style={{ display: 'grid', gridTemplateColumns: selectedNode ? '1fr 340px' : '1fr', gap: '20px', height: 'calc(100vh - 120px)' }}>
      {/* Graph Visualizer Panel */}
      <div className="panel" style={{ display: 'flex', flexDirection: 'column', height: '100%', padding: '0', overflow: 'hidden' }}>
        <div style={{ padding: '12px 16px', borderBottom: '1px solid var(--panel-border)', display: 'flex', alignItems: 'center', justifyContent: 'space-between', backgroundColor: 'var(--bg-subtle)' }}>
          <div style={{ display: 'flex', alignItems: 'center', gap: '10px' }}>
            <Network size={16} color="var(--accent-blue)" />
            <span style={{ fontWeight: 600, fontSize: '13px', textTransform: 'uppercase', letterSpacing: '0.05em', color: 'var(--text-secondary)' }}>
              Topological Security Graph & Attack Paths
            </span>
          </div>
          <div style={{ display: 'flex', alignItems: 'center', gap: '8px' }}>
            <button onClick={fetchGraphData} className="btn btn-secondary">
              <RefreshCw size={12} />
              <span>Refresh Topology</span>
            </button>
          </div>
        </div>

        {/* Legend */}
        <div style={{ display: 'flex', gap: '16px', padding: '8px 16px', background: 'var(--panel-bg)', borderBottom: '1px solid var(--panel-border-subtle)', fontSize: '11px', color: 'var(--text-secondary)' }}>
          <div style={{ display: 'flex', alignItems: 'center', gap: '6px' }}>
            <span style={{ width: 10, height: 10, borderRadius: '50%', background: '#3b82f6', display: 'inline-block' }}></span>
            <span>Human Identity</span>
          </div>
          <div style={{ display: 'flex', alignItems: 'center', gap: '6px' }}>
            <span style={{ width: 10, height: 10, borderRadius: '50%', background: '#8b5cf6', display: 'inline-block' }}></span>
            <span>AI Agent</span>
          </div>
          <div style={{ display: 'flex', alignItems: 'center', gap: '6px' }}>
            <span style={{ width: 10, height: 10, borderRadius: '50%', background: '#14b8a6', display: 'inline-block' }}></span>
            <span>Device</span>
          </div>
          <div style={{ display: 'flex', alignItems: 'center', gap: '6px' }}>
            <span style={{ width: 10, height: 10, borderRadius: '50%', background: '#ef4444', display: 'inline-block' }}></span>
            <span>Crown Jewel (Database/Secret)</span>
          </div>
          <div style={{ display: 'flex', alignItems: 'center', gap: '6px' }}>
            <span style={{ width: 10, height: 10, borderRadius: '50%', background: '#f43f5e', display: 'inline-block' }}></span>
            <span>Threat Node</span>
          </div>
        </div>

        {/* Cytoscape Container */}
        <div ref={containerRef} style={{ flex: 1, width: '100%', background: '#090d16' }}></div>
      </div>

      {/* Selected Node Details Sidebar */}
      {selectedNode && (
        <div className="panel" style={{ display: 'flex', flexDirection: 'column', gap: '16px', overflowY: 'auto' }}>
          <div className="panel-header">
            <div className="panel-title">
              <Info size={16} color="var(--accent-blue)" />
              <span>Entity Inspector</span>
            </div>
            <button onClick={() => setSelectedNode(null)} className="btn btn-secondary" style={{ padding: '2px 6px' }}>×</button>
          </div>

          <div>
            <div style={{ fontSize: '16px', fontWeight: 700, color: 'var(--text-primary)' }}>
              {selectedNode.label}
            </div>
            <div className="mono" style={{ fontSize: '11px', color: 'var(--text-muted)' }}>
              ID: {selectedNode.id}
            </div>
          </div>

          <div style={{ display: 'flex', gap: '8px' }}>
            <span className="badge badge-medium">{selectedNode.type}</span>
            <span className={`badge ${selectedNode.classification === 'CRITICAL' ? 'badge-critical' : 'badge-low'}`}>
              {selectedNode.classification || 'INTERNAL'}
            </span>
          </div>

          <div style={{ borderTop: '1px solid var(--panel-border)', paddingTop: '12px' }}>
            <div style={{ fontSize: '11px', fontWeight: 600, color: 'var(--text-secondary)', textTransform: 'uppercase', marginBottom: '8px' }}>
              Attributes
            </div>
            <pre className="mono" style={{ background: 'var(--bg-subtle)', padding: '10px', borderRadius: 'var(--radius-sm)', fontSize: '11px', color: 'var(--text-secondary)', overflowX: 'auto' }}>
              {JSON.stringify(selectedNode.details, null, 2)}
            </pre>
          </div>

          {/* Attack Path Analysis for this node */}
          <div style={{ borderTop: '1px solid var(--panel-border)', paddingTop: '12px' }}>
            <div style={{ fontSize: '11px', fontWeight: 600, color: 'var(--accent-amber)', textTransform: 'uppercase', marginBottom: '8px', display: 'flex', alignItems: 'center', gap: '6px' }}>
              <Crosshair size={14} />
              <span>Attack Path Reachability</span>
            </div>
            <div style={{ fontSize: '12px', color: 'var(--text-secondary)' }}>
              Reachable attack path transitions to crown-jewel assets evaluated across topology.
            </div>
          </div>
        </div>
      )}
    </div>
  );
};
