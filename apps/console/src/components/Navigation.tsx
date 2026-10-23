import React from 'react';
import { 
  Shield, 
  Activity, 
  Network, 
  AlertTriangle, 
  Sliders, 
  Cpu, 
  Bot, 
  FileCheck2, 
  ListFilter,
  Laptop,
  FlaskConical,
  Globe
} from 'lucide-react';
import { SystemHealth } from '../types/security';

interface NavigationProps {
  activeTab: string;
  setActiveTab: (tab: string) => void;
  systemHealth: SystemHealth | null;
}

export const Navigation: React.FC<NavigationProps> = ({
  activeTab,
  setActiveTab,
  systemHealth
}) => {
  const navItems = [
    { id: 'overview', label: 'Overview', icon: Activity },
    { id: 'test-lab', label: 'Security Test Lab', icon: FlaskConical },
    { id: 'ai-gateway', label: 'Demo Agent & AI Guard', icon: Shield },
    { id: 'api-lab', label: 'API Security Lab', icon: Globe },
    { id: 'agent-fleet', label: 'Agent Fleet & Ops', icon: Bot },
    { id: 'telemetry', label: 'Live Telemetry', icon: ListFilter },
    { id: 'endpoint', label: 'Endpoint & Processes', icon: Cpu },
    { id: 'graph', label: 'Security Graph', icon: Network },
    { id: 'incidents', label: 'Incident Workbench', icon: AlertTriangle },
    { id: 'policies', label: 'Policy & Kill Switch', icon: Sliders },
    { id: 'audit', label: 'Audit Ledger', icon: FileCheck2 },
  ];

  const health = systemHealth?.service_health || 'PROTECTED';
  const isProtected = health === 'PROTECTED';
  const isCritical = health === 'CRITICAL';
  const host = systemHealth?.host_telemetry;

  return (
    <aside className="sidebar">
      {/* Brand Header */}
      <div style={{ padding: '20px', borderBottom: '1px solid var(--panel-border)' }}>
        <div style={{ display: 'flex', alignItems: 'center', gap: '10px' }}>
          <div style={{
            background: 'var(--accent-focal)',
            color: '#fff',
            width: '32px',
            height: '32px',
            borderRadius: 'var(--radius-sm)',
            display: 'flex',
            alignItems: 'center',
            justifyContent: 'center',
            boxShadow: '0 2px 6px rgba(0,0,0,0.1)'
          }}>
            <Shield size={18} />
          </div>
          <div>
            <div style={{ fontWeight: 700, fontSize: '14px', letterSpacing: '0.02em', color: 'var(--text-primary)' }}>
              SENTINEL360 <span style={{ fontSize: '10px', padding: '2px 5px', background: 'var(--bg-subtle)', borderRadius: '4px', fontWeight: 600 }}>AI</span>
            </div>
            <div style={{ fontSize: '10px', color: 'var(--text-muted)', letterSpacing: '0.05em', textTransform: 'uppercase', marginTop: '1px' }}>
              Control Plane V2
            </div>
          </div>
        </div>

        {/* Status Pill */}
        <div style={{ marginTop: '16px', display: 'flex', alignItems: 'center', justifyContent: 'space-between' }}>
          <span style={{ fontSize: '11px', color: 'var(--text-secondary)', fontWeight: 500 }}>Engine Status:</span>
          <span className={`badge ${isProtected ? 'badge-protected' : isCritical ? 'badge-danger' : 'badge-warning'}`}>
            <span style={{ width: '6px', height: '6px', borderRadius: '50%', backgroundColor: 'currentColor' }} />
            {health}
          </span>
        </div>
      </div>

      {/* Nav List */}
      <nav style={{ padding: '14px 10px', flex: 1, display: 'flex', flexDirection: 'column', gap: '4px' }}>
        {navItems.map((item) => {
          const Icon = item.icon;
          const isActive = activeTab === item.id;
          return (
            <button
              key={item.id}
              onClick={() => setActiveTab(item.id)}
              style={{
                display: 'flex',
                alignItems: 'center',
                gap: '12px',
                width: '100%',
                padding: '9px 12px',
                borderRadius: 'var(--radius-sm)',
                border: 'none',
                background: isActive ? 'var(--accent-focal)' : 'transparent',
                color: isActive ? '#FFFFFF' : 'var(--text-secondary)',
                fontWeight: isActive ? 600 : 500,
                fontSize: '12.5px',
                cursor: 'pointer',
                textAlign: 'left',
                transition: 'all 0.15s cubic-bezier(0.16, 1, 0.3, 1)',
                boxShadow: isActive ? '0 2px 8px rgba(0,0,0,0.12)' : 'none'
              }}
            >
              <Icon size={16} color={isActive ? '#FFFFFF' : 'var(--icon-muted)'} />
              <span>{item.label}</span>
            </button>
          );
        })}
      </nav>

      {/* Host Details Footer Widget */}
      {host && (
        <div style={{
          padding: '14px 16px',
          borderTop: '1px solid var(--panel-border)',
          backgroundColor: 'var(--bg-subtle)',
          fontSize: '11px',
          color: 'var(--text-secondary)'
        }}>
          <div style={{ display: 'flex', alignItems: 'center', gap: '6px', marginBottom: '4px' }}>
            <Laptop size={13} color="var(--text-primary)" />
            <strong style={{ color: 'var(--text-primary)', overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap' }}>
              {host.hostname}
            </strong>
          </div>
          <div style={{ display: 'flex', justifyContent: 'space-between', color: 'var(--text-muted)', fontSize: '10.5px' }}>
            <span>{host.os_details?.os_family || 'Windows 11'}</span>
            <span>CPU: {host.cpu_percent}%</span>
          </div>
        </div>
      )}
    </aside>
  );
};
