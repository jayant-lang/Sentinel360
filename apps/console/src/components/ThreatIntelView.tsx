import React, { useEffect, useState } from 'react';
import { Radio, ExternalLink, ShieldCheck, AlertCircle } from 'lucide-react';
import { ThreatIOC } from '../types/security';

export const ThreatIntelView: React.FC = () => {
  const [iocs, setIocs] = useState<ThreatIOC[]>([]);

  useEffect(() => {
    fetch('http://127.0.0.1:8000/api/v1/threat-intel')
      .then(r => r.json())
      .then(d => setIocs(d.iocs || []))
      .catch(err => console.error('Failed to load threat intel:', err));
  }, []);

  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: '20px' }}>
      <div className="panel">
        <div className="panel-header">
          <div className="panel-title">
            <Radio size={16} color="var(--accent-cyan)" />
            <span>Threat Intelligence Feeds & IOC Enrichment</span>
          </div>
          <span className="badge badge-low">FEEDS SYNCHRONIZED</span>
        </div>
        <div style={{ fontSize: '12px', color: 'var(--text-secondary)' }}>
          IOCs enriched with source provenance, confidence ratings, and ATT&CK mappings. Stale or low-confidence threat intelligence is automatically discounted.
        </div>
      </div>

      <div className="panel">
        <div className="panel-header">
          <div className="panel-title">
            <span>Active Indicators of Compromise (IOCs)</span>
          </div>
        </div>

        <div className="table-container">
          <table className="data-table">
            <thead>
              <tr>
                <th>Type</th>
                <th>Indicator Value</th>
                <th>Threat Actor / Malware</th>
                <th>Confidence</th>
                <th>ATT&CK Techniques</th>
                <th>Source Feed</th>
                <th>Description</th>
              </tr>
            </thead>
            <tbody>
              {iocs.map((ioc, idx) => (
                <tr key={idx}>
                  <td><span className="badge badge-medium">{ioc.ioc_type.toUpperCase()}</span></td>
                  <td className="mono" style={{ fontWeight: 600, color: 'var(--text-primary)' }}>{ioc.value}</td>
                  <td>
                    <div style={{ fontWeight: 600, color: 'var(--accent-red)' }}>{ioc.threat_actor || 'Unknown'}</div>
                    <div style={{ fontSize: '10px', color: 'var(--text-muted)' }}>{ioc.malware_family || ''}</div>
                  </td>
                  <td>
                    <span className="badge badge-high mono">{(ioc.confidence * 100).toFixed(0)}%</span>
                  </td>
                  <td>
                    <div style={{ display: 'flex', gap: '4px', flexWrap: 'wrap' }}>
                      {ioc.attack_techniques.map(t => (
                        <span key={t} className="badge badge-critical mono" style={{ fontSize: '10px' }}>{t}</span>
                      ))}
                    </div>
                  </td>
                  <td style={{ fontSize: '11px', color: 'var(--text-muted)' }}>{ioc.source}</td>
                  <td style={{ fontSize: '12px', color: 'var(--text-secondary)' }}>{ioc.description}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </div>
    </div>
  );
};
