import React, { useEffect, useState } from 'react';
import { ListFilter, RefreshCw, Search, Shield, Eye } from 'lucide-react';

export const LiveTelemetryView: React.FC = () => {
  const [events, setEvents] = useState<any[]>([]);
  const [filterClass, setFilterClass] = useState<string>('ALL');
  const [searchQuery, setSearchQuery] = useState<string>('');
  const [selectedEvent, setSelectedEvent] = useState<any>(null);

  const fetchEvents = () => {
    fetch('http://127.0.0.1:8000/api/v1/events?limit=80')
      .then(r => r.json())
      .then(d => setEvents(d.events || []))
      .catch(err => console.error('Failed to load events:', err));
  };

  useEffect(() => {
    fetchEvents();
    const interval = setInterval(fetchEvents, 3000);
    return () => clearInterval(interval);
  }, []);

  const filteredEvents = events.filter(e => {
    const matchesClass = filterClass === 'ALL' || e.resource_classification === filterClass;
    const query = searchQuery.toLowerCase();
    const matchesSearch = !query || 
      (e.actor_identity && e.actor_identity.toLowerCase().includes(query)) ||
      (e.action && e.action.toLowerCase().includes(query)) ||
      (e.target_resource && e.target_resource.toLowerCase().includes(query)) ||
      (e.event_id && e.event_id.toLowerCase().includes(query));
    return matchesClass && matchesSearch;
  });

  return (
    <div style={{ display: 'grid', gridTemplateColumns: selectedEvent ? '1fr 360px' : '1fr', gap: '16px', height: 'calc(100vh - 110px)' }}>
      {/* Main Table Column */}
      <div className="panel" style={{ display: 'flex', flexDirection: 'column', padding: 0, overflow: 'hidden' }}>
        {/* Toolbar Header */}
        <div style={{ padding: '12px 16px', borderBottom: '1px solid var(--panel-border)', backgroundColor: 'var(--bg-canvas)', display: 'flex', alignItems: 'center', justifyContent: 'space-between', gap: '12px', flexWrap: 'wrap' }}>
          <div style={{ display: 'flex', alignItems: 'center', gap: '10px' }}>
            <ListFilter size={15} color="var(--accent-active)" />
            <span style={{ fontWeight: 600, fontSize: '13px', color: 'var(--text-primary)' }}>
              Live Telemetry & Canonical Event Stream ({filteredEvents.length})
            </span>
          </div>

          <div style={{ display: 'flex', alignItems: 'center', gap: '8px' }}>
            {/* Search */}
            <div style={{ position: 'relative' }}>
              <input
                type="text"
                value={searchQuery}
                onChange={(e) => setSearchQuery(e.target.value)}
                placeholder="Filter by actor, action, resource..."
                className="form-input"
                style={{ paddingLeft: '28px', width: '220px', height: '28px', fontSize: '11px' }}
              />
              <Search size={12} color="var(--text-muted)" style={{ position: 'absolute', left: '9px', top: '8px' }} />
            </div>

            {/* Classification Filter */}
            <select
              value={filterClass}
              onChange={(e) => setFilterClass(e.target.value)}
              className="form-input"
              style={{ width: '130px', height: '28px', fontSize: '11px' }}
            >
              <option value="ALL">All Levels</option>
              <option value="PUBLIC">PUBLIC</option>
              <option value="INTERNAL">INTERNAL</option>
              <option value="CONFIDENTIAL">CONFIDENTIAL</option>
              <option value="CRITICAL">CRITICAL</option>
            </select>

            <button onClick={fetchEvents} className="btn btn-secondary" style={{ padding: '4px 8px' }}>
              <RefreshCw size={12} />
            </button>
          </div>
        </div>

        {/* Telemetry Table */}
        <div className="table-container" style={{ flex: 1, overflowY: 'auto' }}>
          <table className="data-table">
            <thead>
              <tr>
                <th>Timestamp</th>
                <th>Event ID</th>
                <th>Actor</th>
                <th>Action</th>
                <th>Target Resource</th>
                <th>Classification</th>
                <th>Risk</th>
              </tr>
            </thead>
            <tbody>
              {filteredEvents.length === 0 ? (
                <tr>
                  <td colSpan={7} style={{ textAlign: 'center', padding: '30px', color: 'var(--text-muted)' }}>
                    No events matching current filter criteria.
                  </td>
                </tr>
              ) : (
                filteredEvents.map((evt) => {
                  const isCritical = evt.risk_score >= 80;
                  const isHigh = evt.risk_score >= 60;
                  const badgeClass = isCritical ? 'badge-danger' : isHigh ? 'badge-warning' : 'badge-neutral';

                  return (
                    <tr
                      key={evt.event_id}
                      onClick={() => setSelectedEvent(evt)}
                      style={{ cursor: 'pointer', backgroundColor: selectedEvent?.event_id === evt.event_id ? 'var(--bg-table-hover)' : undefined }}
                    >
                      <td className="mono" style={{ fontSize: '11px', color: 'var(--text-muted)' }}>
                        {new Date(evt.timestamp).toLocaleTimeString()}
                      </td>
                      <td className="mono" style={{ fontSize: '11px', color: 'var(--accent-active)' }}>
                        {evt.event_id}
                      </td>
                      <td className="mono" style={{ fontWeight: 600, color: 'var(--text-primary)' }}>
                        {evt.actor_identity}
                      </td>
                      <td>
                        <span className="mono" style={{ color: 'var(--text-secondary)' }}>{evt.action}</span>
                      </td>
                      <td className="mono" style={{ fontSize: '11px', color: 'var(--text-muted)' }}>
                        {evt.target_resource}
                      </td>
                      <td>
                        <span className={`badge ${evt.resource_classification === 'CRITICAL' ? 'badge-danger' : 'badge-neutral'}`} style={{ fontSize: '10px' }}>
                          {evt.resource_classification}
                        </span>
                      </td>
                      <td>
                        <span className={`badge ${badgeClass}`} style={{ fontSize: '10px' }}>
                          {evt.risk_score}
                        </span>
                      </td>
                    </tr>
                  );
                })
              )}
            </tbody>
          </table>
        </div>
      </div>

      {/* Selected Event Forensic Inspector */}
      {selectedEvent && (
        <div className="panel" style={{ display: 'flex', flexDirection: 'column', gap: '12px', overflowY: 'auto' }}>
          <div className="panel-header">
            <div className="panel-title">
              <Eye size={14} color="var(--accent-active)" />
              <span>Event Details</span>
            </div>
            <button onClick={() => setSelectedEvent(null)} className="btn btn-secondary" style={{ padding: '2px 6px' }}>×</button>
          </div>

          <div>
            <div className="mono" style={{ fontSize: '13px', fontWeight: 700, color: 'var(--text-primary)' }}>
              {selectedEvent.event_id}
            </div>
            <div style={{ fontSize: '11px', color: 'var(--text-muted)' }}>
              Type: {selectedEvent.event_type} • Tenant: {selectedEvent.tenant_id}
            </div>
          </div>

          <div style={{ display: 'flex', gap: '8px' }}>
            <span className="badge badge-neutral">Actor: {selectedEvent.actor_identity}</span>
            <span className="badge badge-warning">Score: {selectedEvent.risk_score}</span>
          </div>

          <div>
            <div style={{ fontSize: '11px', fontWeight: 600, color: 'var(--text-secondary)', textTransform: 'uppercase', marginBottom: '6px' }}>
              Raw Canonical Record
            </div>
            <pre className="mono" style={{
              background: 'var(--bg-canvas)',
              border: '1px solid var(--panel-border)',
              padding: '10px',
              borderRadius: 'var(--radius-xs)',
              fontSize: '11px',
              color: 'var(--text-secondary)',
              maxHeight: '260px',
              overflowY: 'auto'
            }}>
              {JSON.stringify(selectedEvent, null, 2)}
            </pre>
          </div>
        </div>
      )}
    </div>
  );
};
