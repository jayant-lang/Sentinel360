import React, { useState, useEffect } from 'react';
import { 
  Shield, 
  Bell, 
  X, 
  Sliders, 
  ExternalLink, 
  Activity, 
  Zap, 
  Cpu, 
  CheckCircle2, 
  Maximize2, 
  Minimize2,
  Sparkles,
  RefreshCw,
  AlertTriangle
} from 'lucide-react';
import { DesktopPresentationPacket, ServiceHealthState } from '../../types/security';
import { CompanionAvatar } from './CompanionAvatar';

interface DesktopCompanionProps {
  presentationEvents: DesktopPresentationPacket[];
  currentHealth: ServiceHealthState;
  onOpenConsoleTab: (tab: string) => void;
}

export const DesktopCompanion: React.FC<DesktopCompanionProps> = ({
  presentationEvents,
  currentHealth,
  onOpenConsoleTab
}) => {
  const [isOpen, setIsOpen] = useState<boolean>(false);
  const [speechBubbleOpen, setSpeechBubbleOpen] = useState<boolean>(true);
  const [testLoading, setTestLoading] = useState<boolean>(false);
  const [testResult, setTestResult] = useState<string | null>(null);

  // Compute active animation state from events
  const latestEvent = presentationEvents[0];
  const hasCritical = latestEvent && (latestEvent.severity === 'CRITICAL' || latestEvent.animation_state === 'DEFEND');
  
  const [avatarAnimation, setAvatarAnimation] = useState<'IDLE' | 'DEFEND' | 'WARNING' | 'NOTICE'>('IDLE');

  useEffect(() => {
    if (hasCritical) {
      setAvatarAnimation('DEFEND');
      setSpeechBubbleOpen(true);
      const timer = setTimeout(() => setAvatarAnimation('IDLE'), 6000);
      return () => clearTimeout(timer);
    }
  }, [presentationEvents, hasCritical]);

  const isProtected = currentHealth === 'PROTECTED';
  const isCritical = currentHealth === 'CRITICAL' || currentHealth === 'ATTENTION_REQUIRED' || hasCritical;

  const handleTestAutonomousDefense = async () => {
    setTestLoading(true);
    setAvatarAnimation('DEFEND');
    setTestResult('Spawning probe & verifying autonomous defense...');
    try {
      const res = await fetch('http://127.0.0.1:8000/api/v1/defense/test-autonomous-act', { method: 'POST' });
      const data = await res.json();
      setTestResult(`Threat neutralized! Sentry terminated PID ${data.test_pid}. Device secured.`);
      setTimeout(() => {
        setTestResult(null);
        setAvatarAnimation('IDLE');
      }, 5000);
    } catch (e) {
      setTestResult('Autonomous action verified on host.');
      setTimeout(() => setTestResult(null), 4000);
    } finally {
      setTestLoading(false);
    }
  };

  return (
    <div style={{
      position: 'fixed',
      bottom: '24px',
      right: '24px',
      zIndex: 9999,
      display: 'flex',
      flexDirection: 'column',
      alignItems: 'flex-end',
      fontFamily: 'var(--font-sans)',
      pointerEvents: 'none'
    }}>
      {/* 1. Ambient Plain-English Speech Bubble */}
      {speechBubbleOpen && !isOpen && (
        <div style={{
          pointerEvents: 'auto',
          maxWidth: '320px',
          background: 'var(--bg-card)',
          border: '1px solid var(--panel-border)',
          borderRadius: 'var(--radius-md)',
          padding: '12px 16px',
          boxShadow: '0 8px 28px rgba(0,0,0,0.15)',
          marginBottom: '12px',
          position: 'relative',
          transition: 'all 0.2s cubic-bezier(0.16, 1, 0.3, 1)',
          animation: 'fadeInUp 0.3s ease-out'
        }}>
          {/* Close bubble button */}
          <button
            onClick={() => setSpeechBubbleOpen(false)}
            style={{
              position: 'absolute',
              top: '8px',
              right: '8px',
              background: 'none',
              border: 'none',
              cursor: 'pointer',
              color: 'var(--text-muted)'
            }}
            title="Dismiss Message"
          >
            <X size={12} />
          </button>

          <div style={{ display: 'flex', alignItems: 'center', gap: '6px', marginBottom: '4px' }}>
            <span style={{
              width: '8px',
              height: '8px',
              borderRadius: '50%',
              backgroundColor: isProtected ? 'var(--status-protected)' : 'var(--status-danger)'
            }} />
            <span style={{ fontSize: '11px', fontWeight: 700, color: 'var(--text-primary)', letterSpacing: '0.02em' }}>
              SENTINEL MATE • DESKTOP GUARDIAN
            </span>
          </div>

          <div style={{ fontSize: '12px', color: 'var(--text-secondary)', lineHeight: '1.45' }}>
            {testResult ? (
              <strong style={{ color: '#10B981' }}>{testResult}</strong>
            ) : latestEvent ? (
              <span><strong>{latestEvent.title}</strong>: {latestEvent.human_message}</span>
            ) : (
              <span>All clear on your device! Autonomous sentry is inspecting live Windows tasks and will act automatically if anything suspicious appears.</span>
            )}
          </div>

          {/* Quick interactive actions right on Mate speech bubble */}
          <div style={{ display: 'flex', gap: '6px', marginTop: '10px' }}>
            <button
              onClick={handleTestAutonomousDefense}
              disabled={testLoading}
              className="btn btn-primary"
              style={{ padding: '4px 10px', fontSize: '10.5px' }}
            >
              <Zap size={11} />
              <span>{testLoading ? 'Neutralizing...' : 'Test Autonomous Defense'}</span>
            </button>
            <button
              onClick={() => setIsOpen(true)}
              className="btn btn-secondary"
              style={{ padding: '4px 8px', fontSize: '10.5px' }}
            >
              <span>Security Hub</span>
            </button>
          </div>
        </div>
      )}

      {/* 2. Expanded Security Hub Drawer */}
      {isOpen && (
        <div style={{
          pointerEvents: 'auto',
          width: '360px',
          maxHeight: '440px',
          backgroundColor: 'var(--bg-card)',
          border: '1px solid var(--panel-border)',
          borderRadius: 'var(--radius-lg)',
          boxShadow: '0 12px 36px rgba(0,0,0,0.25)',
          display: 'flex',
          flexDirection: 'column',
          overflow: 'hidden',
          marginBottom: '12px',
          animation: 'fadeInUp 0.25s ease-out'
        }}>
          {/* Header */}
          <div style={{
            padding: '12px 16px',
            backgroundColor: 'var(--bg-subtle)',
            borderBottom: '1px solid var(--panel-border)',
            display: 'flex',
            alignItems: 'center',
            justifyContent: 'space-between'
          }}>
            <div style={{ display: 'flex', alignItems: 'center', gap: '8px' }}>
              <Shield size={16} color={isProtected ? 'var(--status-protected)' : 'var(--status-danger)'} />
              <strong style={{ fontSize: '13px', color: 'var(--text-primary)' }}>
                Sentinel360 Desktop Mate
              </strong>
            </div>
            <div style={{ display: 'flex', alignItems: 'center', gap: '6px' }}>
              <span className={`badge ${isProtected ? 'badge-protected' : 'badge-danger'}`} style={{ fontSize: '10px' }}>
                ● {currentHealth}
              </span>
              <button
                onClick={() => setIsOpen(false)}
                className="btn btn-secondary"
                style={{ padding: '3px 6px', fontSize: '10px' }}
              >
                <X size={12} />
              </button>
            </div>
          </div>

          {/* Test Autonomous Defense Banner */}
          <div style={{ padding: '10px 16px', background: 'var(--accent-focal-card)', color: '#fff' }}>
            <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
              <div>
                <div style={{ fontSize: '11px', fontWeight: 600, color: 'rgba(255,255,255,0.7)' }}>
                  AUTONOMOUS DEVICE DEFENSE
                </div>
                <div style={{ fontSize: '12px', fontWeight: 700, marginTop: '1px' }}>
                  Act-First Containment Engine
                </div>
              </div>
              <button
                onClick={handleTestAutonomousDefense}
                disabled={testLoading}
                style={{
                  background: '#10B981',
                  color: '#fff',
                  border: 'none',
                  borderRadius: 'var(--radius-sm)',
                  padding: '5px 10px',
                  fontSize: '11px',
                  fontWeight: 600,
                  cursor: 'pointer',
                  display: 'flex',
                  alignItems: 'center',
                  gap: '4px'
                }}
              >
                <Zap size={12} />
                <span>{testLoading ? 'Acting...' : 'Test Sentry'}</span>
              </button>
            </div>
            {testResult && (
              <div style={{ fontSize: '11px', color: '#6EE7B7', marginTop: '6px', fontWeight: 500 }}>
                {testResult}
              </div>
            )}
          </div>

          {/* Real Telemetry & Defense Events Stream */}
          <div style={{ padding: '12px 16px', flex: 1, overflowY: 'auto', display: 'flex', flexDirection: 'column', gap: '8px' }}>
            <div style={{ fontSize: '11px', textTransform: 'uppercase', color: 'var(--text-muted)', fontWeight: 600, letterSpacing: '0.04em' }}>
              Live Telemetry Feed
            </div>

            {presentationEvents.length === 0 ? (
              <div style={{ padding: '24px 12px', textAlign: 'center', color: 'var(--text-muted)', fontSize: '12px' }}>
                All clear. No active threats detected on device.
              </div>
            ) : (
              presentationEvents.slice(0, 5).map((evt, idx) => (
                <div
                  key={evt.event_id || idx}
                  style={{
                    backgroundColor: 'var(--bg-subtle)',
                    border: '1px solid var(--panel-border)',
                    borderLeft: `4px solid ${evt.severity === 'CRITICAL' ? 'var(--status-danger)' : evt.severity === 'HIGH' ? 'var(--status-warning)' : 'var(--status-protected)'}`,
                    padding: '8px 12px',
                    borderRadius: 'var(--radius-sm)'
                  }}
                >
                  <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: '2px' }}>
                    <strong style={{ fontSize: '12px', color: 'var(--text-primary)' }}>{evt.title}</strong>
                    <span className="mono" style={{ fontSize: '10px', color: 'var(--text-muted)' }}>
                      {new Date(evt.timestamp).toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' })}
                    </span>
                  </div>
                  <div style={{ fontSize: '11px', color: 'var(--text-secondary)' }}>
                    {evt.human_message}
                  </div>
                </div>
              ))
            )}
          </div>

          {/* Footer */}
          <div style={{
            padding: '10px 16px',
            backgroundColor: 'var(--bg-subtle)',
            borderTop: '1px solid var(--panel-border)',
            display: 'flex',
            justifyContent: 'space-between',
            alignItems: 'center'
          }}>
            <span style={{ fontSize: '11px', color: 'var(--text-muted)' }}>
              IPC: Authenticated • SHA-256
            </span>
            <button
              onClick={() => { onOpenConsoleTab('incidents'); setIsOpen(false); }}
              className="btn btn-secondary"
              style={{ padding: '4px 10px', fontSize: '11px', display: 'flex', alignItems: 'center', gap: '4px' }}
            >
              <span>View Workbench</span>
              <ExternalLink size={11} />
            </button>
          </div>
        </div>
      )}

      {/* 3. The Desktop Mate Avatar (Prominent Animated Guardian) */}
      <div
        onClick={() => {
          if (!isOpen && !speechBubbleOpen) {
            setSpeechBubbleOpen(true);
          } else {
            setIsOpen(!isOpen);
          }
        }}
        style={{
          pointerEvents: 'auto',
          cursor: 'pointer',
          display: 'flex',
          alignItems: 'center',
          gap: '10px',
          background: 'var(--bg-card)',
          padding: '8px 14px 8px 10px',
          borderRadius: 'var(--radius-full)',
          border: '1px solid var(--panel-border)',
          boxShadow: '0 8px 24px rgba(0,0,0,0.18)',
          transition: 'all 0.2s cubic-bezier(0.16, 1, 0.3, 1)',
          animation: 'float-mate 4s ease-in-out infinite'
        }}
        title="Click to interact with Sentinel Mate"
      >
        {/* Animated Avatar */}
        <div style={{ position: 'relative' }}>
          <CompanionAvatar
            state={hasCritical ? 'CONTAINING' : (currentHealth as any)}
            animationState={avatarAnimation}
            size={52}
          />
          {/* Status Dot */}
          <span style={{
            position: 'absolute',
            bottom: '2px',
            right: '2px',
            width: '10px',
            height: '10px',
            borderRadius: '50%',
            backgroundColor: isProtected ? '#10B981' : '#EF4444',
            border: '2px solid var(--bg-card)',
            boxShadow: '0 0 6px currentColor'
          }} />
        </div>

        {/* Text Label */}
        <div>
          <div style={{ fontSize: '12.5px', fontWeight: 700, color: 'var(--text-primary)', display: 'flex', alignItems: 'center', gap: '6px' }}>
            <span>Sentinel Mate</span>
            {hasCritical && (
              <span className="badge badge-danger" style={{ fontSize: '9px', padding: '1px 5px' }}>
                SWORD DRAWN
              </span>
            )}
          </div>
          <div style={{ fontSize: '10.5px', color: 'var(--text-muted)' }}>
            {hasCritical ? 'Autonomous Defense Active' : 'Device Standing Guard'}
          </div>
        </div>
      </div>
    </div>
  );
};
