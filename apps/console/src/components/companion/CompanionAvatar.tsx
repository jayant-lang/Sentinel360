import React from 'react';

interface CompanionAvatarProps {
  state: 'STARTING' | 'PROTECTED' | 'MONITORING' | 'SUSPICIOUS' | 'THREAT_DETECTED' | 'CONTAINING' | 'CONTAINED' | 'CRITICAL' | 'DEGRADED' | 'STOPPED';
  animationState: 'IDLE' | 'ANALYZING' | 'NOTICE' | 'WARNING' | 'DEFEND' | 'SUCCESS' | 'CRITICAL';
  size: number;
  reducedMotion?: boolean;
}

export const CompanionAvatar: React.FC<CompanionAvatarProps> = ({
  state,
  animationState,
  size,
  reducedMotion = false
}) => {
  const isDefending = animationState === 'DEFEND' || state === 'CONTAINING';
  const isCritical = state === 'CRITICAL' || animationState === 'CRITICAL';
  const isSuspicious = state === 'SUSPICIOUS' || animationState === 'WARNING';
  const isDegraded = state === 'DEGRADED';
  const isStopped = state === 'STOPPED';

  // State color mapping
  let primaryColor = '#3b82f6'; // Protected Blue
  let glowColor = 'rgba(59, 130, 246, 0.4)';

  if (isDefending || isCritical) {
    primaryColor = '#ef4444'; // Red
    glowColor = 'rgba(239, 68, 68, 0.6)';
  } else if (isSuspicious) {
    primaryColor = '#f59e0b'; // Amber
    glowColor = 'rgba(245, 158, 11, 0.5)';
  } else if (isDegraded) {
    primaryColor = '#d97706';
    glowColor = 'rgba(217, 119, 6, 0.3)';
  } else if (isStopped) {
    primaryColor = '#64748b';
    glowColor = 'rgba(100, 116, 139, 0.2)';
  }

  return (
    <div style={{
      width: size,
      height: size,
      position: 'relative',
      display: 'flex',
      alignItems: 'center',
      justifyContent: 'center',
      filter: `drop-shadow(0 0 ${size > 48 ? '8px' : '4px'} ${glowColor})`,
      transition: reducedMotion ? 'none' : 'transform 0.2s ease'
    }}>
      <svg
        viewBox="0 0 100 100"
        width={size}
        height={size}
        style={{
          overflow: 'visible',
          animation: (!reducedMotion && isDefending) ? 'sword-slash 0.7s infinite alternate ease-in-out' : 'none'
        }}
      >
        <defs>
          <linearGradient id="shieldGrad" x1="0%" y1="0%" x2="100%" y2="100%">
            <stop offset="0%" stopColor="#1e293b" />
            <stop offset="100%" stopColor="#0f172a" />
          </linearGradient>

          <linearGradient id="swordBlade" x1="0%" y1="0%" x2="100%" y2="100%">
            <stop offset="0%" stopColor="#ffffff" />
            <stop offset="50%" stopColor="#60a5fa" />
            <stop offset="100%" stopColor="#3b82f6" />
          </linearGradient>

          <filter id="bladeGlow" x="-50%" y="-50%" width="200%" height="200%">
            <feGaussianBlur in="SourceGraphic" stdDeviation="3" />
            <feMerge>
              <feMergeNode />
              <feMergeNode in="SourceGraphic" />
            </feMerge>
          </filter>
        </defs>

        {/* Outer Guardian Hexagon Shield Shell */}
        <polygon
          points="50,6 88,24 88,72 50,94 12,72 12,24"
          fill="url(#shieldGrad)"
          stroke={primaryColor}
          strokeWidth="4"
          strokeLinejoin="round"
        />

        {/* Inner Sentinel Eye / Core */}
        <circle
          cx="50"
          cy="48"
          r="16"
          fill="#0a0f1d"
          stroke={primaryColor}
          strokeWidth="2.5"
        />

        {/* Animated Central Pupil/Optic */}
        <circle
          cx="50"
          cy="48"
          r="7"
          fill={primaryColor}
          opacity="0.9"
        />

        {/* Ambient Orbiting Scanning Ring */}
        <circle
          cx="50"
          cy="48"
          r="23"
          fill="none"
          stroke={primaryColor}
          strokeWidth="1.2"
          strokeDasharray="8 6"
          opacity="0.6"
          style={{
            transformOrigin: '50px 48px',
            animation: !reducedMotion ? 'spin-ring 8s linear infinite' : 'none'
          }}
        />

        {/* DEFENSIVE SWORD EFFECT: Rendered prominently when CONTAINING / DEFEND */}
        {isDefending && (
          <g transform="translate(18, -12) rotate(28 50 50)" filter="url(#bladeGlow)">
            {/* Sword Blade */}
            <path
              d="M 50,5 L 53,20 L 53,75 L 50,82 L 47,75 L 47,20 Z"
              fill="url(#swordBlade)"
            />
            {/* Sword Crossguard */}
            <rect
              x="36"
              y="74"
              width="28"
              height="6"
              rx="2"
              fill="#94a3b8"
              stroke="#3b82f6"
              strokeWidth="1"
            />
            {/* Sword Hilt & Pommel */}
            <rect
              x="47"
              y="80"
              width="6"
              height="16"
              rx="1"
              fill="#1e293b"
            />
            <circle
              cx="50"
              cy="98"
              r="4"
              fill="#3b82f6"
            />
          </g>
        )}
      </svg>
    </div>
  );
};
