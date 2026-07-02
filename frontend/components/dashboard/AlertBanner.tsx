'use client';

import { useEffect, useState } from 'react';
import { motion, AnimatePresence } from 'framer-motion';

// ─── Types ────────────────────────────────────────────────────────────────────

type Severity = 'CRITICAL' | 'HIGH';

export interface CriticalAlert {
  id: string;
  severity: Severity;
  label: string;
  sourceIp: string;
  destIp: string;
  techniqueId: string;
  tactic: string;
  timestamp: string;
}

interface AlertBannerProps {
  alert: CriticalAlert | null;
  onDismiss: () => void;
}

// ─── Severity styling ──────────────────────────────────────────────────────────

const STYLES: Record<Severity, {
  bg: string; border: string; icon: string; badge: string; glow: string;
}> = {
  CRITICAL: {
    bg:     'bg-red-950/90',
    border: 'border-red-500/60',
    icon:   '🚨',
    badge:  'bg-red-500/20 text-red-300 border-red-500/40',
    glow:   'shadow-[0_0_30px_rgba(255,45,85,0.3)]',
  },
  HIGH: {
    bg:     'bg-orange-950/90',
    border: 'border-orange-500/60',
    icon:   '⚠️',
    badge:  'bg-orange-500/20 text-orange-300 border-orange-500/40',
    glow:   'shadow-[0_0_30px_rgba(255,149,0,0.3)]',
  },
};

// ─── AlertBanner Component ────────────────────────────────────────────────────

export default function AlertBanner({ alert, onDismiss }: AlertBannerProps) {
  const [progress, setProgress] = useState(100);

  // Auto-dismiss after 8 seconds with progress bar countdown
  useEffect(() => {
    if (!alert) return;
    setProgress(100);

    const total   = 8000;
    const step    = 50;
    let elapsed   = 0;

    const interval = setInterval(() => {
      elapsed += step;
      setProgress(Math.max(0, 100 - (elapsed / total) * 100));
      if (elapsed >= total) onDismiss();
    }, step);

    return () => clearInterval(interval);
  }, [alert, onDismiss]);

  if (!alert) return null;

  const s = STYLES[alert.severity];

  return (
    <AnimatePresence>
      {alert && (
        <motion.div
          key={alert.id}
          initial={{ y: -80, opacity: 0 }}
          animate={{ y: 0,   opacity: 1 }}
          exit={{    y: -80, opacity: 0 }}
          transition={{ type: 'spring', stiffness: 400, damping: 28 }}
          className={`
            fixed top-14 left-1/2 -translate-x-1/2 z-50 w-[600px] max-w-[calc(100vw-2rem)]
            rounded-xl border backdrop-blur-xl overflow-hidden
            ${s.bg} ${s.border} ${s.glow}
          `}
          role="alert"
          aria-live="assertive"
          id="critical-alert-banner"
        >
          {/* Content */}
          <div className="flex items-start gap-3 px-4 py-3">
            <span className="text-xl mt-0.5 shrink-0 animate-node-danger">{s.icon}</span>

            <div className="flex-1 min-w-0">
              <div className="flex items-center gap-2 mb-1">
                <span className={`text-[10px] font-bold px-2 py-0.5 rounded-full border ${s.badge}`}>
                  {alert.severity}
                </span>
                <span className="text-white font-semibold text-sm truncate">{alert.label}</span>
              </div>
              <div className="flex items-center gap-3 text-[10px] font-mono text-white/50 flex-wrap">
                <span>{alert.sourceIp} → {alert.destIp}</span>
                {alert.techniqueId !== 'N/A' && (
                  <span className="text-blue-400/70">
                    {alert.techniqueId} · {alert.tactic}
                  </span>
                )}
                <span className="ml-auto">{new Date(alert.timestamp).toLocaleTimeString('en-US', { hour12: false })}</span>
              </div>
            </div>

            {/* Dismiss button */}
            <button
              onClick={onDismiss}
              id="alert-dismiss-btn"
              className="text-white/30 hover:text-white/80 transition-colors shrink-0 p-1 rounded"
              aria-label="Dismiss alert"
            >
              <svg viewBox="0 0 24 24" className="w-4 h-4 fill-current">
                <path d="M19 6.41L17.59 5 12 10.59 6.41 5 5 6.41 10.59 12 5 17.59 6.41 19 12 13.41 17.59 19 19 17.59 13.41 12z"/>
              </svg>
            </button>
          </div>

          {/* Progress bar */}
          <div className="h-0.5 bg-white/10">
            <div
              className={`h-full transition-all duration-50 ${
                alert.severity === 'CRITICAL' ? 'bg-red-400' : 'bg-orange-400'
              }`}
              style={{ width: `${progress}%` }}
            />
          </div>
        </motion.div>
      )}
    </AnimatePresence>
  );
}
