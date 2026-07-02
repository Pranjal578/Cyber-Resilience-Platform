'use client';

import { useState, useCallback, useRef } from 'react';
import { motion, AnimatePresence } from 'framer-motion';
import dynamic from 'next/dynamic';
import NavBar from '@/components/dashboard/NavBar';
import AlertBanner, { type CriticalAlert } from '@/components/dashboard/AlertBanner';
import ThreatFeed from '@/components/dashboard/ThreatFeed';
import AIAssistant from '@/components/dashboard/AIAssistant';
import { CISOView, SOCView } from '@/components/dashboard/MetricsPanels';

const GlobeWrapper = dynamic(
  () => import('@/components/three/GlobeWrapper'),
  { ssr: false }
);

const NetworkTopologyMini = dynamic(
  () => import('@/components/three/NetworkTopologyMini'),
  { ssr: false }
);

type Role = 'CISO' | 'SOC';

// ─── Glass Panel ──────────────────────────────────────────────────────────────

function GlassPanel({
  title, icon, children, className = '', badge,
}: {
  title: string; icon: React.ReactNode; children: React.ReactNode;
  className?: string; badge?: string;
}) {
  return (
    <div className={`flex flex-col rounded-2xl border border-white/8 bg-white/[0.03] backdrop-blur-md overflow-hidden ${className}`}>
      <div className="flex items-center gap-2 px-4 py-2.5 border-b border-white/6 bg-white/[0.02] shrink-0">
        <span className="text-white/60">{icon}</span>
        <span className="text-white/70 text-xs font-semibold uppercase tracking-wider">{title}</span>
        {badge && (
          <span className="ml-auto text-[10px] px-1.5 py-0.5 rounded bg-blue-500/20 text-blue-400 border border-blue-500/20 font-mono">
            {badge}
          </span>
        )}
      </div>
      <div className="flex-1 p-3 overflow-hidden">
        {children}
      </div>
    </div>
  );
}

// ─── Zone Health Bar (footer) ──────────────────────────────────────────────────

const ZONE_HEALTH = [
  { label: 'IT',   pct: 82, color: '#0a84ff' },
  { label: 'OT',   pct: 54, color: '#ff9500' },
  { label: 'IoT',  pct: 78, color: '#34c759' },
];

function ZoneHealthBar() {
  return (
    <div className="flex items-center gap-6">
      {ZONE_HEALTH.map(z => (
        <div key={z.label} className="flex items-center gap-2">
          <span className="text-[10px] text-white/30 font-mono w-6">{z.label}</span>
          <div className="w-20 h-1 rounded-full bg-white/8 overflow-hidden">
            <div
              className="h-full rounded-full transition-all duration-1000"
              style={{ width: `${z.pct}%`, background: z.color }}
            />
          </div>
          <span className="text-[10px] font-mono" style={{ color: z.color }}>{z.pct}%</span>
        </div>
      ))}
    </div>
  );
}

// ─── Main Dashboard Page ───────────────────────────────────────────────────────

export default function DashboardPage() {
  const [role, setRole]       = useState<Role>('SOC');
  const [alert, setAlert]     = useState<CriticalAlert | null>(null);
  const alertTimeout          = useRef<ReturnType<typeof setTimeout> | null>(null);

  // Called by ThreatFeed when a CRITICAL event arrives
  const handleCriticalEvent = useCallback((evt: CriticalAlert) => {
    if (alertTimeout.current) clearTimeout(alertTimeout.current);
    setAlert(evt);
  }, []);

  const dismissAlert = useCallback(() => setAlert(null), []);

  return (
    <div className="h-screen flex flex-col bg-[#060d1a] overflow-hidden">
      {/* Ambient glows */}
      <div className="pointer-events-none fixed inset-0 overflow-hidden">
        <div className="absolute -top-32 -left-32 w-96 h-96 rounded-full bg-blue-600/10 blur-3xl" />
        <div className="absolute top-1/2 left-1/2 -translate-x-1/2 -translate-y-1/2 w-[600px] h-[600px] rounded-full bg-violet-600/5 blur-3xl" />
        <div className="absolute -bottom-32 -right-32 w-96 h-96 rounded-full bg-cyan-600/8 blur-3xl" />
      </div>

      {/* Critical alert banner */}
      <AlertBanner alert={alert} onDismiss={dismissAlert} />

      {/* Navigation */}
      <NavBar role={role} onRoleChange={setRole} />

      {/* Main grid */}
      <main className="flex-1 grid grid-cols-12 gap-3 p-3 overflow-hidden min-h-0">

        {/* LEFT: Role-based metrics */}
        <aside className="col-span-3 overflow-y-auto scrollbar-thin scrollbar-track-transparent scrollbar-thumb-white/10">
          <AnimatePresence mode="wait">
            <motion.div
              key={role}
              initial={{ opacity: 0, x: -12 }}
              animate={{ opacity: 1, x: 0 }}
              exit={{ opacity: 0, x: 12 }}
              transition={{ duration: 0.25 }}
              className="h-full"
            >
              <GlassPanel
                title={role === 'CISO' ? 'Executive View' : 'SOC Analyst'}
                icon={role === 'CISO' ? '📊' : '🔬'}
                badge={role}
                className="min-h-full"
              >
                {role === 'CISO' ? <CISOView /> : <SOCView />}
              </GlassPanel>
            </motion.div>
          </AnimatePresence>
        </aside>

        {/* CENTER: 3D Globe + Threat Feed */}
        <section className="col-span-6 flex flex-col gap-3 min-h-0">
          <GlassPanel title="Global Threat Map" icon="🌐" badge="3D LIVE" className="flex-1 min-h-0">
            <div className="h-full -m-3">
              <GlobeWrapper />
            </div>
          </GlassPanel>
          <GlassPanel title="Threat Feed" icon="📡" className="h-52 shrink-0">
            <ThreatFeed onCriticalEvent={handleCriticalEvent} />
          </GlassPanel>
        </section>

        {/* RIGHT: AI Assistant */}
        <aside className="col-span-3 min-h-0">
          <GlassPanel title="AI Assistant" icon="🤖" badge="LIVE" className="h-full">
            <AIAssistant />
          </GlassPanel>
        </aside>
      </main>

      {/* Footer: topology mini-map + zone health + stack info */}
      <footer className="shrink-0 px-4 py-1.5 border-t border-white/5 flex items-center gap-4">
        {/* Mini 3D topology */}
        <div className="w-28 h-10 shrink-0 opacity-70 hover:opacity-100 transition-opacity">
          <NetworkTopologyMini />
        </div>

        <div className="w-px h-6 bg-white/10 shrink-0" />

        <ZoneHealthBar />

        <div className="flex-1" />

        <span className="text-white/20 text-[10px] font-mono hidden lg:block">
          CYBER RESILIENCE PLATFORM · ZERO TRUST · DEFENSE IN DEPTH
        </span>
        <span className="text-white/20 text-[10px] font-mono hidden xl:block">
          Flask · Neo4j · Elasticsearch · Isolation Forest
        </span>
      </footer>
    </div>
  );
}
