'use client';

import { useState, useEffect, useRef, useCallback } from 'react';
import dynamic from 'next/dynamic';
import NavBar from '@/components/dashboard/NavBar';

const AnomalyChart = dynamic(
  () => import('@/components/dashboard/AnomalyChart'),
  { ssr: false }
);

// ─── Types ────────────────────────────────────────────────────────────────────

type Severity = 'CRITICAL' | 'HIGH' | 'MEDIUM' | 'LOW' | 'INFO';

interface StreamEvent {
  id: string;
  timestamp: string;
  severity: Severity;
  label: string;
  sourceIp: string;
  destIp: string;
  techniqueId: string;
  tactic: string;
  protocol: string;
  anomalyScore: number;
  features: {
    pkt_size_mean: number;
    flow_bytes_per_sec: number;
    iat_mean: number;
    flow_duration: number;
  };
}

type AnomalyPoint = {
  timestamp: string;
  score: number;
  label: string;
  severity: Severity;
};

// ─── Style maps ───────────────────────────────────────────────────────────────

const SEV_BADGE: Record<Severity, string> = {
  CRITICAL: 'bg-red-500/20 text-red-400 border-red-500/30',
  HIGH:     'bg-orange-500/20 text-orange-400 border-orange-500/30',
  MEDIUM:   'bg-yellow-500/20 text-yellow-400 border-yellow-500/30',
  LOW:      'bg-green-500/20 text-green-400 border-green-500/30',
  INFO:     'bg-blue-500/20 text-blue-400 border-blue-500/30',
};

const SEV_ROW: Record<Severity, string> = {
  CRITICAL: 'bg-red-500/5 border-l-red-500',
  HIGH:     'bg-orange-500/5 border-l-orange-500',
  MEDIUM:   'bg-yellow-500/5 border-l-yellow-500',
  LOW:      'bg-green-500/5 border-l-green-500',
  INFO:     'bg-blue-500/5 border-l-blue-500',
};

// ─── Client-side mock SSE (fallback when API unavailable) ──────────────────────

const _MOCK_POOL: Omit<StreamEvent, 'id' | 'timestamp' | 'anomalyScore' | 'features'>[] = [
  { severity: 'CRITICAL', label: 'DDoS Flood',         sourceIp: '203.0.113.12', destIp: '10.100.1.5',   techniqueId: 'T1498', tactic: 'Impact',           protocol: 'TCP'    },
  { severity: 'HIGH',     label: 'SSH Brute Force',    sourceIp: '203.0.113.44', destIp: '192.168.1.20', techniqueId: 'T1110', tactic: 'Cred Access',      protocol: 'TCP'    },
  { severity: 'CRITICAL', label: 'Ransomware Staged',  sourceIp: '172.16.1.8',   destIp: '10.100.2.1',   techniqueId: 'T1486', tactic: 'Impact',           protocol: 'TCP'    },
  { severity: 'HIGH',     label: 'Lateral Movement',   sourceIp: '192.168.5.12', destIp: '10.100.3.4',   techniqueId: 'T1021', tactic: 'Lateral Movement', protocol: 'TCP'    },
  { severity: 'MEDIUM',   label: 'Port Scan',          sourceIp: '203.0.113.88', destIp: '192.168.0.0',  techniqueId: 'T1046', tactic: 'Reconnaissance',   protocol: 'UDP'    },
  { severity: 'MEDIUM',   label: 'IoT Spoofing',       sourceIp: '172.16.2.5',   destIp: '172.16.1.2',   techniqueId: 'T1036', tactic: 'Defense Evasion',  protocol: 'UDP'    },
  { severity: 'HIGH',     label: 'C2 Exfiltration',    sourceIp: '10.100.1.15',  destIp: '203.0.113.99', techniqueId: 'T1041', tactic: 'Exfiltration',     protocol: 'HTTPS'  },
  { severity: 'CRITICAL', label: 'OT Injection',       sourceIp: '192.168.3.7',  destIp: '10.100.4.1',   techniqueId: 'T1213', tactic: 'Collection',       protocol: 'MODBUS' },
  { severity: 'LOW',      label: 'Anomalous DNS',      sourceIp: '192.168.2.11', destIp: '8.8.8.8',      techniqueId: 'T1071', tactic: 'C2',               protocol: 'DNS'    },
  { severity: 'INFO',     label: 'Baseline Traffic',   sourceIp: '192.168.1.5',  destIp: '192.168.1.1',  techniqueId: 'N/A',   tactic: 'N/A',              protocol: 'TCP'    },
];

const _SEV_SCORE: Record<string, number> = { CRITICAL: 0.95, HIGH: 0.78, MEDIUM: 0.55, LOW: 0.32, INFO: 0.08 };

function _mockEvent(): StreamEvent {
  const base = _MOCK_POOL[Math.floor(Math.random() * _MOCK_POOL.length)];
  const score = _SEV_SCORE[base.severity] + (Math.random() - 0.5) * 0.12;
  return {
    ...base,
    id:           Math.random().toString(36).slice(2, 10),
    timestamp:    new Date().toISOString(),
    anomalyScore: Math.min(1, Math.max(0, Math.round(score * 1000) / 1000)),
    features: {
      pkt_size_mean:      Math.round(Math.random() * 1340 + 60),
      flow_bytes_per_sec: Math.round(Math.random() * 5000000 + 5000),
      iat_mean:           Math.round(Math.random() * 500 + 1) / 1000,
      flow_duration:      Math.round((Math.random() * 30 + 0.05) * 100) / 100,
    },
  };
}

// ─── Feature Heatmap ─────────────────────────────────────────────────────────

function FeatureHeatmap({ event }: { event: StreamEvent | null }) {
  if (!event) return (
    <div className="flex items-center justify-center h-24 text-white/20 text-xs">
      Select an event to inspect features
    </div>
  );

  const features = [
    { name: 'Pkt Size',       value: event.features.pkt_size_mean,      max: 1500 },
    { name: 'Bytes/sec',      value: event.features.flow_bytes_per_sec, max: 5_000_000 },
    { name: 'IAT Mean',       value: event.features.iat_mean * 1000,    max: 500 },
    { name: 'Flow Duration',  value: event.features.flow_duration,      max: 30 },
    { name: 'Anomaly Score',  value: event.anomalyScore * 100,          max: 100 },
  ];

  return (
    <div className="space-y-2">
      {features.map(f => {
        const pct = Math.min(100, (f.value / f.max) * 100);
        const isHigh = pct > 75;
        return (
          <div key={f.name}>
            <div className="flex justify-between text-[10px] mb-0.5">
              <span className="text-white/40">{f.name}</span>
              <span className={`font-mono ${isHigh ? 'text-orange-400' : 'text-white/50'}`}>
                {f.value < 1 ? f.value.toFixed(3) : Math.round(f.value).toLocaleString()}
              </span>
            </div>
            <div className="h-1 rounded-full bg-white/8 overflow-hidden">
              <div
                className="h-full rounded-full transition-all duration-500"
                style={{
                  width: `${pct}%`,
                  background: isHigh
                    ? 'linear-gradient(90deg, #ff9500, #ff2d55)'
                    : 'linear-gradient(90deg, #0a84ff, #bf5af2)',
                }}
              />
            </div>
          </div>
        );
      })}
    </div>
  );
}

// ─── Filter Bar ───────────────────────────────────────────────────────────────

const SEVS:     Severity[] = ['CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'INFO'];
const TACTICS = ['ALL', 'Impact', 'Cred Access', 'Lateral Movement', 'Reconnaissance', 'Defense Evasion', 'Exfiltration', 'Collection', 'C2'];
const PROTOCOLS = ['ALL', 'TCP', 'UDP', 'HTTPS', 'DNS', 'MODBUS'];

interface Filters {
  severity: Set<Severity>;
  tactic: string;
  protocol: string;
  onlyAnomalies: boolean;
}

function FilterBar({ filters, onChange }: { filters: Filters; onChange: (f: Filters) => void }) {
  const toggleSev = (s: Severity) => {
    const next = new Set(filters.severity);
    next.has(s) ? next.delete(s) : next.add(s);
    onChange({ ...filters, severity: next });
  };

  return (
    <div className="flex items-center gap-3 flex-wrap">
      {/* Severity toggles */}
      <div className="flex gap-1">
        {SEVS.map(s => (
          <button
            key={s}
            id={`sev-filter-${s.toLowerCase()}`}
            onClick={() => toggleSev(s)}
            className={`text-[10px] px-2 py-0.5 rounded-full border transition-all ${
              filters.severity.has(s)
                ? `${SEV_BADGE[s]} border`
                : 'border-white/10 text-white/25 hover:text-white/50'
            }`}
          >
            {s.slice(0, 4)}
          </button>
        ))}
      </div>

      <div className="w-px h-4 bg-white/10" />

      {/* Protocol filter */}
      <select
        id="protocol-filter"
        value={filters.protocol}
        onChange={e => onChange({ ...filters, protocol: e.target.value })}
        className="text-[10px] bg-white/5 border border-white/10 rounded px-2 py-1 text-white/50 outline-none"
      >
        {PROTOCOLS.map(p => <option key={p} value={p}>{p}</option>)}
      </select>

      {/* Tactic filter */}
      <select
        id="tactic-filter"
        value={filters.tactic}
        onChange={e => onChange({ ...filters, tactic: e.target.value })}
        className="text-[10px] bg-white/5 border border-white/10 rounded px-2 py-1 text-white/50 outline-none"
      >
        {TACTICS.map(t => <option key={t} value={t}>{t}</option>)}
      </select>

      {/* Anomalies only */}
      <label className="flex items-center gap-1.5 cursor-pointer">
        <input
          type="checkbox"
          id="anomalies-only"
          checked={filters.onlyAnomalies}
          onChange={e => onChange({ ...filters, onlyAnomalies: e.target.checked })}
          className="w-3 h-3 accent-blue-500"
        />
        <span className="text-[10px] text-white/40">Anomalies only</span>
      </label>
    </div>
  );
}

// ─── Event Row ────────────────────────────────────────────────────────────────

function EventRow({
  event,
  isNew,
  selected,
  onClick,
}: {
  event: StreamEvent;
  isNew: boolean;
  selected: boolean;
  onClick: () => void;
}) {
  const s = SEV_ROW[event.severity];
  return (
    <div
      onClick={onClick}
      className={`
        grid grid-cols-[auto_1fr_auto_auto_auto] gap-3 items-center
        px-3 py-2 rounded-lg border-l-2 cursor-pointer transition-all duration-300
        ${s} ${selected ? 'ring-1 ring-blue-500/40 bg-blue-500/5' : 'hover:bg-white/[0.03]'}
        ${isNew ? 'animate-fade-slide' : ''}
      `}
    >
      {/* Severity badge */}
      <span className={`text-[9px] font-bold px-1.5 py-0.5 rounded border ${SEV_BADGE[event.severity]} shrink-0`}>
        {event.severity.slice(0, 4)}
      </span>

      {/* Label + IPs */}
      <div className="min-w-0">
        <p className="text-white/85 text-xs truncate">{event.label}</p>
        <p className="text-white/30 text-[10px] font-mono">{event.sourceIp} → {event.destIp}</p>
      </div>

      {/* Protocol */}
      <span className="text-[10px] text-white/30 font-mono shrink-0">{event.protocol}</span>

      {/* Anomaly score */}
      <div className="flex flex-col items-end shrink-0">
        <span className={`text-xs font-mono font-bold ${
          event.anomalyScore > 0.7 ? 'text-red-400' : event.anomalyScore > 0.4 ? 'text-yellow-400' : 'text-green-400'
        }`}>
          {event.anomalyScore.toFixed(3)}
        </span>
        <div className="w-14 h-0.5 rounded-full bg-white/10 mt-1">
          <div
            className="h-full rounded-full"
            style={{
              width: `${event.anomalyScore * 100}%`,
              background: event.anomalyScore > 0.7 ? '#ff2d55' : event.anomalyScore > 0.4 ? '#ffcc00' : '#34c759',
            }}
          />
        </div>
      </div>

      {/* MITRE tag */}
      {event.techniqueId !== 'N/A' && (
        <span className="text-[9px] text-blue-400/60 font-mono shrink-0">{event.techniqueId}</span>
      )}
    </div>
  );
}

// ─── Page ─────────────────────────────────────────────────────────────────────

export default function DetectPage() {
  const [role, setRole]             = useState<'CISO' | 'SOC'>('SOC');
  const [events, setEvents]         = useState<StreamEvent[]>([]);
  const [newIds, setNewIds]         = useState<Set<string>>(new Set());
  const [selectedEvent, setSelectedEvent] = useState<StreamEvent | null>(null);
  const [paused, setPaused]         = useState(false);
  const [apiMode, setApiMode]       = useState(false);
  const [filters, setFilters]       = useState<Filters>({
    severity: new Set<Severity>(['CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'INFO']),
    tactic: 'ALL',
    protocol: 'ALL',
    onlyAnomalies: false,
  });

  const eventsRef  = useRef(events);
  const pausedRef  = useRef(paused);
  eventsRef.current = events;
  pausedRef.current = paused;

  const addEvent = useCallback((evt: StreamEvent) => {
    if (pausedRef.current) return;
    setNewIds(prev => new Set(prev).add(evt.id));
    setEvents(prev => [evt, ...prev].slice(0, 200));
    setTimeout(() => setNewIds(prev => { const n = new Set(prev); n.delete(evt.id); return n; }), 600);
  }, []);

  // Try SSE from Flask; fall back to mock interval with a watchdog for buffered/stuck connections
  useEffect(() => {
    let es: EventSource | null = null;
    let mockTimer: ReturnType<typeof setTimeout> | null = null;
    let watchdogTimer: ReturnType<typeof setTimeout> | null = null;
    let fallbackToMockActive = false;

    const startMockStream = () => {
      if (fallbackToMockActive) return;
      fallbackToMockActive = true;
      setApiMode(false);
      if (es) {
        es.close();
        es = null;
      }
      
      const tick = () => {
        addEvent(_mockEvent());
        mockTimer = setTimeout(tick, 2000 + Math.random() * 1200);
      };
      tick();
    };

    const resetWatchdog = () => {
      if (watchdogTimer) clearTimeout(watchdogTimer);
      if (fallbackToMockActive) return;
      
      // SSE should push events every ~2.5s. If no event in 6 seconds, fall back.
      watchdogTimer = setTimeout(() => {
        console.warn("SSE stream watchdog timed out. Falling back to mock data stream.");
        startMockStream();
      }, 6000);
    };

    try {
      es = new EventSource('/api/detect/stream');
      
      es.onopen = () => {
        setApiMode(true);
        resetWatchdog();
      };
      
      es.onmessage = (e) => {
        try {
          addEvent(JSON.parse(e.data));
          resetWatchdog();
        } catch (err) {
          console.error("Error parsing SSE event data:", err);
        }
      };
      
      es.onerror = () => {
        console.warn("SSE connection error. Triggering fallback.");
        startMockStream();
      };
      
      // Start the initial watchdog in case onopen doesn't fire or connection stalls immediately
      resetWatchdog();
      
    } catch (e) {
      console.warn("Failed to initialize EventSource. Falling back to mock stream.", e);
      startMockStream();
    }

    return () => {
      if (es) es.close();
      if (mockTimer) clearTimeout(mockTimer);
      if (watchdogTimer) clearTimeout(watchdogTimer);
    };
  }, [addEvent]);

  // Seed initial events
  useEffect(() => {
    setEvents(Array.from({ length: 20 }, _mockEvent));
  }, []);

  // Chart data (last 60 events)
  const chartPoints: AnomalyPoint[] = events
    .slice(0, 60)
    .reverse()
    .map(e => ({ timestamp: e.timestamp, score: e.anomalyScore, label: e.label, severity: e.severity }));

  // Filtered events
  const filtered = events.filter(e => {
    if (!filters.severity.has(e.severity)) return false;
    if (filters.protocol !== 'ALL' && e.protocol !== filters.protocol) return false;
    if (filters.tactic   !== 'ALL' && e.tactic   !== filters.tactic)   return false;
    if (filters.onlyAnomalies && e.anomalyScore <= 0.7)                 return false;
    return true;
  });

  // Counts
  const counts = events.reduce((acc, e) => {
    acc[e.severity] = (acc[e.severity] ?? 0) + 1;
    return acc;
  }, {} as Record<string, number>);

  const anomalyRate = events.length
    ? ((events.filter(e => e.anomalyScore > 0.7).length / events.length) * 100).toFixed(1)
    : '0.0';

  return (
    <div className="h-screen flex flex-col bg-[#060d1a] overflow-hidden">
      <div className="pointer-events-none fixed inset-0">
        <div className="absolute top-0 right-1/3 w-96 h-96 rounded-full bg-violet-600/8 blur-3xl" />
        <div className="absolute bottom-0 left-1/3 w-96 h-96 rounded-full bg-blue-600/8 blur-3xl" />
      </div>

      <NavBar role={role} onRoleChange={setRole} />

      <div className="flex-1 flex flex-col gap-3 p-3 overflow-hidden min-h-0">

        {/* Top metrics strip */}
        <div className="flex items-center gap-3 shrink-0">
          {[
            { label: 'Events Captured', value: events.length,                            color: 'text-blue-400'   },
            { label: 'Anomalies (>0.7)', value: events.filter(e => e.anomalyScore > 0.7).length, color: 'text-red-400'    },
            { label: 'Anomaly Rate',    value: `${anomalyRate}%`,                        color: 'text-orange-400' },
            { label: 'CRITICAL Events', value: counts['CRITICAL'] ?? 0,                  color: 'text-red-400'    },
            { label: 'HIGH Events',     value: counts['HIGH'] ?? 0,                      color: 'text-orange-400' },
          ].map(m => (
            <div key={m.label} className="flex-1 rounded-xl border border-white/8 bg-white/[0.03] p-3 text-center">
              <p className={`text-xl font-bold font-mono ${m.color}`}>{m.value}</p>
              <p className="text-[10px] text-white/30 uppercase tracking-wider">{m.label}</p>
            </div>
          ))}

          {/* Controls */}
          <div className="flex gap-2 shrink-0">
            <button
              id="btn-pause-feed"
              onClick={() => setPaused(p => !p)}
              className={`px-3 py-2 rounded-lg border text-xs font-semibold transition-all ${
                paused
                  ? 'bg-green-600/20 border-green-500/30 text-green-300'
                  : 'bg-yellow-600/20 border-yellow-500/30 text-yellow-300'
              }`}
            >
              {paused ? '▶ Resume' : '⏸ Pause'}
            </button>
            <button
              id="btn-clear-feed"
              onClick={() => setEvents([])}
              className="px-3 py-2 rounded-lg border border-white/10 text-xs text-white/40 hover:text-white/70 transition-all"
            >
              🗑 Clear
            </button>
          </div>

          {/* Mode indicator */}
          <div className={`flex items-center gap-1.5 px-2 py-1 rounded-md border text-[10px] font-mono shrink-0 ${
            apiMode
              ? 'bg-green-500/10 border-green-500/20 text-green-400'
              : 'bg-yellow-500/10 border-yellow-500/20 text-yellow-400'
          }`}>
            <div className={`w-1.5 h-1.5 rounded-full animate-pulse ${apiMode ? 'bg-green-400' : 'bg-yellow-400'}`} />
            {apiMode ? 'SSE' : 'MOCK'}
          </div>
        </div>

        {/* Main content */}
        <div className="flex-1 grid grid-cols-12 gap-3 min-h-0">

          {/* LEFT + CENTER: Chart + event log */}
          <div className="col-span-9 flex flex-col gap-3 min-h-0">

            {/* Anomaly scatter chart */}
            <div className="shrink-0 rounded-2xl border border-white/8 bg-white/[0.03] backdrop-blur-md">
              <div className="flex items-center justify-between px-4 py-2.5 border-b border-white/6">
                <div className="flex items-center gap-2">
                  <span className="text-white/60 text-sm">📈</span>
                  <span className="text-white/70 text-xs font-semibold uppercase tracking-wider">
                    Anomaly Score Timeline
                  </span>
                </div>
                <span className="text-[10px] font-mono text-white/30">
                  Threshold: 0.700 · Last {chartPoints.length} events
                </span>
              </div>
              <div className="p-2">
                <AnomalyChart points={chartPoints} height={160} />
              </div>
            </div>

            {/* Filter bar */}
            <div className="shrink-0 flex items-center gap-3 px-4 py-2 rounded-xl border border-white/6 bg-white/[0.02]">
              <span className="text-white/30 text-[10px] uppercase tracking-wider shrink-0">Filters</span>
              <FilterBar filters={filters} onChange={setFilters} />
              <span className="ml-auto text-[10px] text-white/25 shrink-0">
                {filtered.length} / {events.length} events
              </span>
            </div>

            {/* Event log */}
            <div className="flex-1 rounded-2xl border border-white/8 bg-white/[0.03] backdrop-blur-md overflow-hidden flex flex-col min-h-0">
              <div className="flex items-center gap-2 px-4 py-2.5 border-b border-white/6 bg-white/[0.02] shrink-0">
                <div className="w-2 h-2 rounded-full bg-green-400 animate-pulse" />
                <span className="text-white/70 text-xs font-semibold uppercase tracking-wider">
                  Live Event Log
                </span>
                <div className="ml-auto flex items-center gap-2">
                  {(['CRITICAL', 'HIGH', 'MEDIUM', 'LOW'] as Severity[]).map(s => (
                    <span key={s} className={`text-[10px] px-1.5 py-0.5 rounded border ${SEV_BADGE[s]}`}>
                      {counts[s] ?? 0}
                    </span>
                  ))}
                </div>
              </div>

              {/* Column headers */}
              <div className="grid grid-cols-[auto_1fr_auto_auto_auto] gap-3 px-3 py-1.5 border-b border-white/5 shrink-0">
                {['Severity', 'Event / IPs', 'Protocol', 'Score', 'MITRE'].map(h => (
                  <span key={h} className="text-[9px] text-white/25 uppercase tracking-wider">{h}</span>
                ))}
              </div>

              <div className="flex-1 overflow-y-auto space-y-1 p-2 scrollbar-thin scrollbar-track-transparent scrollbar-thumb-white/10">
                {filtered.length === 0 ? (
                  <div className="flex items-center justify-center h-24 text-white/20 text-xs">
                    No events match current filters
                  </div>
                ) : (
                  filtered.map(e => (
                    <EventRow
                      key={e.id}
                      event={e}
                      isNew={newIds.has(e.id)}
                      selected={selectedEvent?.id === e.id}
                      onClick={() => setSelectedEvent(prev => prev?.id === e.id ? null : e)}
                    />
                  ))
                )}
              </div>
            </div>
          </div>

          {/* RIGHT: Inspector */}
          <aside className="col-span-3 flex flex-col gap-3 min-h-0 overflow-y-auto scrollbar-thin scrollbar-track-transparent scrollbar-thumb-white/10">

            {/* Feature heatmap */}
            <div className="rounded-2xl border border-white/8 bg-white/[0.03] backdrop-blur-md shrink-0">
              <div className="flex items-center gap-2 px-4 py-2.5 border-b border-white/6 bg-white/[0.02]">
                <span className="text-white/60 text-sm">🔬</span>
                <span className="text-white/70 text-xs font-semibold uppercase tracking-wider">
                  Feature Inspector
                </span>
              </div>
              <div className="p-3">
                <FeatureHeatmap event={selectedEvent} />
              </div>
            </div>

            {/* Event detail */}
            {selectedEvent && (
              <div className="rounded-2xl border border-white/8 bg-white/[0.03] backdrop-blur-md shrink-0">
                <div className="flex items-center gap-2 px-4 py-2.5 border-b border-white/6 bg-white/[0.02]">
                  <span className="text-white/60 text-sm">📋</span>
                  <span className="text-white/70 text-xs font-semibold uppercase tracking-wider">Event Detail</span>
                </div>
                <div className="p-3 space-y-2 text-[10px] font-mono">
                  {[
                    ['ID',          selectedEvent.id],
                    ['Label',       selectedEvent.label],
                    ['Source',      selectedEvent.sourceIp],
                    ['Destination', selectedEvent.destIp],
                    ['Protocol',    selectedEvent.protocol],
                    ['Tactic',      selectedEvent.tactic],
                    ['Technique',   selectedEvent.techniqueId],
                    ['Timestamp',   new Date(selectedEvent.timestamp).toLocaleTimeString()],
                  ].map(([k, v]) => (
                    <div key={k} className="flex justify-between gap-2">
                      <span className="text-white/30">{k}</span>
                      <span className="text-white/65 text-right truncate">{v}</span>
                    </div>
                  ))}
                  <div className="pt-1 border-t border-white/8">
                    <div className="flex justify-between">
                      <span className="text-white/30">Anomaly Score</span>
                      <span className={`font-bold ${
                        selectedEvent.anomalyScore > 0.7 ? 'text-red-400' :
                        selectedEvent.anomalyScore > 0.4 ? 'text-yellow-400' : 'text-green-400'
                      }`}>
                        {selectedEvent.anomalyScore.toFixed(4)}
                        {selectedEvent.anomalyScore > 0.7 ? ' ⚠' : ''}
                      </span>
                    </div>
                  </div>
                </div>
              </div>
            )}

            {/* MITRE mapping legend */}
            <div className="rounded-2xl border border-white/8 bg-white/[0.03] backdrop-blur-md">
              <div className="flex items-center gap-2 px-4 py-2.5 border-b border-white/6 bg-white/[0.02]">
                <span className="text-white/60 text-sm">🎯</span>
                <span className="text-white/70 text-xs font-semibold uppercase tracking-wider">MITRE Tactic Counts</span>
              </div>
              <div className="p-3 space-y-1.5">
                {TACTICS.filter(t => t !== 'ALL').map(tactic => {
                  const count = events.filter(e => e.tactic === tactic).length;
                  if (count === 0) return null;
                  return (
                    <div key={tactic} className="flex items-center gap-2">
                      <span className="text-white/40 text-[10px] w-32 truncate">{tactic}</span>
                      <div className="flex-1 h-1 bg-white/8 rounded-full overflow-hidden">
                        <div
                          className="h-full bg-blue-500/60 rounded-full transition-all duration-500"
                          style={{ width: `${Math.min(100, (count / Math.max(1, events.length)) * 800)}%` }}
                        />
                      </div>
                      <span className="text-white/30 text-[10px] font-mono w-6 text-right">{count}</span>
                    </div>
                  );
                })}
              </div>
            </div>
          </aside>
        </div>
      </div>
    </div>
  );
}
