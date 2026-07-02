'use client';

import { useState, useEffect, useRef } from 'react';
import type { CriticalAlert } from '@/components/dashboard/AlertBanner';

// ─── Types ────────────────────────────────────────────────────────────────────

type Severity = 'CRITICAL' | 'HIGH' | 'MEDIUM' | 'LOW' | 'INFO';

interface ThreatEvent {
  id: string;
  timestamp: string;
  severity: Severity;
  label: string;
  sourceIp: string;
  destIp: string;
  technique: string;
  techniqueId: string;
  tactic: string;
}

// ─── Mock live feed (replace with SSE / WebSocket from Flask API) ─────────────

const ATTACK_POOL: Omit<ThreatEvent, 'id' | 'timestamp'>[] = [
  { severity: 'CRITICAL', label: 'DDoS Flood Detected',        sourceIp: '203.0.113.12', destIp: '10.100.1.5',   technique: 'Network Denial of Service',        techniqueId: 'T1498', tactic: 'Impact'            },
  { severity: 'HIGH',     label: 'SSH Brute Force',            sourceIp: '203.0.113.44', destIp: '192.168.1.20', technique: 'Brute Force',                       techniqueId: 'T1110', tactic: 'Credential Access' },
  { severity: 'CRITICAL', label: 'Ransomware Payload Staged',  sourceIp: '172.16.1.8',   destIp: '10.100.2.1',   technique: 'Data Encrypted for Impact',         techniqueId: 'T1486', tactic: 'Impact'            },
  { severity: 'HIGH',     label: 'Lateral Movement (SMB)',     sourceIp: '192.168.5.12', destIp: '10.100.3.4',   technique: 'Remote Services',                   techniqueId: 'T1021', tactic: 'Lateral Movement'  },
  { severity: 'MEDIUM',   label: 'Port Scan Detected',         sourceIp: '203.0.113.88', destIp: '192.168.0.0',  technique: 'Network Service Discovery',         techniqueId: 'T1046', tactic: 'Reconnaissance'    },
  { severity: 'MEDIUM',   label: 'IoT Spoofing Attempt',       sourceIp: '172.16.2.5',   destIp: '172.16.1.2',   technique: 'Masquerading',                      techniqueId: 'T1036', tactic: 'Defense Evasion'   },
  { severity: 'HIGH',     label: 'Data Exfiltration (C2)',     sourceIp: '10.100.1.15',  destIp: '203.0.113.99', technique: 'Exfiltration Over C2 Channel',      techniqueId: 'T1041', tactic: 'Exfiltration'      },
  { severity: 'CRITICAL', label: 'OT Protocol Injection',      sourceIp: '192.168.3.7',  destIp: '10.100.4.1',   technique: 'Data from Information Repositories',techniqueId: 'T1213', tactic: 'Collection'        },
  { severity: 'LOW',      label: 'Anomalous DNS Query',        sourceIp: '192.168.2.11', destIp: '8.8.8.8',      technique: 'DNS',                               techniqueId: 'T1071', tactic: 'C2'               },
  { severity: 'INFO',     label: 'Baseline Traffic - Normal',  sourceIp: '192.168.1.5',  destIp: '192.168.1.1',  technique: 'N/A',                               techniqueId: 'N/A',   tactic: 'N/A'              },
];

function generateEvent(): ThreatEvent {
  const base = ATTACK_POOL[Math.floor(Math.random() * ATTACK_POOL.length)];
  return {
    ...base,
    id: Math.random().toString(36).slice(2, 10),
    timestamp: new Date().toISOString(),
  };
}

// ─── Severity Styles ──────────────────────────────────────────────────────────

const SEV_STYLES: Record<Severity, { badge: string; row: string; dot: string; border: string }> = {
  CRITICAL: { badge: 'bg-red-500/20 text-red-400 border border-red-500/30',      row: 'bg-red-500/5 hover:bg-red-500/10',    dot: 'bg-red-500',    border: 'border-l-red-500'    },
  HIGH:     { badge: 'bg-orange-500/20 text-orange-400 border border-orange-500/30', row: 'bg-orange-500/5 hover:bg-orange-500/10', dot: 'bg-orange-500', border: 'border-l-orange-500' },
  MEDIUM:   { badge: 'bg-yellow-500/20 text-yellow-400 border border-yellow-500/30', row: 'bg-yellow-500/5 hover:bg-yellow-500/10', dot: 'bg-yellow-500', border: 'border-l-yellow-500' },
  LOW:      { badge: 'bg-green-500/20 text-green-400 border border-green-500/30',   row: 'bg-green-500/5 hover:bg-green-500/10',   dot: 'bg-green-500',  border: 'border-l-green-500'  },
  INFO:     { badge: 'bg-blue-500/20 text-blue-400 border border-blue-500/30',     row: 'bg-blue-500/5 hover:bg-blue-500/10',     dot: 'bg-blue-500',   border: 'border-l-blue-500'   },
};

function formatTime(iso: string): string {
  return new Date(iso).toLocaleTimeString('en-US', { hour12: false });
}

// ─── Single Alert Row ─────────────────────────────────────────────────────────

function AlertRow({ event, isNew }: { event: ThreatEvent; isNew: boolean }) {
  const s = SEV_STYLES[event.severity];

  return (
    <div
      className={`
        flex items-start gap-3 px-3 py-2.5 rounded-lg border-l-2 transition-all duration-500
        ${s.row} ${s.border}
        ${isNew ? 'opacity-0 translate-y-2 animate-[fadeSlide_0.4s_ease_forwards]' : ''}
      `}
    >
      {/* Severity dot */}
      <div className="flex flex-col items-center gap-1 pt-0.5 shrink-0">
        <div className={`w-2 h-2 rounded-full ${s.dot} ${event.severity === 'CRITICAL' ? 'animate-pulse' : ''}`} />
      </div>

      {/* Content */}
      <div className="flex-1 min-w-0">
        <div className="flex items-center gap-2 flex-wrap">
          <span className={`text-[10px] font-bold px-1.5 py-0.5 rounded ${s.badge}`}>
            {event.severity}
          </span>
          <span className="text-white/90 text-xs font-medium truncate">{event.label}</span>
        </div>
        <div className="flex items-center gap-3 mt-1 text-[10px] text-white/40 font-mono flex-wrap">
          <span>{event.sourceIp} → {event.destIp}</span>
          {event.techniqueId !== 'N/A' && (
            <span className="text-blue-400/60">{event.techniqueId} · {event.tactic}</span>
          )}
        </div>
      </div>

      {/* Time */}
      <span className="text-[10px] text-white/30 font-mono shrink-0 pt-0.5">
        {formatTime(event.timestamp)}
      </span>
    </div>
  );
}

// ─── Counts Banner ────────────────────────────────────────────────────────────

function CountBar({ events }: { events: ThreatEvent[] }) {
  const counts = events.reduce((acc, e) => {
    acc[e.severity] = (acc[e.severity] ?? 0) + 1;
    return acc;
  }, {} as Record<string, number>);

  return (
    <div className="flex items-center gap-2 px-1 py-1">
      {(['CRITICAL', 'HIGH', 'MEDIUM', 'LOW'] as Severity[]).map(sev => (
        <div key={sev} className={`flex items-center gap-1 text-[10px] px-2 py-0.5 rounded-full ${SEV_STYLES[sev].badge}`}>
          <span className="font-bold">{counts[sev] ?? 0}</span>
          <span className="opacity-70">{sev.slice(0, 3)}</span>
        </div>
      ))}
    </div>
  );
}

// ─── Main Component ───────────────────────────────────────────────────────────

interface ThreatFeedProps {
  onCriticalEvent?: (alert: CriticalAlert) => void;
}

export default function ThreatFeed({ onCriticalEvent }: ThreatFeedProps) {
  const [events, setEvents] = useState<ThreatEvent[]>([]);
  const [newIds, setNewIds] = useState<Set<string>>(new Set());
  const listRef = useRef<HTMLDivElement>(null);

  // Seed initial events on client mount to prevent SSR hydration mismatch
  useEffect(() => {
    setEvents(
      Array.from({ length: 8 }, generateEvent).sort(
        (a, b) => new Date(b.timestamp).getTime() - new Date(a.timestamp).getTime()
      )
    );
  }, []);

  useEffect(() => {
    const interval = setInterval(() => {
      const event = generateEvent();
      setNewIds(prev => new Set(prev).add(event.id));
      setEvents(prev => [event, ...prev].slice(0, 50));

      // Fire critical/high alert callback
      if ((event.severity === 'CRITICAL') && onCriticalEvent) {
        onCriticalEvent({
          id:          event.id,
          severity:    event.severity as 'CRITICAL' | 'HIGH',
          label:       event.label,
          sourceIp:    event.sourceIp,
          destIp:      event.destIp,
          techniqueId: event.techniqueId,
          tactic:      event.tactic,
          timestamp:   event.timestamp,
        });
      }

      setTimeout(() => {
        setNewIds(prev => {
          const next = new Set(prev);
          next.delete(event.id);
          return next;
        });
      }, 500);
    }, 2800);

    return () => clearInterval(interval);
  }, [onCriticalEvent]);

  return (
    <div className="flex flex-col h-full">
      {/* Header */}
      <div className="flex items-center justify-between px-1 mb-2">
        <div className="flex items-center gap-2">
          <div className="w-2 h-2 rounded-full bg-green-400 animate-pulse" />
          <span className="text-white/60 text-xs font-mono uppercase tracking-wider">Live Feed</span>
        </div>
        <CountBar events={events} />
      </div>

      {/* Feed */}
      <div
        ref={listRef}
        className="flex-1 overflow-y-auto space-y-1.5 pr-1 scrollbar-thin scrollbar-track-transparent scrollbar-thumb-white/10"
      >
        {events.map(e => (
          <AlertRow key={e.id} event={e} isNew={newIds.has(e.id)} />
        ))}
      </div>
    </div>
  );
}
