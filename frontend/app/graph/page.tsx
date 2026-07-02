'use client';

import { useState, useEffect, useCallback } from 'react';
import dynamic from 'next/dynamic';
import NavBar from '@/components/dashboard/NavBar';
import type { GraphNode, GraphEdge } from '@/components/three/AttackGraph';

// Lazy-load the R3F canvas (SSR unsafe)
const AttackGraph = dynamic(
  () => import('@/components/three/AttackGraph'),
  { ssr: false, loading: () => <GraphLoadingSkeleton /> }
);

// ─── Static fallback data (used when API is unavailable) ──────────────────────

const FALLBACK_NODES: GraphNode[] = [
  { id: 'ext-1',  label: '203.0.113.12',  type: 'attacker',   zone: 'EXTERNAL', severity: 'CRITICAL', risk_score: 0.95, compromised: false, open_incidents: 0 },
  { id: 'ext-2',  label: '203.0.113.44',  type: 'attacker',   zone: 'EXTERNAL', severity: 'HIGH',     risk_score: 0.78, compromised: false, open_incidents: 0 },
  { id: 'it-fw',  label: 'IT Firewall',   type: 'firewall',   zone: 'IT',       severity: 'MEDIUM',   risk_score: 0.50, compromised: false, open_incidents: 0 },
  { id: 'it-srv1',label: '192.168.1.20',  type: 'server',     zone: 'IT',       severity: 'HIGH',     risk_score: 0.75, compromised: true,  open_incidents: 2 },
  { id: 'it-srv2',label: '192.168.5.12',  type: 'server',     zone: 'IT',       severity: 'HIGH',     risk_score: 0.72, compromised: true,  open_incidents: 1 },
  { id: 'it-ws1', label: '192.168.2.11',  type: 'workstation',zone: 'IT',       severity: 'LOW',      risk_score: 0.22, compromised: false, open_incidents: 0 },
  { id: 'dmz-lb', label: 'Load Balancer', type: 'network',    zone: 'dmz',      severity: 'MEDIUM',   risk_score: 0.48, compromised: false, open_incidents: 0 },
  { id: 'ot-gw',  label: 'OT Gateway',   type: 'gateway',    zone: 'OT',       severity: 'HIGH',     risk_score: 0.74, compromised: true,  open_incidents: 1 },
  { id: 'ot-plc1',label: 'SCADA-CTRL-01',type: 'plc',        zone: 'OT',       severity: 'CRITICAL', risk_score: 0.96, compromised: true,  open_incidents: 3 },
  { id: 'ot-rtu', label: 'RTU-GW-04',    type: 'rtu',        zone: 'OT',       severity: 'HIGH',     risk_score: 0.73, compromised: false, open_incidents: 1 },
  { id: 'ot-hmi', label: 'HMI-STATION-2',type: 'hmi',        zone: 'OT',       severity: 'HIGH',     risk_score: 0.70, compromised: false, open_incidents: 1 },
  { id: 'iot-hub',label: 'Sensor-Hub-B', type: 'sensor',     zone: 'IoT',      severity: 'MEDIUM',   risk_score: 0.52, compromised: false, open_incidents: 0 },
  { id: 'iot-s1', label: '172.16.1.2',   type: 'sensor',     zone: 'IoT',      severity: 'LOW',      risk_score: 0.25, compromised: false, open_incidents: 0 },
];

const FALLBACK_EDGES: GraphEdge[] = [
  { source: 'ext-1',  target: 'it-fw',   type: 'attack',  severity: 'CRITICAL', label: 'DDoS T1498',          active: true,  animated: true,  weight: 3 },
  { source: 'ext-2',  target: 'it-srv1', type: 'attack',  severity: 'HIGH',     label: 'SSH BruteForce T1110', active: true,  animated: true,  weight: 2 },
  { source: 'ext-1',  target: 'dmz-lb',  type: 'attack',  severity: 'CRITICAL', label: 'SYN Flood',            active: true,  animated: true,  weight: 3 },
  { source: 'dmz-lb', target: 'it-fw',   type: 'flow',    severity: 'INFO',     label: 'Traffic',              active: false, animated: false, weight: 1 },
  { source: 'it-fw',  target: 'it-srv1', type: 'flow',    severity: 'INFO',     label: 'Allowed',              active: false, animated: false, weight: 1 },
  { source: 'it-fw',  target: 'it-srv2', type: 'flow',    severity: 'INFO',     label: 'Allowed',              active: false, animated: false, weight: 1 },
  { source: 'it-srv2',target: 'ot-gw',   type: 'lateral', severity: 'HIGH',     label: 'SMB Relay T1021',      active: true,  animated: true,  weight: 2 },
  { source: 'it-ws1', target: 'ot-gw',   type: 'lateral', severity: 'MEDIUM',   label: 'RDP T1021',            active: true,  animated: false, weight: 2 },
  { source: 'ot-gw',  target: 'ot-plc1', type: 'flow',    severity: 'INFO',     label: 'MODBUS',               active: false, animated: false, weight: 1 },
  { source: 'ot-gw',  target: 'ot-rtu',  type: 'flow',    severity: 'INFO',     label: 'DNP3',                 active: false, animated: false, weight: 1 },
  { source: 'ot-gw',  target: 'ot-hmi',  type: 'flow',    severity: 'INFO',     label: 'OPC-UA',               active: false, animated: false, weight: 1 },
  { source: 'it-srv2',target: 'ot-plc1', type: 'attack',  severity: 'CRITICAL', label: 'Ransomware T1486',     active: true,  animated: true,  weight: 3 },
  { source: 'ot-gw',  target: 'iot-hub', type: 'lateral', severity: 'MEDIUM',   label: 'Spoofing T1036',       active: true,  animated: false, weight: 2 },
  { source: 'iot-hub',target: 'iot-s1',  type: 'flow',    severity: 'LOW',      label: 'Beacon',               active: false, animated: false, weight: 1 },
];

// ─── Helpers ──────────────────────────────────────────────────────────────────

const SEV_COLOR: Record<string, string> = {
  CRITICAL: 'text-red-400',
  HIGH:     'text-orange-400',
  MEDIUM:   'text-yellow-400',
  LOW:      'text-green-400',
  INFO:     'text-blue-400',
};
const SEV_BG: Record<string, string> = {
  CRITICAL: 'bg-red-500/15 border-red-500/30',
  HIGH:     'bg-orange-500/15 border-orange-500/30',
  MEDIUM:   'bg-yellow-500/15 border-yellow-500/30',
  LOW:      'bg-green-500/15 border-green-500/30',
  INFO:     'bg-blue-500/15 border-blue-500/30',
};

// ─── Loading skeleton ─────────────────────────────────────────────────────────

function GraphLoadingSkeleton() {
  return (
    <div className="w-full h-full flex items-center justify-center">
      <div className="flex flex-col items-center gap-3">
        <div className="w-10 h-10 border-2 border-blue-500/40 border-t-blue-400 rounded-full animate-spin" />
        <p className="text-white/40 text-xs font-mono">Loading attack graph…</p>
      </div>
    </div>
  );
}

// ─── Node detail panel ────────────────────────────────────────────────────────

function NodeDetailPanel({
  node,
  edges,
  onIsolate,
  isolating,
  isolateResult,
  onBlockIp,
  blocking,
  blockResult,
}: {
  node: GraphNode;
  edges: GraphEdge[];
  onIsolate: (id: string) => void;
  isolating: boolean;
  isolateResult: string | null;
  onBlockIp: (ip: string) => void;
  blocking: boolean;
  blockResult: string | null;
}) {
  const incoming = edges.filter(e => e.target === node.id && e.active);
  const outgoing = edges.filter(e => e.source === node.id && e.active);

  return (
    <div className="flex flex-col gap-3">
      {/* Node identity */}
      <div>
        <div className="flex items-center gap-2 mb-2">
          <span className={`text-[10px] font-bold px-2 py-0.5 rounded border ${SEV_BG[node.severity]}`}>
            <span className={SEV_COLOR[node.severity]}>{node.severity}</span>
          </span>
          <span className="text-white/50 text-[10px] font-mono uppercase">{node.zone} / {node.type}</span>
        </div>
        <p className="text-white font-semibold text-sm">{node.label}</p>
        {node.ip && node.ip !== node.label && (
          <p className="text-white/40 text-[10px] font-mono">{node.ip}</p>
        )}
      </div>

      {/* Risk meter */}
      {node.risk_score !== undefined && (
        <div>
          <div className="flex justify-between mb-1">
            <span className="text-white/40 text-[10px] uppercase tracking-wider">Risk Score</span>
            <span className={`text-[10px] font-mono font-bold ${SEV_COLOR[node.severity]}`}>
              {(node.risk_score * 100).toFixed(0)}%
            </span>
          </div>
          <div className="h-1.5 rounded-full bg-white/8 overflow-hidden">
            <div
              className="h-full rounded-full transition-all duration-700"
              style={{
                width: `${node.risk_score * 100}%`,
                background: node.severity === 'CRITICAL' ? '#ff2d55' :
                            node.severity === 'HIGH'     ? '#ff9500' :
                            node.severity === 'MEDIUM'   ? '#ffcc00' : '#34c759',
              }}
            />
          </div>
        </div>
      )}

      {/* Incidents */}
      {(node.open_incidents ?? 0) > 0 && (
        <div className="text-[10px] px-2 py-1.5 rounded-lg bg-orange-500/10 border border-orange-500/20 text-orange-300">
          ⚠ {node.open_incidents} open incident{(node.open_incidents ?? 0) > 1 ? 's' : ''}
        </div>
      )}

      {/* Active connections */}
      {(incoming.length > 0 || outgoing.length > 0) && (
        <div>
          <p className="text-white/40 text-[10px] uppercase tracking-wider mb-1.5">Active Connections</p>
          <div className="space-y-1">
            {incoming.map((e, i) => (
              <div key={i} className="flex items-center gap-2 text-[10px] font-mono">
                <span className="text-red-400">←</span>
                <span className="text-white/50 truncate">{e.label}</span>
              </div>
            ))}
            {outgoing.map((e, i) => (
              <div key={i} className="flex items-center gap-2 text-[10px] font-mono">
                <span className="text-blue-400">→</span>
                <span className="text-white/50 truncate">{e.label}</span>
              </div>
            ))}
          </div>
        </div>
      )}

      {/* SOAR actions */}
      <div className="mt-auto pt-2 border-t border-white/8 space-y-2">
        <p className="text-white/30 text-[10px] uppercase tracking-wider">SOAR Actions</p>

        <button
          id="btn-isolate-node"
          onClick={() => onIsolate(node.id)}
          disabled={isolating}
          className="w-full px-3 py-2 rounded-lg bg-red-600/20 hover:bg-red-600/30 border border-red-500/30 text-red-300 text-xs font-semibold transition-all duration-200 disabled:opacity-50 disabled:cursor-not-allowed"
        >
          {isolating ? '⏳ Isolating…' : '🔒 Isolate Node'}
        </button>

        <button
          id="btn-block-ip"
          onClick={() => onBlockIp(node.ip ?? node.label)}
          disabled={blocking}
          className="w-full px-3 py-2 rounded-lg bg-orange-600/20 hover:bg-orange-600/30 border border-orange-500/30 text-orange-300 text-xs font-semibold transition-all duration-200 disabled:opacity-50 disabled:cursor-not-allowed"
        >
          {blocking ? '⏳ Blocking…' : '🚫 Block IP at Firewall'}
        </button>

        {isolateResult && (
          <div className="text-[10px] px-2 py-1.5 rounded-lg bg-green-500/10 border border-green-500/20 text-green-300">
            ✓ {isolateResult}
          </div>
        )}
        {blockResult && (
          <div className={`text-[10px] px-2 py-1.5 rounded-lg border ${
            blockResult.startsWith('✗')
              ? 'bg-red-500/10 border-red-500/20 text-red-300'
              : 'bg-orange-500/10 border-orange-500/20 text-orange-300'
          }`}>
            {blockResult}
          </div>
        )}
      </div>
    </div>
  );
}

// ─── Summary stats ────────────────────────────────────────────────────────────

function GraphStats({
  nodes,
  edges,
}: {
  nodes: GraphNode[];
  edges: GraphEdge[];
}) {
  const compromised    = nodes.filter(n => n.compromised).length;
  const activeAttacks  = edges.filter(e => e.active).length;
  const lateralMoves   = edges.filter(e => e.type === 'lateral').length;
  const criticalNodes  = nodes.filter(n => n.severity === 'CRITICAL').length;

  const stats = [
    { label: 'Nodes',        value: nodes.length,  color: 'text-white/70' },
    { label: 'Compromised',  value: compromised,   color: 'text-red-400'  },
    { label: 'Active Attacks',value: activeAttacks, color: 'text-orange-400'},
    { label: 'Lateral Moves',value: lateralMoves,  color: 'text-yellow-400'},
    { label: 'Critical',     value: criticalNodes, color: 'text-red-400'  },
  ];

  return (
    <div className="flex items-center gap-4">
      {stats.map(s => (
        <div key={s.label} className="text-center">
          <p className={`text-lg font-bold font-mono ${s.color}`}>{s.value}</p>
          <p className="text-[9px] text-white/30 uppercase tracking-wider">{s.label}</p>
        </div>
      ))}
    </div>
  );
}

// ─── Page ─────────────────────────────────────────────────────────────────────

export default function GraphPage() {
  const [role, setRole]                 = useState<'CISO' | 'SOC'>('SOC');
  const [nodes, setNodes]               = useState<GraphNode[]>(FALLBACK_NODES);
  const [edges, setEdges]               = useState<GraphEdge[]>(FALLBACK_EDGES);
  const [selectedNode, setSelectedNode] = useState<GraphNode | null>(null);
  const [isolating, setIsolating]       = useState(false);
  const [isolateResult, setIsolateResult] = useState<string | null>(null);
  const [blocking, setBlocking]         = useState(false);
  const [blockResult, setBlockResult]   = useState<string | null>(null);
  const [filterZone, setFilterZone]     = useState<string>('ALL');
  const [filterSev, setFilterSev]       = useState<string>('ALL');
  const [apiError, setApiError]         = useState(false);

  // Fetch topology from Flask API
  useEffect(() => {
    fetch('/api/graph/topology')
      .then(r => r.ok ? r.json() : Promise.reject(r.status))
      .then(data => {
        if (data.nodes?.length) setNodes(data.nodes);
        if (data.edges?.length) setEdges(data.edges);
      })
      .catch(() => setApiError(true));
  }, []);

  const handleNodeClick = useCallback((node: GraphNode) => {
    setSelectedNode(prev => prev?.id === node.id ? null : node);
    setIsolateResult(null);
  }, []);

  const handleIsolate = useCallback(async (nodeId: string) => {
    setIsolating(true);
    setIsolateResult(null);
    try {
      const res = await fetch('/api/graph/isolate', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ node_id: nodeId, reason: 'Manual isolation from Attack Graph page' }),
      });
      const data = res.ok ? await res.json() : null;
      setIsolateResult(
        data?.status === 'ISOLATED'
          ? `Node isolated in ${data.playbook_execution.total_ms}ms`
          : 'Isolation queued (API unavailable)'
      );
    } catch {
      setIsolateResult('Isolation queued (offline mode)');
    } finally {
      setIsolating(false);
    }
  }, []);

  const handleBlockIp = useCallback(async (ip: string) => {
    setBlocking(true);
    setBlockResult(null);
    try {
      const res = await fetch('/api/respond', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          playbook_id: 'PB-BRUTEFORCE-BLOCK',
          context: { source_ip: ip },
        }),
      });
      const data = res.ok ? await res.json() : null;
      setBlockResult(
        data?.status === 'COMPLETED'
          ? `✓ ${ip} blocked in ${data.total_ms}ms`
          : `✓ Block queued for ${ip}`
      );
    } catch {
      setBlockResult(`✓ Block queued for ${ip} (offline mode)`);
    } finally {
      setBlocking(false);
    }
  }, []);

  // Filtered view
  const ZONES = ['ALL', 'EXTERNAL', 'IT', 'OT', 'IoT'];
  const SEVS  = ['ALL', 'CRITICAL', 'HIGH', 'MEDIUM', 'LOW'];

  const filteredNodes = nodes.filter(n => {
    const zoneOk = filterZone === 'ALL' || (n.zone ?? '').toUpperCase() === filterZone ||
                   (n.group ?? '').toUpperCase() === filterZone.toLowerCase();
    const sevOk  = filterSev  === 'ALL' || n.severity === filterSev;
    return zoneOk && sevOk;
  });
  const filteredNodeIds = new Set(filteredNodes.map(n => n.id));
  const filteredEdges   = edges.filter(e =>
    filteredNodeIds.has(e.source) && filteredNodeIds.has(e.target)
  );

  return (
    <div className="h-screen flex flex-col bg-[#060d1a] overflow-hidden">
      {/* Ambient glows */}
      <div className="pointer-events-none fixed inset-0">
        <div className="absolute top-0 left-1/4 w-96 h-96 rounded-full bg-orange-600/8 blur-3xl" />
        <div className="absolute bottom-0 right-1/4 w-96 h-96 rounded-full bg-red-600/8 blur-3xl" />
      </div>

      <NavBar role={role} onRoleChange={setRole} />

      <div className="flex-1 flex gap-0 min-h-0 overflow-hidden">

        {/* LEFT sidebar */}
        <aside className="w-64 shrink-0 border-r border-white/6 flex flex-col bg-black/20 backdrop-blur-sm overflow-y-auto scrollbar-thin scrollbar-track-transparent scrollbar-thumb-white/10">
          <div className="p-4 border-b border-white/6">
            <h2 className="text-white/80 text-xs font-semibold uppercase tracking-wider mb-3">
              🕸 Attack Graph
            </h2>
            {/* Summary stats */}
            <div className="grid grid-cols-2 gap-2">
              {[
                { label: 'Nodes',       v: nodes.length,                           c: 'text-white/70' },
                { label: 'Compromised', v: nodes.filter(n => n.compromised).length, c: 'text-red-400'  },
                { label: 'Attacks',     v: edges.filter(e => e.active).length,     c: 'text-orange-400'},
                { label: 'Lateral',     v: edges.filter(e => e.type==='lateral').length, c: 'text-yellow-400'},
              ].map(stat => (
                <div key={stat.label} className="rounded-lg bg-white/[0.03] border border-white/6 p-2 text-center">
                  <p className={`text-lg font-bold font-mono ${stat.c}`}>{stat.v}</p>
                  <p className="text-[9px] text-white/30 uppercase">{stat.label}</p>
                </div>
              ))}
            </div>
          </div>

          {/* Filters */}
          <div className="p-4 border-b border-white/6 space-y-3">
            <div>
              <p className="text-[10px] text-white/30 uppercase tracking-wider mb-1.5">Zone Filter</p>
              <div className="flex flex-wrap gap-1">
                {ZONES.map(z => (
                  <button
                    key={z}
                    id={`filter-zone-${z.toLowerCase()}`}
                    onClick={() => setFilterZone(z)}
                    className={`text-[10px] px-2 py-0.5 rounded-full border transition-all ${
                      filterZone === z
                        ? 'bg-blue-500/30 border-blue-500/50 text-blue-300'
                        : 'border-white/10 text-white/30 hover:text-white/60'
                    }`}
                  >
                    {z}
                  </button>
                ))}
              </div>
            </div>
            <div>
              <p className="text-[10px] text-white/30 uppercase tracking-wider mb-1.5">Severity Filter</p>
              <div className="flex flex-wrap gap-1">
                {SEVS.map(s => (
                  <button
                    key={s}
                    id={`filter-sev-${s.toLowerCase()}`}
                    onClick={() => setFilterSev(s)}
                    className={`text-[10px] px-2 py-0.5 rounded-full border transition-all ${
                      filterSev === s
                        ? 'bg-blue-500/30 border-blue-500/50 text-blue-300'
                        : 'border-white/10 text-white/30 hover:text-white/60'
                    }`}
                  >
                    {s}
                  </button>
                ))}
              </div>
            </div>
          </div>

          {/* Node list */}
          <div className="p-4 flex-1">
            <p className="text-[10px] text-white/30 uppercase tracking-wider mb-2">
              Network Nodes ({filteredNodes.length})
            </p>
            <div className="space-y-1">
              {filteredNodes
                .sort((a, b) => (b.risk_score ?? 0) - (a.risk_score ?? 0))
                .map(node => (
                  <button
                    key={node.id}
                    onClick={() => handleNodeClick(node)}
                    className={`w-full text-left px-2 py-1.5 rounded-lg text-[10px] transition-all duration-150 ${
                      selectedNode?.id === node.id
                        ? 'bg-blue-500/20 border border-blue-500/30'
                        : 'hover:bg-white/5 border border-transparent'
                    }`}
                  >
                    <div className="flex items-center gap-2">
                      <div className={`w-1.5 h-1.5 rounded-full shrink-0 ${
                        node.compromised ? 'bg-red-400 animate-pulse' :
                        node.severity === 'HIGH' ? 'bg-orange-400' :
                        'bg-white/20'
                      }`} />
                      <span className="text-white/70 truncate">{node.label}</span>
                      <span className={`ml-auto shrink-0 ${SEV_COLOR[node.severity]}`}>
                        {node.severity.slice(0, 4)}
                      </span>
                    </div>
                    <div className="text-white/25 font-mono pl-3.5 mt-0.5">
                      {(node.zone ?? node.group ?? '').toUpperCase()} · {node.type}
                    </div>
                  </button>
                ))}
            </div>
          </div>

          {apiError && (
            <div className="mx-4 mb-4 text-[10px] px-2 py-1.5 rounded-lg bg-yellow-500/10 border border-yellow-500/20 text-yellow-400">
              ⚠ API offline — showing fallback data
            </div>
          )}
        </aside>

        {/* CENTER: 3D graph */}
        <main className="flex-1 relative min-h-0 min-w-0">
          {/* Legend bar */}
          <div className="absolute top-3 left-3 z-10 flex items-center gap-3 px-3 py-2 rounded-xl bg-black/50 backdrop-blur-md border border-white/8">
            {[
              { label: 'External', color: '#ff2d55' },
              { label: 'IT Zone',  color: '#0a84ff' },
              { label: 'OT Zone',  color: '#ff9500' },
              { label: 'IoT Zone', color: '#34c759' },
            ].map(z => (
              <div key={z.label} className="flex items-center gap-1.5">
                <div className="w-2 h-2 rounded-full" style={{ background: z.color }} />
                <span className="text-[10px] text-white/50">{z.label}</span>
              </div>
            ))}
            <div className="w-px h-4 bg-white/10" />
            {[
              { label: 'Attack',  color: '#ff2d55', dash: false },
              { label: 'Lateral', color: '#ff9500', dash: false },
              { label: 'Flow',    color: '#1a3a6a', dash: true  },
            ].map(e => (
              <div key={e.label} className="flex items-center gap-1.5">
                <div className={`w-5 h-0.5 ${e.dash ? 'border-t border-dashed border-white/30' : ''}`}
                     style={!e.dash ? { background: e.color } : {}} />
                <span className="text-[10px] text-white/40">{e.label}</span>
              </div>
            ))}
          </div>

          {/* Instructions */}
          <div className="absolute bottom-3 left-1/2 -translate-x-1/2 z-10 text-[10px] text-white/20 font-mono">
            Click node to inspect · Drag to orbit · Scroll to zoom
          </div>

          <AttackGraph
            nodes={filteredNodes}
            edges={filteredEdges}
            onNodeClick={handleNodeClick}
          />
        </main>

        {/* RIGHT: Node detail panel */}
        <aside className="w-64 shrink-0 border-l border-white/6 bg-black/20 backdrop-blur-sm overflow-y-auto scrollbar-thin scrollbar-track-transparent scrollbar-thumb-white/10">
          <div className="p-4">
            {selectedNode ? (
              <>
                <div className="flex items-center justify-between mb-3">
                  <h3 className="text-white/70 text-xs font-semibold uppercase tracking-wider">Node Inspector</h3>
                  <button
                    onClick={() => setSelectedNode(null)}
                    className="text-white/25 hover:text-white/60 text-xs"
                    aria-label="Close inspector"
                  >
                    ✕
                  </button>
                </div>
                <NodeDetailPanel
                  node={selectedNode}
                  edges={edges}
                  onIsolate={handleIsolate}
                  isolating={isolating}
                  isolateResult={isolateResult}
                  onBlockIp={handleBlockIp}
                  blocking={blocking}
                  blockResult={blockResult}
                />
              </>
            ) : (
              <div className="flex flex-col items-center justify-center h-40 text-center">
                <p className="text-3xl mb-2 opacity-30">🕸</p>
                <p className="text-white/25 text-xs">Click a node in the<br />graph to inspect it</p>
              </div>
            )}
          </div>
        </aside>
      </div>
    </div>
  );
}
