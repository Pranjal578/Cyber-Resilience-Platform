'use client';

import { useRef, useMemo, useState, useCallback } from 'react';
import { Canvas, useFrame, useThree } from '@react-three/fiber';
import { OrbitControls, Html, Line, Stars, Text } from '@react-three/drei';
import * as THREE from 'three';

// ─── Types ────────────────────────────────────────────────────────────────────

export interface GraphNode {
  id: string;
  label: string;
  type: string;
  zone: string;
  group?: string;
  ip?: string;
  severity: string;
  risk_score?: number;
  compromised?: boolean;
  open_incidents?: number;
  x?: number;
  y?: number;
}

export interface GraphEdge {
  id?: string;
  source: string;
  target: string;
  type: string;
  label?: string;
  severity: string;
  active?: boolean;
  animated?: boolean;
  weight?: number;
}

interface AttackGraphProps {
  nodes: GraphNode[];
  edges: GraphEdge[];
  onNodeClick?: (node: GraphNode) => void;
}

// ─── Constants ────────────────────────────────────────────────────────────────

const ZONE_COLORS: Record<string, string> = {
  EXTERNAL: '#ff2d55',
  IT:       '#0a84ff',
  OT:       '#ff9500',
  IoT:      '#34c759',
  dmz:      '#bf5af2',
  external: '#ff2d55',
  it:       '#0a84ff',
  ot:       '#ff9500',
  iot:      '#34c759',
};

const SEV_COLORS: Record<string, string> = {
  CRITICAL: '#ff2d55',
  HIGH:     '#ff9500',
  MEDIUM:   '#ffcc00',
  LOW:      '#34c759',
  INFO:     '#0a84ff',
};

const TYPE_ICONS: Record<string, string> = {
  attacker:    '☠',
  server:      '⬜',
  workstation: '💻',
  plc:         '⚙',
  rtu:         '📡',
  hmi:         '🖥',
  gateway:     '🔗',
  firewall:    '🛡',
  sensor:      '📍',
  iot:         '📱',
  network:     '🔌',
};

// ─── Layout: distribute nodes in 3D space by zone ────────────────────────────

function layoutNodes(nodes: GraphNode[]): Map<string, THREE.Vector3> {
  const positions = new Map<string, THREE.Vector3>();

  const zoneOffsets: Record<string, [number, number, number]> = {
    EXTERNAL: [-8, 0, 0],
    external: [-8, 0, 0],
    IT:       [-2, 0, 0],
    it:       [-2, 0, 0],
    DMZ:      [-5, 2, 0],
    dmz:      [-5, 2, 0],
    OT:       [4, 0, 0],
    ot:       [4, 0, 0],
    IoT:      [4, -3, 0],
    iot:      [4, -3, 0],
  };

  const zoneCounts: Record<string, number> = {};
  const zoneIndex:  Record<string, number> = {};

  nodes.forEach(n => {
    const z = n.zone || n.group || 'IT';
    zoneCounts[z] = (zoneCounts[z] ?? 0) + 1;
  });

  nodes.forEach(n => {
    const z = n.zone || n.group || 'IT';
    const idx = zoneIndex[z] ?? 0;
    zoneIndex[z] = idx + 1;

    const base = zoneOffsets[z] ?? [0, 0, 0];
    const count = zoneCounts[z] ?? 1;
    const spread = Math.min(count * 0.8, 3.5);

    // Arrange in a small arc within the zone
    const angle = count > 1 ? (idx / (count - 1)) * Math.PI - Math.PI / 2 : 0;
    positions.set(n.id, new THREE.Vector3(
      base[0] + Math.cos(angle) * spread * 0.4,
      base[1] + Math.sin(angle) * spread,
      base[2] + (idx % 2 === 0 ? 0.5 : -0.5),
    ));
  });

  return positions;
}

// ─── Node Mesh ────────────────────────────────────────────────────────────────

function NodeMesh({
  node,
  position,
  selected,
  onClick,
}: {
  node: GraphNode;
  position: THREE.Vector3;
  selected: boolean;
  onClick: () => void;
}) {
  const meshRef = useRef<THREE.Mesh>(null);
  const [hovered, setHovered] = useState(false);

  const color     = ZONE_COLORS[node.zone] ?? ZONE_COLORS[node.group ?? ''] ?? '#ffffff';
  const isCompro  = node.compromised;
  const radius    = isCompro ? 0.28 : 0.22;

  useFrame((_, delta) => {
    if (!meshRef.current) return;
    const targetScale = hovered || selected ? 1.35 : 1.0;
    const cur = meshRef.current.scale.x;
    meshRef.current.scale.setScalar(cur + (targetScale - cur) * Math.min(delta * 8, 1));

    // Pulse compromised nodes
    if (isCompro) {
      const pulse = 1 + Math.sin(Date.now() * 0.004) * 0.15;
      meshRef.current.scale.multiplyScalar(pulse);
    }
  });

  return (
    <group position={position}>
      {/* Core sphere */}
      <mesh
        ref={meshRef}
        onClick={(e) => { e.stopPropagation(); onClick(); }}
        onPointerOver={() => setHovered(true)}
        onPointerOut={() => setHovered(false)}
      >
        <sphereGeometry args={[radius, 20, 20]} />
        <meshPhongMaterial
          color={color}
          emissive={color}
          emissiveIntensity={selected ? 0.8 : hovered ? 0.5 : isCompro ? 0.4 : 0.15}
          transparent
          opacity={0.95}
        />
      </mesh>

      {/* Outer glow ring for compromised */}
      {isCompro && (
        <mesh>
          <sphereGeometry args={[radius * 1.6, 16, 16]} />
          <meshBasicMaterial color={SEV_COLORS[node.severity] ?? color} transparent opacity={0.06} />
        </mesh>
      )}

      {/* Label */}
      <Html distanceFactor={10} center>
        <div
          style={{
            pointerEvents: 'none',
            textAlign: 'center',
            transform: 'translateY(22px)',
            whiteSpace: 'nowrap',
          }}
        >
          <div
            style={{
              fontSize: 9,
              fontFamily: 'monospace',
              color: hovered || selected ? '#fff' : 'rgba(255,255,255,0.55)',
              background: hovered || selected ? 'rgba(0,0,0,0.7)' : 'transparent',
              padding: hovered ? '2px 5px' : '0',
              borderRadius: 4,
              transition: 'all 0.15s',
            }}
          >
            {TYPE_ICONS[node.type] ?? '◉'} {node.label}
          </div>
        </div>
      </Html>

      {/* Tooltip on hover */}
      {(hovered || selected) && (
        <Html distanceFactor={8} center>
          <div
            style={{
              pointerEvents: 'none',
              background: 'rgba(6,13,26,0.95)',
              border: `1px solid ${color}40`,
              borderRadius: 8,
              padding: '6px 10px',
              fontSize: 10,
              fontFamily: 'monospace',
              color: '#fff',
              minWidth: 140,
              transform: 'translateY(-32px)',
              boxShadow: `0 0 12px ${color}30`,
            }}
          >
            <div style={{ color, fontWeight: 700, marginBottom: 2 }}>
              {node.severity} — {node.zone}
            </div>
            <div style={{ color: 'rgba(255,255,255,0.6)' }}>
              {node.type.toUpperCase()} · {node.ip ?? node.id}
            </div>
            {node.open_incidents ? (
              <div style={{ color: '#ff9500', marginTop: 2 }}>
                ⚠ {node.open_incidents} open incident{node.open_incidents > 1 ? 's' : ''}
              </div>
            ) : null}
            {node.risk_score !== undefined && (
              <div style={{ color: 'rgba(255,255,255,0.4)', marginTop: 2 }}>
                Risk: {(node.risk_score * 100).toFixed(0)}%
              </div>
            )}
          </div>
        </Html>
      )}
    </group>
  );
}

// ─── Edge Mesh ────────────────────────────────────────────────────────────────

function EdgeMesh({
  edge,
  srcPos,
  dstPos,
}: {
  edge: GraphEdge;
  srcPos: THREE.Vector3;
  dstPos: THREE.Vector3;
}) {
  const color  = SEV_COLORS[edge.severity] ?? '#ffffff';
  const width  = edge.weight ?? 1;
  const isDash = edge.type === 'flow';
  const t      = useRef(0);

  // Build arc midpoint
  const mid = useMemo(() => {
    const m = srcPos.clone().add(dstPos).multiplyScalar(0.5);
    m.y += 0.8;
    return m;
  }, [srcPos, dstPos]);

  const points = useMemo(() => {
    const curve = new THREE.QuadraticBezierCurve3(srcPos, mid, dstPos);
    return curve.getPoints(32);
  }, [srcPos, mid, dstPos]);

  useFrame((_, delta) => { t.current += delta; });

  return (
    <Line
      points={points}
      color={color}
      lineWidth={edge.active ? width * 1.5 : 0.8}
      transparent
      opacity={edge.active ? 0.8 : 0.25}
      dashed={isDash}
      dashSize={0.1}
      gapSize={0.05}
    />
  );
}

// ─── Zone Label ───────────────────────────────────────────────────────────────

function ZoneLabel({ label, position, color }: { label: string; position: [number, number, number]; color: string }) {
  return (
    <Html position={position} center>
      <div style={{
        fontSize: 9,
        fontFamily: 'monospace',
        fontWeight: 700,
        color,
        letterSpacing: '0.1em',
        textTransform: 'uppercase',
        opacity: 0.5,
        pointerEvents: 'none',
        background: `${color}10`,
        padding: '2px 6px',
        borderRadius: 4,
        border: `1px solid ${color}20`,
      }}>
        {label} Zone
      </div>
    </Html>
  );
}

// ─── Scene Content ────────────────────────────────────────────────────────────

function SceneContent({
  nodes,
  edges,
  onNodeClick,
}: AttackGraphProps) {
  const [selectedId, setSelectedId] = useState<string | null>(null);
  const { camera } = useThree();

  const positions = useMemo(() => layoutNodes(nodes), [nodes]);

  const handleNodeClick = useCallback((node: GraphNode) => {
    setSelectedId(prev => prev === node.id ? null : node.id);
    onNodeClick?.(node);
  }, [onNodeClick]);

  return (
    <>
      {/* Lighting */}
      <ambientLight intensity={0.4} />
      <pointLight position={[10, 10, 10]}  intensity={1.0} color="#4488ff" />
      <pointLight position={[-8, -5, -8]}  intensity={0.6} color="#ff4488" />
      <pointLight position={[0,  8,  2]}   intensity={0.4} color="#ffffff" />

      <Stars radius={60} depth={40} count={2000} factor={2.5} saturation={0.4} fade speed={0.3} />

      {/* Zone labels */}
      <ZoneLabel label="External"  position={[-8, 2.5, 0]}  color="#ff2d55" />
      <ZoneLabel label="IT"        position={[-2, 3.5, 0]}  color="#0a84ff" />
      <ZoneLabel label="OT"        position={[4,  3.5, 0]}  color="#ff9500" />
      <ZoneLabel label="IoT"       position={[4, -0.5, 0]}  color="#34c759" />

      {/* Edges */}
      {edges.map((edge, i) => {
        const src = positions.get(edge.source);
        const dst = positions.get(edge.target);
        if (!src || !dst) return null;
        return (
          <EdgeMesh key={edge.id ?? i} edge={edge} srcPos={src} dstPos={dst} />
        );
      })}

      {/* Nodes */}
      {nodes.map(node => {
        const pos = positions.get(node.id);
        if (!pos) return null;
        return (
          <NodeMesh
            key={node.id}
            node={node}
            position={pos}
            selected={selectedId === node.id}
            onClick={() => handleNodeClick(node)}
          />
        );
      })}

      <OrbitControls
        enableZoom
        enablePan
        minDistance={3}
        maxDistance={22}
        autoRotate
        autoRotateSpeed={0.25}
        dampingFactor={0.08}
      />
    </>
  );
}

// ─── Export ───────────────────────────────────────────────────────────────────

export default function AttackGraph({ nodes, edges, onNodeClick }: AttackGraphProps) {
  return (
    <div className="w-full h-full">
      <Canvas
        dpr={[1, 2]}
        gl={{ antialias: true, alpha: true }}
        camera={{ position: [0, 4, 14], fov: 52 }}
      >
        <SceneContent nodes={nodes} edges={edges} onNodeClick={onNodeClick} />
      </Canvas>
    </div>
  );
}
