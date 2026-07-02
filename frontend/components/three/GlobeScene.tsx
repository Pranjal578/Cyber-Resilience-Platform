'use client';

import { useRef, useMemo, useState, useEffect, useCallback } from 'react';
import { Canvas, useFrame, useThree } from '@react-three/fiber';
import { OrbitControls, Line, Html, Stars, Text } from '@react-three/drei';
import * as THREE from 'three';

// ─── Types ────────────────────────────────────────────────────────────────────

interface AttackArc {
  id: string;
  srcLat: number;
  srcLng: number;
  dstLat: number;
  dstLng: number;
  severity: 'CRITICAL' | 'HIGH' | 'MEDIUM' | 'LOW';
  label: string;
  srcCity: string;
  dstCity: string;
  techniqueId?: string;
}

interface HotspotProps {
  lat: number;
  lng: number;
  severity: 'CRITICAL' | 'HIGH' | 'MEDIUM' | 'LOW';
  label: string;
  role: 'src' | 'dst';
  onClick?: () => void;
}

export interface GlobeClickPayload {
  label: string;
  severity: string;
  srcCity: string;
  dstCity: string;
  techniqueId?: string;
}

// ─── Helpers ──────────────────────────────────────────────────────────────────

const RADIUS = 2.0;

function latLngToVector3(lat: number, lng: number, radius: number = RADIUS): THREE.Vector3 {
  const phi   = (90 - lat)  * (Math.PI / 180);
  const theta = (lng + 180) * (Math.PI / 180);
  return new THREE.Vector3(
    -radius * Math.sin(phi) * Math.cos(theta),
     radius * Math.cos(phi),
     radius * Math.sin(phi) * Math.sin(theta),
  );
}

function buildArcPoints(src: THREE.Vector3, dst: THREE.Vector3, segments = 64): THREE.Vector3[] {
  const points: THREE.Vector3[] = [];
  const mid = src.clone().add(dst).multiplyScalar(0.5);
  const lift = mid.length() + 0.75;
  mid.normalize().multiplyScalar(lift);
  const curve = new THREE.QuadraticBezierCurve3(src, mid, dst);
  for (let i = 0; i <= segments; i++) points.push(curve.getPoint(i / segments));
  return points;
}

const SEV_COLOR: Record<string, string> = {
  CRITICAL: '#ff2d55',
  HIGH:     '#ff9500',
  MEDIUM:   '#ffcc00',
  LOW:      '#34c759',
};

// ─── Floating Particle (orbital) ─────────────────────────────────────────────

function FloatingParticle({ radius, speed, phase }: { radius: number; speed: number; phase: number }) {
  const ref = useRef<THREE.Mesh>(null);
  useFrame(() => {
    if (!ref.current) return;
    const t = Date.now() * 0.001 * speed + phase;
    ref.current.position.x = Math.cos(t) * radius;
    ref.current.position.y = Math.sin(t * 0.7) * radius * 0.4;
    ref.current.position.z = Math.sin(t) * radius;
  });
  return (
    <mesh ref={ref}>
      <sphereGeometry args={[0.012, 6, 6]} />
      <meshBasicMaterial color="#0a84ff" transparent opacity={0.5} />
    </mesh>
  );
}

function ParticleRing() {
  const particles = useMemo(() =>
    Array.from({ length: 22 }, (_, i) => ({
      radius: RADIUS * 1.18 + (i % 3) * 0.06,
      speed:  0.3 + (i % 5) * 0.08,
      phase:  (i / 22) * Math.PI * 2,
    })), []);

  return (
    <>
      {particles.map((p, i) => (
        <FloatingParticle key={i} {...p} />
      ))}
    </>
  );
}

// ─── Country Labels (major cities) ────────────────────────────────────────────

const CITY_LABELS = [
  { name: 'New York',  lat: 40.7,  lng: -74.0, hot: true  },
  { name: 'London',    lat: 51.5,  lng: -0.1,  hot: true  },
  { name: 'Beijing',   lat: 39.9,  lng: 116.4, hot: true  },
  { name: 'Moscow',    lat: 55.7,  lng: 37.6,  hot: false },
  { name: 'Tokyo',     lat: 35.7,  lng: 139.7, hot: false },
  { name: 'Sydney',    lat: -33.9, lng: 151.2, hot: false },
  { name: 'Mumbai',    lat: 19.1,  lng: 72.9,  hot: true  },
  { name: 'São Paulo', lat: -23.5, lng: -46.6, hot: false },
  { name: 'Paris',     lat: 48.9,  lng: 2.3,   hot: true  },
  { name: 'Singapore', lat: 1.3,   lng: 103.8, hot: false },
  { name: 'SF',        lat: 37.8,  lng: -122.4,hot: false },
];

function CityLabel({ name, lat, lng, hot }: { name: string; lat: number; lng: number; hot: boolean }) {
  const pos = useMemo(() => latLngToVector3(lat, lng, RADIUS + 0.08), [lat, lng]);
  return (
    <Html position={[pos.x, pos.y, pos.z]} center distanceFactor={5}>
      <div style={{
        pointerEvents: 'none',
        display: 'flex',
        flexDirection: 'column',
        alignItems: 'center',
        gap: 2,
      }}>
        <div style={{
          width:  hot ? 5 : 3,
          height: hot ? 5 : 3,
          borderRadius: '50%',
          background: hot ? '#ff2d55' : '#ffffff40',
          boxShadow: hot ? '0 0 6px #ff2d55' : 'none',
        }} />
        <span style={{
          fontSize: hot ? 7.5 : 6.5,
          fontFamily: 'monospace',
          color: hot ? 'rgba(255,255,255,0.7)' : 'rgba(255,255,255,0.3)',
          whiteSpace: 'nowrap',
          letterSpacing: '0.04em',
        }}>
          {name}
        </span>
      </div>
    </Html>
  );
}

// ─── Attack Arc ───────────────────────────────────────────────────────────────

function AttackArcMesh({
  arc,
  selected,
  onClick,
}: {
  arc: AttackArc;
  selected: boolean;
  onClick: () => void;
}) {
  const progress = useRef(0);
  const src      = useMemo(() => latLngToVector3(arc.srcLat, arc.srcLng), [arc.srcLat, arc.srcLng]);
  const dst      = useMemo(() => latLngToVector3(arc.dstLat, arc.dstLng), [arc.dstLat, arc.dstLng]);
  const allPts   = useMemo(() => buildArcPoints(src, dst), [src, dst]);
  const color    = SEV_COLOR[arc.severity] ?? '#fff';

  // Animate arc draw — grow from 0 to full length
  const [pts, setPts] = useState<THREE.Vector3[]>([allPts[0], allPts[1]]);

  useFrame((_, delta) => {
    progress.current = Math.min(progress.current + delta * 0.55, 1);
    const visibleCount = Math.max(2, Math.floor(progress.current * allPts.length));
    setPts(allPts.slice(0, visibleCount));
  });

  return (
    <group onClick={(e) => { e.stopPropagation(); onClick(); }}>
      <Line
        points={pts}
        color={color}
        lineWidth={selected ? 3.5 : arc.severity === 'CRITICAL' ? 2.0 : 1.2}
        transparent
        opacity={selected ? 1.0 : 0.8}
        dashed={arc.severity === 'LOW'}
        dashSize={0.06}
        gapSize={0.03}
      />
    </group>
  );
}

// ─── Hotspot ──────────────────────────────────────────────────────────────────

function Hotspot({ lat, lng, severity, label, role, onClick }: HotspotProps) {
  const [hovered, setHovered] = useState(false);
  const meshRef = useRef<THREE.Mesh>(null);
  const ringRef = useRef<THREE.Mesh>(null);
  const pos     = useMemo(() => latLngToVector3(lat, lng, RADIUS + 0.012), [lat, lng]);
  const color   = SEV_COLOR[severity] ?? '#fff';
  const size    = role === 'src' ? 0.038 : 0.03;

  useFrame((_, delta) => {
    if (meshRef.current) {
      const pulse = 1 + Math.sin(Date.now() * (role === 'src' ? 0.005 : 0.004)) * 0.28;
      meshRef.current.scale.setScalar(pulse);
    }
    if (ringRef.current) {
      const ringPulse = 1 + Math.sin(Date.now() * 0.003) * 0.5;
      ringRef.current.scale.setScalar(ringPulse);
      const mat = ringRef.current.material as THREE.MeshBasicMaterial;
      mat.opacity = Math.max(0, 0.25 - (ringPulse - 1) * 0.5);
    }
  });

  return (
    <group
      position={pos}
      onClick={(e) => { e.stopPropagation(); onClick?.(); }}
      onPointerOver={() => setHovered(true)}
      onPointerOut={() => setHovered(false)}
    >
      {/* Core dot */}
      <mesh ref={meshRef}>
        <sphereGeometry args={[size, 12, 12]} />
        <meshBasicMaterial color={color} transparent opacity={0.95} />
      </mesh>

      {/* Expanding ring */}
      <mesh ref={ringRef}>
        <sphereGeometry args={[size * 2.2, 8, 8]} />
        <meshBasicMaterial color={color} transparent opacity={0.2} />
      </mesh>

      {/* Hover tooltip */}
      {hovered && (
        <Html distanceFactor={6} center>
          <div style={{
            background: 'rgba(6,13,26,0.95)',
            border: `1px solid ${color}40`,
            borderRadius: 8,
            padding: '5px 10px',
            fontSize: 10,
            fontFamily: 'monospace',
            color: '#fff',
            whiteSpace: 'nowrap',
            boxShadow: `0 0 12px ${color}30`,
            pointerEvents: 'none',
          }}>
            <span style={{ color, fontWeight: 700 }}>{role === 'src' ? '⚡ ORIGIN' : '🎯 TARGET'}</span>
            <br />
            <span style={{ color: 'rgba(255,255,255,0.6)', fontSize: 9 }}>{label}</span>
          </div>
        </Html>
      )}
    </group>
  );
}

// ─── Globe Mesh ───────────────────────────────────────────────────────────────

function GlobeMesh() {
  const meshRef = useRef<THREE.Mesh>(null);
  useFrame((_, delta) => {
    if (meshRef.current) meshRef.current.rotation.y += delta * 0.05;
  });
  return (
    <mesh ref={meshRef}>
      <sphereGeometry args={[RADIUS, 72, 72]} />
      <meshPhongMaterial
        color="#0a1628"
        emissive="#0d2850"
        emissiveIntensity={0.35}
        transparent
        opacity={0.97}
      />
    </mesh>
  );
}

// ─── Globe Grid ───────────────────────────────────────────────────────────────

function GlobeGrid() {
  const lines = useMemo(() => {
    const result: THREE.Vector3[][] = [];
    for (let lat = -75; lat <= 75; lat += 30) {
      const ring: THREE.Vector3[] = [];
      for (let lng = -180; lng <= 180; lng += 4)
        ring.push(latLngToVector3(lat, lng, RADIUS + 0.003));
      result.push(ring);
    }
    for (let lng = -180; lng <= 180; lng += 30) {
      const mer: THREE.Vector3[] = [];
      for (let lat = -90; lat <= 90; lat += 4)
        mer.push(latLngToVector3(lat, lng, RADIUS + 0.003));
      result.push(mer);
    }
    return result;
  }, []);

  return (
    <>
      {lines.map((pts, i) => (
        <Line key={i} points={pts} color="#1a3a6a" lineWidth={0.5} transparent opacity={0.35} />
      ))}
    </>
  );
}

// ─── Atmosphere ───────────────────────────────────────────────────────────────

function Atmosphere() {
  return (
    <mesh>
      <sphereGeometry args={[RADIUS * 1.09, 64, 64]} />
      <meshBasicMaterial color="#0050ff" transparent opacity={0.055} side={THREE.BackSide} />
    </mesh>
  );
}

// ─── Attack Data ──────────────────────────────────────────────────────────────

const ATTACK_ARCS: AttackArc[] = [
  { id:'1', srcLat:39.9, srcLng:116.4, dstLat:40.7,  dstLng:-74.0,  severity:'CRITICAL', label:'DDoS → New York',       srcCity:'Beijing',   dstCity:'New York',   techniqueId:'T1498' },
  { id:'2', srcLat:55.7, srcLng:37.6,  dstLat:51.5,  dstLng:-0.1,   severity:'HIGH',     label:'Brute Force → London',  srcCity:'Moscow',    dstCity:'London',     techniqueId:'T1110' },
  { id:'3', srcLat:1.3,  srcLng:103.8, dstLat:48.9,  dstLng:2.3,    severity:'CRITICAL', label:'Ransomware → Paris',    srcCity:'Singapore', dstCity:'Paris',      techniqueId:'T1486' },
  { id:'4', srcLat:-23.5,srcLng:-46.6, dstLat:37.8,  dstLng:-122.4, severity:'MEDIUM',   label:'Port Scan → SF',        srcCity:'São Paulo', dstCity:'San Francisco',techniqueId:'T1046'},
  { id:'5', srcLat:35.7, srcLng:139.7, dstLat:-33.9, dstLng:151.2,  severity:'LOW',      label:'Probe → Sydney',        srcCity:'Tokyo',     dstCity:'Sydney',     techniqueId:'T1046' },
  { id:'6', srcLat:28.6, srcLng:77.2,  dstLat:19.1,  dstLng:72.9,   severity:'HIGH',     label:'OT Injection → Mumbai', srcCity:'Delhi',     dstCity:'Mumbai',     techniqueId:'T1213' },
  { id:'7', srcLat:23.1, srcLng:113.3, dstLat:40.7,  dstLng:-74.0,  severity:'CRITICAL', label:'C2 Exfil → New York',   srcCity:'Guangzhou', dstCity:'New York',   techniqueId:'T1041' },
];

// ─── Scene Content ────────────────────────────────────────────────────────────

function SceneContent({ onArcClick }: { onArcClick: (arc: AttackArc) => void }) {
  const [selectedId, setSelectedId] = useState<string | null>(null);

  const handleArcClick = useCallback((arc: AttackArc) => {
    setSelectedId(prev => prev === arc.id ? null : arc.id);
    onArcClick(arc);
  }, [onArcClick]);

  return (
    <>
      <ambientLight intensity={0.35} />
      <pointLight position={[10, 10, 10]}  intensity={1.2} color="#4488ff" />
      <pointLight position={[-10, -5, -10]} intensity={0.6} color="#ff4488" />
      <pointLight position={[0,  8,  5]}   intensity={0.3} color="#ffffff" />

      <Stars radius={80} depth={50} count={3500} factor={3} saturation={0.5} fade speed={0.4} />

      <Atmosphere />
      <GlobeGrid />
      <GlobeMesh />
      <ParticleRing />

      {/* City labels */}
      {CITY_LABELS.map(c => (
        <CityLabel key={c.name} {...c} />
      ))}

      {/* Attack arcs */}
      {ATTACK_ARCS.map(arc => (
        <AttackArcMesh
          key={arc.id}
          arc={arc}
          selected={selectedId === arc.id}
          onClick={() => handleArcClick(arc)}
        />
      ))}

      {/* Hotspots */}
      {ATTACK_ARCS.map(arc => (
        <group key={`h-${arc.id}`}>
          <Hotspot
            lat={arc.srcLat} lng={arc.srcLng}
            severity={arc.severity}
            label={`${arc.srcCity}: ${arc.label}`}
            role="src"
            onClick={() => handleArcClick(arc)}
          />
          <Hotspot
            lat={arc.dstLat} lng={arc.dstLng}
            severity={arc.severity}
            label={`${arc.dstCity}: Target`}
            role="dst"
            onClick={() => handleArcClick(arc)}
          />
        </group>
      ))}

      <OrbitControls
        enableZoom
        enablePan={false}
        minDistance={3.2}
        maxDistance={9}
        autoRotate
        autoRotateSpeed={0.35}
        dampingFactor={0.08}
      />
    </>
  );
}

// ─── Arc Info Panel (HUD) ─────────────────────────────────────────────────────

function ArcInfoHUD({ arc }: { arc: AttackArc | null }) {
  if (!arc) return null;
  const color = SEV_COLOR[arc.severity] ?? '#fff';

  return (
    <div style={{
      position: 'absolute',
      bottom: 16,
      left: '50%',
      transform: 'translateX(-50%)',
      background: 'rgba(6,13,26,0.9)',
      border: `1px solid ${color}40`,
      borderRadius: 12,
      padding: '8px 16px',
      display: 'flex',
      alignItems: 'center',
      gap: 12,
      fontSize: 11,
      fontFamily: 'monospace',
      color: '#fff',
      boxShadow: `0 0 20px ${color}25`,
      backdropFilter: 'blur(12px)',
      whiteSpace: 'nowrap',
      animation: 'fadeSlide 0.3s ease forwards',
      zIndex: 10,
    }}>
      <span style={{ color, fontWeight: 700, fontSize: 10 }}>{arc.severity}</span>
      <span>{arc.label}</span>
      <span style={{ color: 'rgba(255,255,255,0.4)', fontSize: 9 }}>
        {arc.srcCity} → {arc.dstCity}
      </span>
      {arc.techniqueId && (
        <span style={{ color: '#0a84ff', fontSize: 9 }}>{arc.techniqueId}</span>
      )}
    </div>
  );
}

// ─── Export ───────────────────────────────────────────────────────────────────

export default function GlobeScene() {
  const [selectedArc, setSelectedArc] = useState<AttackArc | null>(null);

  return (
    <div className="w-full h-full relative">
      <Canvas
        dpr={[1, 2]}
        gl={{ antialias: true, alpha: true }}
        camera={{ position: [0, 1.5, 5.5], fov: 50 }}
      >
        <SceneContent onArcClick={setSelectedArc} />
      </Canvas>
      <ArcInfoHUD arc={selectedArc} />
    </div>
  );
}
