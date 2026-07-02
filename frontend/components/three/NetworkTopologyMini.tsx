'use client';

import { useRef, useMemo } from 'react';
import { Canvas, useFrame } from '@react-three/fiber';
import { Line, Html } from '@react-three/drei';
import * as THREE from 'three';

// ─── Mini network topology 3D scene ───────────────────────────────────────────

const MINI_NODES = [
  // External
  { id: 'ext',  pos: [-3.2, 0, 0],   color: '#ff2d55', size: 0.12, label: 'EXT',  pulse: true  },
  // IT zone
  { id: 'fw',   pos: [-1.8, 0, 0],   color: '#0a84ff', size: 0.10, label: 'FW',   pulse: false },
  { id: 'srv1', pos: [-0.8, 0.6, 0], color: '#0a84ff', size: 0.09, label: 'SRV',  pulse: false },
  { id: 'srv2', pos: [-0.8,-0.6, 0], color: '#ff9500', size: 0.10, label: 'COMP', pulse: true  },
  // OT zone
  { id: 'gw',   pos: [0.8, 0, 0],    color: '#ff9500', size: 0.10, label: 'OT-GW',pulse: false },
  { id: 'plc',  pos: [2.0, 0.5, 0],  color: '#ff2d55', size: 0.12, label: 'SCADA',pulse: true  },
  { id: 'rtu',  pos: [2.0,-0.5, 0],  color: '#ff9500', size: 0.09, label: 'RTU',  pulse: false },
  // IoT zone
  { id: 'iot',  pos: [1.2,-1.5, 0],  color: '#34c759', size: 0.08, label: 'IoT',  pulse: false },
];

const MINI_LINKS = [
  { src: 'ext',  dst: 'fw',   attack: true  },
  { src: 'fw',   dst: 'srv1', attack: false },
  { src: 'fw',   dst: 'srv2', attack: false },
  { src: 'srv2', dst: 'gw',   attack: true  },  // lateral movement
  { src: 'gw',   dst: 'plc',  attack: true  },  // ransomware
  { src: 'gw',   dst: 'rtu',  attack: false },
  { src: 'gw',   dst: 'iot',  attack: false },
];

function MiniNode({ node }: { node: typeof MINI_NODES[0] }) {
  const ref = useRef<THREE.Mesh>(null);

  useFrame(() => {
    if (ref.current && node.pulse) {
      ref.current.scale.setScalar(1 + Math.sin(Date.now() * 0.005) * 0.18);
    }
  });

  return (
    <group position={node.pos as [number, number, number]}>
      <mesh ref={ref}>
        <sphereGeometry args={[node.size, 12, 12]} />
        <meshPhongMaterial
          color={node.color}
          emissive={node.color}
          emissiveIntensity={node.pulse ? 0.5 : 0.15}
        />
      </mesh>
      <Html distanceFactor={12} center>
        <div style={{
          fontSize: 7,
          fontFamily: 'monospace',
          color: node.color,
          pointerEvents: 'none',
          marginTop: 14,
          whiteSpace: 'nowrap',
        }}>
          {node.label}
        </div>
      </Html>
    </group>
  );
}

function MiniLinks() {
  const nodeMap = useMemo(() => {
    const m: Record<string, THREE.Vector3> = {};
    MINI_NODES.forEach(n => {
      m[n.id] = new THREE.Vector3(...(n.pos as [number, number, number]));
    });
    return m;
  }, []);

  return (
    <>
      {MINI_LINKS.map((lnk, i) => {
        const src = nodeMap[lnk.src];
        const dst = nodeMap[lnk.dst];
        if (!src || !dst) return null;
        return (
          <Line
            key={i}
            points={[src, dst]}
            color={lnk.attack ? '#ff2d55' : '#1a3a6a'}
            lineWidth={lnk.attack ? 1.5 : 0.8}
            transparent
            opacity={lnk.attack ? 0.7 : 0.35}
            dashed={!lnk.attack}
            dashSize={0.08}
            gapSize={0.04}
          />
        );
      })}
    </>
  );
}

function MiniScene() {
  const groupRef = useRef<THREE.Group>(null);

  useFrame((_, delta) => {
    if (groupRef.current) {
      groupRef.current.rotation.y += delta * 0.15;
    }
  });

  return (
    <group ref={groupRef}>
      <ambientLight intensity={0.5} />
      <pointLight position={[5, 5, 5]} intensity={1.0} color="#4488ff" />

      {MINI_NODES.map(n => <MiniNode key={n.id} node={n} />)}
      <MiniLinks />
    </group>
  );
}

// ─── Export ───────────────────────────────────────────────────────────────────

export default function NetworkTopologyMini() {
  return (
    <div className="w-full h-full">
      <Canvas
        dpr={[1, 1.5]}
        gl={{ antialias: true, alpha: true }}
        camera={{ position: [0, 2, 6], fov: 48 }}
      >
        <MiniScene />
      </Canvas>
    </div>
  );
}
