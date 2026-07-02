'use client';

import dynamic from 'next/dynamic';
import { Suspense } from 'react';

// Dynamic import ensures Three.js only runs client-side (no SSR)
const GlobeScene = dynamic(() => import('./GlobeScene'), {
  ssr: false,
  loading: () => (
    <div className="w-full h-full flex items-center justify-center">
      <div className="flex flex-col items-center gap-3">
        <div className="w-12 h-12 rounded-full border-2 border-blue-500/30 border-t-blue-500 animate-spin" />
        <span className="text-blue-400/60 text-sm font-mono">Initializing threat map…</span>
      </div>
    </div>
  ),
});

export default function GlobeWrapper() {
  return (
    <Suspense fallback={null}>
      <GlobeScene />
    </Suspense>
  );
}
