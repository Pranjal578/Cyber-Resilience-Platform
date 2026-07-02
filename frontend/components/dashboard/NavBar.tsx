'use client';

import Link from 'next/link';
import { usePathname } from 'next/navigation';

// ─── Types ────────────────────────────────────────────────────────────────────

type Role = 'CISO' | 'SOC';

interface NavBarProps {
  role: Role;
  onRoleChange: (r: Role) => void;
}

// ─── Subsystem health dots ─────────────────────────────────────────────────────

const SUBSYSTEMS = [
  { name: 'Ingestion',     status: 'ok'   },
  { name: 'ML Engine',     status: 'ok'   },
  { name: 'Graph Engine',  status: 'ok'   },
  { name: 'SOAR',          status: 'ok'   },
  { name: 'Elasticsearch', status: 'warn' },
  { name: 'Neo4j',         status: 'warn' },
];

function SystemHealth() {
  return (
    <div className="flex items-center gap-3">
      {SUBSYSTEMS.map(s => (
        <div key={s.name} className="flex items-center gap-1.5" title={s.name}>
          <div className={`w-1.5 h-1.5 rounded-full ${
            s.status === 'ok' ? 'bg-green-400 animate-pulse' : 'bg-yellow-400'
          }`} />
          <span className="text-[10px] text-white/35 font-mono hidden xl:block">{s.name}</span>
        </div>
      ))}
    </div>
  );
}

// ─── Nav links ────────────────────────────────────────────────────────────────

const NAV_LINKS = [
  { href: '/',        label: 'Globe',    icon: '🌐' },
  { href: '/graph',   label: 'Graph',    icon: '🕸️' },
  { href: '/detect',  label: 'Detect',   icon: '🔬' },
  { href: '/vulnerabilities', label: 'Vulns', icon: '🛡️' },
];

// ─── NavBar Component ─────────────────────────────────────────────────────────

export default function NavBar({ role, onRoleChange }: NavBarProps) {
  const pathname = usePathname();

  return (
    <header
      id="main-navbar"
      className="flex items-center justify-between px-5 py-3 border-b border-white/8 bg-black/40 backdrop-blur-xl shrink-0 z-30"
    >
      {/* Logo */}
      <div className="flex items-center gap-3">
        <div className="w-8 h-8 rounded-lg bg-gradient-to-br from-blue-500 to-violet-600 flex items-center justify-center animate-glow-pulse">
          <svg viewBox="0 0 24 24" className="w-4 h-4 fill-white">
            <path d="M12 1L3 5v6c0 5.55 3.84 10.74 9 12 5.16-1.26 9-6.45 9-12V5l-9-4z"/>
          </svg>
        </div>
        <div>
          <h1 className="text-white font-bold text-sm leading-none">CyberResilience</h1>
          <p className="text-white/35 text-[10px] font-mono">AI-Driven Platform · v1.0</p>
        </div>
      </div>

      {/* Page navigation */}
      <nav className="flex items-center gap-1" aria-label="Main navigation">
        {NAV_LINKS.map(({ href, label, icon }) => {
          const isActive = pathname === href;
          return (
            <Link
              key={href}
              href={href}
              id={`nav-${label.toLowerCase()}`}
              className={`nav-link ${isActive ? 'active' : ''}`}
              aria-current={isActive ? 'page' : undefined}
            >
              <span className="mr-1">{icon}</span>
              {label}
            </Link>
          );
        })}
      </nav>

      {/* Right controls */}
      <div className="flex items-center gap-3">
        <SystemHealth />

        {/* Role toggle */}
        <div className="flex rounded-lg border border-white/10 overflow-hidden">
          {(['CISO', 'SOC'] as Role[]).map(r => (
            <button
              key={r}
              id={`role-btn-${r.toLowerCase()}`}
              onClick={() => onRoleChange(r)}
              className={`px-3 py-1.5 text-xs font-semibold transition-all duration-200 ${
                role === r
                  ? 'bg-blue-600 text-white'
                  : 'text-white/40 hover:text-white/70 hover:bg-white/5'
              }`}
            >
              {r}
            </button>
          ))}
        </div>

        {/* Live indicator */}
        <div className="flex items-center gap-1.5 px-2 py-1 rounded-md bg-green-500/10 border border-green-500/20">
          <div className="w-1.5 h-1.5 rounded-full bg-green-400 animate-pulse" />
          <span className="text-green-400 text-[10px] font-mono">LIVE</span>
        </div>
      </div>
    </header>
  );
}
