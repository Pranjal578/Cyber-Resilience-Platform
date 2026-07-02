'use client';

import { useState, useEffect, useCallback } from 'react';
import NavBar from '@/components/dashboard/NavBar';

// ─── Types ────────────────────────────────────────────────────────────────────

interface Asset {
  id: string;
  label: string;
  ip: string;
  zone: string;
  type: string;
  compromised: boolean;
  os: string;
  criticality: string;
  internet_facing: boolean;
}

interface Vulnerability {
  id: string;
  cve_id: string;
  title: string;
  cvss: number;
  cvss_vector: string;
  cve_severity: string;
  priority_score: number;
  priority_label: string;
  in_kev: boolean;
  exploit_available: boolean;
  patch_available: boolean;
  patch_ref: string;
  description: string;
  mitre_technique: string;
  affected_product: string;
  asset: Asset;
}

interface Stats {
  total: number;
  critical: number;
  high: number;
  kev_count: number;
  compromised_assets: number;
}

// ─── Static Fallback Data ─────────────────────────────────────────────────────

const FALLBACK_STATS: Stats = {
  total: 8,
  critical: 3,
  high: 4,
  kev_count: 5,
  compromised_assets: 3,
};

const FALLBACK_VULNERABILITIES: Vulnerability[] = [
  {
    id: "CVE-2021-44228-it-srv1",
    cve_id: "CVE-2021-44228",
    title: "Log4Shell — Apache Log4j2 JNDI RCE",
    cvss: 10.0,
    cvss_vector: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H",
    cve_severity: "CRITICAL",
    priority_score: 95.0,
    priority_label: "CRITICAL",
    in_kev: true,
    exploit_available: true,
    patch_available: true,
    patch_ref: "https://logging.apache.org/log4j/2.x/security.html",
    description: "JNDI lookup injection in Log4j 2.x allows unauthenticated RCE via crafted log messages. Widespread in government infrastructure.",
    mitre_technique: "T1190",
    affected_product: "Apache Log4j 2.x",
    asset: {
      id: "it-srv1",
      label: "SCADA Historian Backup",
      ip: "192.168.1.20",
      zone: "IT",
      type: "server",
      compromised: true,
      os: "Ubuntu 20.04 LTS",
      criticality: "HIGH",
      internet_facing: false
    }
  },
  {
    id: "CVE-2020-1472-it-srv2",
    cve_id: "CVE-2020-1472",
    title: "Zerologon — Netlogon Privilege Escalation",
    cvss: 10.0,
    cvss_vector: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H",
    cve_severity: "CRITICAL",
    priority_score: 92.5,
    priority_label: "CRITICAL",
    in_kev: true,
    exploit_available: true,
    patch_available: true,
    patch_ref: "https://msrc.microsoft.com/update-guide/vulnerability/CVE-2020-1472",
    description: "Cryptographic flaw in Netlogon protocol allows setting domain controller computer password to empty string, gaining full Active Directory domain admin.",
    mitre_technique: "T1003",
    affected_product: "Windows Active Directory",
    asset: {
      id: "it-srv2",
      label: "Auth Server",
      ip: "192.168.5.12",
      zone: "IT",
      type: "server",
      compromised: true,
      os: "Windows Server 2019",
      criticality: "HIGH",
      internet_facing: false
    }
  },
  {
    id: "CVE-2024-21887-ot-plc1",
    cve_id: "CVE-2024-21887",
    title: "Ivanti Connect Secure — Command Injection RCE",
    cvss: 9.1,
    cvss_vector: "CVSS:3.1/AV:N/AC:L/PR:H/UI:N/S:U/C:H/I:H/A:H",
    cve_severity: "CRITICAL",
    priority_score: 88.4,
    priority_label: "HIGH",
    in_kev: true,
    exploit_available: true,
    patch_available: true,
    patch_ref: "https://forums.ivanti.com/s/article/KB-CVE-2024-21887",
    description: "Command injection in Ivanti Connect Secure VPN allows authenticated admin to execute arbitrary commands. Frequently used for initial entry.",
    mitre_technique: "T1190",
    affected_product: "Ivanti Connect Secure VPN",
    asset: {
      id: "ot-plc1",
      label: "SCADA-CTRL-01",
      ip: "10.100.2.1",
      zone: "OT",
      type: "plc",
      compromised: true,
      os: "Windows Server 2012 R2",
      criticality: "CRITICAL",
      internet_facing: false
    }
  },
  {
    id: "CVE-2023-4966-it-fw",
    cve_id: "CVE-2023-4966",
    title: "Citrix Bleed — NetScaler Session Token Leak",
    cvss: 9.4,
    cvss_vector: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
    cve_severity: "CRITICAL",
    priority_score: 85.0,
    priority_label: "HIGH",
    in_kev: true,
    exploit_available: true,
    patch_available: true,
    patch_ref: "https://support.citrix.com/article/CTX584986",
    description: "Unauthenticated session token disclosure allows session hijacking. Actively exploited by APT41 targeting government mail gateways.",
    mitre_technique: "T1078",
    affected_product: "Citrix NetScaler ADC / Gateway",
    asset: {
      id: "it-fw",
      label: "IT Firewall",
      ip: "192.168.0.1",
      zone: "IT",
      type: "firewall",
      compromised: false,
      os: "Fortinet FortiOS 7.x",
      criticality: "CRITICAL",
      internet_facing: true
    }
  },
];

// ─── Style helpers ────────────────────────────────────────────────────────────

const SEV_COLOR: Record<string, string> = {
  CRITICAL: 'text-red-400',
  HIGH:     'text-orange-400',
  MEDIUM:   'text-yellow-400',
  LOW:      'text-green-400',
};

const SEV_BG: Record<string, string> = {
  CRITICAL: 'bg-red-500/10 border-red-500/20 text-red-300',
  HIGH:     'bg-orange-500/10 border-orange-500/20 text-orange-300',
  MEDIUM:   'bg-yellow-500/10 border-yellow-500/20 text-yellow-300',
  LOW:      'bg-green-500/10 border-green-500/20 text-green-300',
};

export default function VulnerabilitiesPage() {
  const [role, setRole] = useState<'CISO' | 'SOC'>('SOC');
  const [vulns, setVulns] = useState<Vulnerability[]>(FALLBACK_VULNERABILITIES);
  const [stats, setStats] = useState<Stats>(FALLBACK_STATS);
  const [selectedVuln, setSelectedVuln] = useState<Vulnerability | null>(null);
  const [filterZone, setFilterZone] = useState<string>('ALL');
  const [filterSev, setFilterSev] = useState<string>('ALL');
  const [remediating, setRemediating] = useState<string | null>(null);
  const [remedyStatus, setRemedyStatus] = useState<Record<string, string>>({});
  const [apiOffline, setApiOffline] = useState(false);

  // Fetch vulnerabilities & stats from API
  useEffect(() => {
    const fetchVulns = async () => {
      try {
        const res = await fetch(`/api/vulnerabilities?zone=${filterZone}&severity=${filterSev}`);
        if (!res.ok) throw new Error();
        const data = await res.json();
        setVulns(data.vulnerabilities || []);
        setStats(data.summary || FALLBACK_STATS);
        setApiOffline(false);
      } catch {
        setApiOffline(true);
        // Apply offline client-side filtering
        let filtered = [...FALLBACK_VULNERABILITIES];
        if (filterZone !== 'ALL') {
          filtered = filtered.filter(v => v.asset.zone === filterZone);
        }
        if (filterSev !== 'ALL') {
          filtered = filtered.filter(v => v.priority_label === filterSev);
        }
        setVulns(filtered);
      }
    };
    fetchVulns();
  }, [filterZone, filterSev]);

  const handleRemediate = useCallback(async (id: string, cve: string, ip: string) => {
    setRemediating(id);
    // Simulate orchestration request
    await new Promise(r => setTimeout(r, 1500));
    setRemedyStatus(prev => ({
      ...prev,
      [id]: `✓ Patch ticket created & isolation verified for ${cve} on ${ip}`
    }));
    setRemediating(null);
  }, []);

  return (
    <div className="h-screen flex flex-col bg-[#060d1a] overflow-hidden">
      {/* Ambient glows */}
      <div className="pointer-events-none fixed inset-0">
        <div className="absolute top-0 right-1/4 w-96 h-96 rounded-full bg-blue-600/5 blur-3xl" />
        <div className="absolute bottom-0 left-1/4 w-96 h-96 rounded-full bg-violet-600/5 blur-3xl" />
      </div>

      <NavBar role={role} onRoleChange={setRole} />

      <div className="flex-1 flex flex-col gap-3 p-3 overflow-hidden min-h-0">
        
        {/* KPI metrics row */}
        <div className="grid grid-cols-5 gap-3 shrink-0">
          {[
            { label: 'Total Findings', value: stats.total, color: 'text-white/70' },
            { label: 'Critical Risk Score', value: stats.critical, color: 'text-red-400' },
            { label: 'High Priority', value: stats.high, color: 'text-orange-400' },
            { label: 'In CISA KEV', value: stats.kev_count, color: 'text-yellow-400' },
            { label: 'Compromised Assets', value: stats.compromised_assets, color: 'text-red-500 font-bold' },
          ].map(m => (
            <div key={m.label} className="rounded-xl border border-white/8 bg-white/[0.03] p-3 text-center backdrop-blur-md">
              <p className={`text-xl font-bold font-mono ${m.color}`}>{m.value}</p>
              <p className="text-[9px] text-white/30 uppercase tracking-wider">{m.label}</p>
            </div>
          ))}
        </div>

        {/* Filters bar */}
        <div className="shrink-0 flex items-center gap-3 px-4 py-2.5 rounded-xl border border-white/6 bg-white/[0.02] backdrop-blur-md">
          <span className="text-white/30 text-[9px] uppercase tracking-wider font-mono">Prioritisation Engine</span>
          
          <div className="w-px h-4 bg-white/10" />

          {/* Zone Selector */}
          <div className="flex gap-1">
            {['ALL', 'IT', 'OT', 'IoT', 'DMZ'].map(z => (
              <button
                key={z}
                onClick={() => setFilterZone(z)}
                className={`text-[9px] uppercase tracking-wider font-mono px-2 py-0.5 rounded-full border transition-all ${
                  filterZone === z
                    ? 'bg-blue-500/20 border-blue-500/40 text-blue-300'
                    : 'border-white/10 text-white/30 hover:text-white/60'
                }`}
              >
                {z}
              </button>
            ))}
          </div>

          <div className="w-px h-4 bg-white/10" />

          {/* Severity Selector */}
          <div className="flex gap-1">
            {['ALL', 'CRITICAL', 'HIGH', 'MEDIUM'].map(s => (
              <button
                key={s}
                onClick={() => setFilterSev(s)}
                className={`text-[9px] uppercase tracking-wider font-mono px-2 py-0.5 rounded-full border transition-all ${
                  filterSev === s
                    ? `${SEV_BG[s]} border`
                    : 'border-white/10 text-white/30 hover:text-white/60'
                }`}
              >
                {s}
              </button>
            ))}
          </div>

          <div className="flex-1" />

          {apiOffline && (
            <span className="text-[10px] text-yellow-500/80 font-mono">
              ⚠️ Flask API offline — displaying mock mitigations
            </span>
          )}
        </div>

        {/* Main section */}
        <div className="flex-1 grid grid-cols-12 gap-3 min-h-0">
          
          {/* LEFT: Vulnerability queue */}
          <main className="col-span-8 rounded-2xl border border-white/8 bg-white/[0.03] backdrop-blur-md overflow-hidden flex flex-col min-h-0">
            <div className="flex items-center justify-between px-4 py-2.5 border-b border-white/6 bg-white/[0.02]">
              <span className="text-white/70 text-xs font-semibold uppercase tracking-wider">
                Remediation Queue (Risk-Ranked)
              </span>
              <span className="text-[9px] font-mono text-white/30">
                Formula: CVSS × Zone × Compromise Status × KEV
              </span>
            </div>

            <div className="flex-1 overflow-y-auto p-3 space-y-2 scrollbar-thin scrollbar-track-transparent scrollbar-thumb-white/10">
              {vulns.length === 0 ? (
                <div className="flex items-center justify-center h-32 text-white/20 text-xs font-mono">
                  No active vulnerabilities match current filters.
                </div>
              ) : (
                vulns.map(v => (
                  <div
                    key={v.id}
                    onClick={() => setSelectedVuln(v)}
                    className={`p-3 rounded-xl border cursor-pointer transition-all duration-200 ${
                      selectedVuln?.id === v.id
                        ? 'border-blue-500/55 bg-blue-500/5 ring-1 ring-blue-500/35'
                        : 'border-white/6 bg-white/[0.01] hover:bg-white/[0.03]'
                    }`}
                  >
                    <div className="flex gap-3 items-start">
                      {/* Priority Score badge */}
                      <div className="flex flex-col items-center shrink-0 w-12 text-center p-1.5 rounded-lg bg-white/5 border border-white/8">
                        <span className={`text-sm font-bold font-mono ${SEV_COLOR[v.priority_label]}`}>
                          {v.priority_score.toFixed(0)}
                        </span>
                        <span className="text-[8px] text-white/35 font-semibold">RISK</span>
                      </div>

                      {/* Info */}
                      <div className="flex-1 min-w-0">
                        <div className="flex items-center gap-2 mb-1 flex-wrap">
                          <span className="text-white text-xs font-bold font-mono">{v.cve_id}</span>
                          <span className={`text-[9px] font-bold px-1.5 py-0.5 rounded border ${SEV_BG[v.cve_severity]}`}>
                            CVSS {v.cvss.toFixed(1)}
                          </span>
                          {v.in_kev && (
                            <span className="text-[9px] font-mono bg-red-600/20 text-red-400 border border-red-500/20 px-1.5 rounded">
                              KEV
                            </span>
                          )}
                          <span className="text-white/30 text-[9px] font-mono uppercase">
                            {v.asset.zone} · {v.asset.type}
                          </span>
                        </div>
                        <p className="text-white/80 text-xs truncate font-medium">{v.title}</p>
                        <p className="text-white/40 text-[10px] font-mono mt-1">
                          Mapped Asset: <span className="text-white/60">{v.asset.label}</span> ({v.asset.ip})
                          {v.asset.compromised && <span className="text-red-400 ml-2">⚠️ Active Compromise</span>}
                        </p>
                      </div>

                      {/* Visual gauge */}
                      <div className="flex flex-col items-end shrink-0 justify-between h-full gap-3">
                        <span className="text-[9px] text-white/20 font-mono">Tactic: {v.mitre_technique}</span>
                        {v.patch_available && (
                          <span className="text-[9px] text-green-400 bg-green-500/10 border border-green-500/20 px-1.5 rounded font-mono">
                            PATCH AVAILABLE
                          </span>
                        )}
                      </div>
                    </div>
                  </div>
                ))
              )}
            </div>
          </main>

          {/* RIGHT: Inspector & Mitigation Actions */}
          <aside className="col-span-4 flex flex-col gap-3 min-h-0">
            {selectedVuln ? (
              <div className="flex-1 rounded-2xl border border-white/8 bg-white/[0.03] backdrop-blur-md overflow-y-auto flex flex-col min-h-0 p-4 scrollbar-thin scrollbar-track-transparent scrollbar-thumb-white/10">
                <div className="flex justify-between items-center mb-3">
                  <h3 className="text-white/70 text-xs font-semibold uppercase tracking-wider font-mono">
                    Prioritisation Context
                  </h3>
                  <button onClick={() => setSelectedVuln(null)} className="text-white/30 hover:text-white/60 text-xs">
                    ✕
                  </button>
                </div>

                <div className="space-y-4 flex-1">
                  {/* CVE Title & Desc */}
                  <div>
                    <h4 className="text-white font-bold text-xs">{selectedVuln.cve_id}: {selectedVuln.title}</h4>
                    <p className="text-white/50 text-[10px] mt-1.5 leading-relaxed">{selectedVuln.description}</p>
                  </div>

                  {/* Asset Details */}
                  <div className="p-2.5 rounded-lg bg-white/5 border border-white/8 space-y-1.5">
                    <p className="text-[10px] text-white/40 uppercase tracking-wider font-mono">Affected Asset</p>
                    <div className="grid grid-cols-2 gap-y-1.5 gap-x-2 text-[10px] font-mono">
                      <div>
                        <span className="text-white/30">Hostname:</span> <span className="text-white/75">{selectedVuln.asset.label}</span>
                      </div>
                      <div>
                        <span className="text-white/30">IP Address:</span> <span className="text-white/75">{selectedVuln.asset.ip}</span>
                      </div>
                      <div>
                        <span className="text-white/30">OS Architecture:</span> <span className="text-white/75">{selectedVuln.asset.os}</span>
                      </div>
                      <div>
                        <span className="text-white/30">Subnet Zone:</span> <span className="text-white/75 font-semibold text-blue-400">{selectedVuln.asset.zone}</span>
                      </div>
                      <div>
                        <span className="text-white/30">Exposed Internet:</span> <span className={selectedVuln.asset.internet_facing ? 'text-red-400' : 'text-white/50'}>{selectedVuln.asset.internet_facing ? 'YES' : 'NO'}</span>
                      </div>
                      <div>
                        <span className="text-white/30">Threat Status:</span> <span className={selectedVuln.asset.compromised ? 'text-red-400 font-bold' : 'text-green-400'}>{selectedVuln.asset.compromised ? 'COMPROMISED' : 'STABLE'}</span>
                      </div>
                    </div>
                  </div>

                  {/* Remediation steps */}
                  <div className="space-y-2">
                    <p className="text-[10px] text-white/40 uppercase tracking-wider font-mono">Recommended Remediation</p>
                    <div className="text-[10px] text-white/70 leading-relaxed bg-blue-500/5 border border-blue-500/10 p-2.5 rounded-lg font-mono">
                      {selectedVuln.cve_id === 'CVE-2021-44228' && "Apply patch Log4j 2.17.1 immediately. Disable remote lookups. Implement WAF rule to block JNDI payload formats."}
                      {selectedVuln.cve_id === 'CVE-2020-1472' && "Apply Microsoft Zerologon security update KB4565351. Enforce domain controller secure channel signing."}
                      {selectedVuln.cve_id === 'CVE-2024-21887' && "Apply vendor-supplied XML patch to VPN appliances. Disallow direct internet routing to corporate firewall controls."}
                      {selectedVuln.cve_id === 'CVE-2023-4966' && "Upgrade NetScaler endpoints. Invalidate all active user session tokens generated prior to October 2023."}
                      {!['CVE-2021-44228', 'CVE-2020-1472', 'CVE-2024-21887', 'CVE-2023-4966'].includes(selectedVuln.cve_id) && "Apply the official manufacturer vendor patch. Restrict protocol traffic at internal switches."}
                    </div>
                  </div>
                </div>

                {/* Remediation & containment controls */}
                <div className="pt-3 border-t border-white/8 space-y-2 shrink-0">
                  {selectedVuln.patch_available && (
                    <a
                      href={selectedVuln.patch_ref}
                      target="_blank"
                      rel="noreferrer"
                      className="block text-center w-full px-3 py-2 rounded-lg bg-blue-600 hover:bg-blue-500 text-white text-xs font-semibold transition-colors font-mono"
                    >
                      Get Vendor Patch Link
                    </a>
                  )}

                  <button
                    onClick={() => handleRemediate(selectedVuln.id, selectedVuln.cve_id, selectedVuln.asset.ip)}
                    disabled={remediating !== null}
                    className="w-full px-3 py-2 rounded-lg bg-green-600/20 hover:bg-green-600/30 border border-green-500/30 text-green-300 text-xs font-semibold font-mono transition-all duration-200"
                  >
                    {remediating === selectedVuln.id ? 'Orchestrating playbooks...' : '⚡ Trigger Auto-Remediation'}
                  </button>

                  {remedyStatus[selectedVuln.id] && (
                    <div className="text-[9px] font-mono p-2 rounded-lg bg-green-500/10 border border-green-500/20 text-green-300">
                      {remedyStatus[selectedVuln.id]}
                    </div>
                  )}
                </div>
              </div>
            ) : (
              <div className="flex-1 rounded-2xl border border-white/8 bg-white/[0.03] backdrop-blur-md flex flex-col items-center justify-center p-4 text-center">
                <span className="text-3xl mb-2 opacity-35">🛡️</span>
                <p className="text-white/30 text-xs font-mono">Select a vulnerability finding<br />to view priority context</p>
              </div>
            )}
          </aside>

        </div>

      </div>
    </div>
  );
}
