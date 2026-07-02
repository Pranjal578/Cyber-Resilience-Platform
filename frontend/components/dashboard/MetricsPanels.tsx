'use client';

import { useState, useEffect, useMemo } from 'react';
import ReactECharts from 'echarts-for-react';

// ─── Metric Card ──────────────────────────────────────────────────────────────

interface MetricCardProps {
  label: string;
  value: string | number;
  delta?: string;
  deltaPositive?: boolean;
  color: string;
  icon: string;
}

function MetricCard({ label, value, delta, deltaPositive, color, icon }: MetricCardProps) {
  return (
    <div className={`relative overflow-hidden rounded-xl border border-white/8 bg-white/4 p-4 backdrop-blur-sm`}>
      <div className={`absolute inset-x-0 top-0 h-0.5 ${color}`} />
      <div className="flex items-start justify-between">
        <div>
          <p className="text-white/40 text-xs uppercase tracking-widest mb-1">{label}</p>
          <p className="text-white text-2xl font-bold font-mono">{value}</p>
          {delta && (
            <p className={`text-xs mt-1 ${deltaPositive ? 'text-green-400' : 'text-red-400'}`}>
              {deltaPositive ? '▲' : '▼'} {delta}
            </p>
          )}
        </div>
        <span className="text-2xl opacity-60">{icon}</span>
      </div>
    </div>
  );
}

// ─── Risk Gauge (ECharts) ─────────────────────────────────────────────────────

function RiskGauge({ score }: { score: number }) {
  const option = useMemo(() => ({
    backgroundColor: 'transparent',
    series: [{
      type: 'gauge',
      startAngle: 200,
      endAngle: -20,
      min: 0,
      max: 100,
      radius: '90%',
      center: ['50%', '60%'],
      axisLine: {
        lineStyle: {
          width: 12,
          color: [
            [0.3, '#34c759'],
            [0.6, '#ffcc00'],
            [0.8, '#ff9500'],
            [1.0, '#ff2d55'],
          ],
        },
      },
      pointer: {
        length: '65%',
        width: 4,
        itemStyle: { color: '#ffffff' },
      },
      axisTick:    { show: false },
      splitLine:   { show: false },
      axisLabel:   { show: false },
      detail: {
        valueAnimation: true,
        formatter: '{value}',
        color: '#ffffff',
        fontSize: 22,
        fontFamily: 'monospace',
        fontWeight: 'bold',
        offsetCenter: [0, '20%'],
      },
      title: {
        color: '#ffffff60',
        fontSize: 9,
        offsetCenter: [0, '48%'],
        fontFamily: 'monospace',
      },
      data: [{ value: score, name: 'RISK SCORE' }],
    }],
  }), [score]);

  return (
    <ReactECharts
      option={option}
      style={{ height: '160px', width: '100%' }}
      opts={{ renderer: 'canvas' }}
    />
  );
}

// ─── Threat Timeline Sparkline (ECharts) ──────────────────────────────────────

function ThreatTimeline() {
  const hours = Array.from({ length: 24 }, (_, i) => `${String(i).padStart(2, '0')}:00`);

  // Initialize with zeros to prevent SSR hydration mismatch from Math.random()
  const [critical, setCritical] = useState<number[]>(Array(24).fill(0));
  const [high,     setHigh]     = useState<number[]>(Array(24).fill(0));
  const [medium,   setMedium]   = useState<number[]>(Array(24).fill(0));

  useEffect(() => {
    setCritical(Array.from({ length: 24 }, () => Math.floor(Math.random() * 8)));
    setHigh(    Array.from({ length: 24 }, () => Math.floor(Math.random() * 20 + 5)));
    setMedium(  Array.from({ length: 24 }, () => Math.floor(Math.random() * 30 + 10)));
  }, []);

  const option = useMemo(() => ({
    backgroundColor: 'transparent',
    grid: { top: 10, right: 10, bottom: 20, left: 30 },
    xAxis: {
      type: 'category',
      data: hours,
      axisLine:  { lineStyle: { color: '#ffffff15' } },
      axisTick:  { show: false },
      axisLabel: { color: '#ffffff30', fontSize: 8, interval: 5 },
    },
    yAxis: {
      type: 'value',
      axisLine:   { show: false },
      splitLine:  { lineStyle: { color: '#ffffff08' } },
      axisLabel:  { color: '#ffffff30', fontSize: 8 },
    },
    tooltip: {
      trigger: 'axis',
      backgroundColor: '#0d1b2a',
      borderColor: '#ffffff15',
      textStyle: { color: '#fff', fontSize: 11 },
    },
    legend: {
      bottom: 0,
      textStyle: { color: '#ffffff50', fontSize: 9 },
      itemWidth: 10,
      itemHeight: 4,
    },
    series: [
      {
        name: 'Critical',
        type: 'line',
        smooth: true,
        data: critical,
        lineStyle: { color: '#ff2d55', width: 2 },
        itemStyle: { color: '#ff2d55' },
        areaStyle: { color: 'rgba(255,45,85,0.12)' },
        symbol: 'none',
      },
      {
        name: 'High',
        type: 'line',
        smooth: true,
        data: high,
        lineStyle: { color: '#ff9500', width: 1.5 },
        itemStyle: { color: '#ff9500' },
        areaStyle: { color: 'rgba(255,149,0,0.08)' },
        symbol: 'none',
      },
      {
        name: 'Medium',
        type: 'line',
        smooth: true,
        data: medium,
        lineStyle: { color: '#ffcc00', width: 1 },
        itemStyle: { color: '#ffcc00' },
        symbol: 'none',
      },
    ],
  }), [critical, high, medium]);

  return (
    <ReactECharts
      option={option}
      style={{ height: '160px', width: '100%' }}
      opts={{ renderer: 'canvas' }}
    />
  );
}

// ─── Attack Vector Distribution (ECharts donut) ───────────────────────────────

function AttackVectorDonut() {
  const option = useMemo(() => ({
    backgroundColor: 'transparent',
    tooltip: {
      trigger: 'item',
      backgroundColor: '#0d1b2a',
      borderColor: '#ffffff15',
      textStyle: { color: '#fff', fontSize: 11 },
    },
    legend: {
      orient: 'vertical',
      right: '2%',
      top: 'center',
      textStyle: { color: '#ffffff50', fontSize: 9 },
      itemWidth: 8,
      itemHeight: 8,
    },
    series: [{
      type: 'pie',
      radius: ['45%', '75%'],
      center: ['35%', '50%'],
      avoidLabelOverlap: false,
      label: { show: false },
      data: [
        { value: 38, name: 'DDoS/DoS',         itemStyle: { color: '#ff2d55' } },
        { value: 24, name: 'Brute Force',        itemStyle: { color: '#ff9500' } },
        { value: 18, name: 'Ransomware',         itemStyle: { color: '#bf5af2' } },
        { value: 12, name: 'Lateral Movement',   itemStyle: { color: '#0a84ff' } },
        { value: 8,  name: 'Data Injection',     itemStyle: { color: '#32d74b' } },
      ],
      emphasis: { scale: true, scaleSize: 5 },
    }],
  }), []);

  return (
    <ReactECharts
      option={option}
      style={{ height: '160px', width: '100%' }}
      opts={{ renderer: 'canvas' }}
    />
  );
}

// ─── CISO View ────────────────────────────────────────────────────────────────

export function CISOView() {
  return (
    <div className="space-y-4">
      <div className="grid grid-cols-2 gap-3">
        <MetricCard label="Risk Score"     value="72"   color="bg-orange-500" icon="🎯" delta="↑ 8 pts vs yesterday" deltaPositive={false} />
        <MetricCard label="Active Incidents" value="14" color="bg-red-500"    icon="🚨" delta="3 new in last hour"   deltaPositive={false} />
        <MetricCard label="MTTD"           value="4.2m" color="bg-blue-500"   icon="⏱" delta="↓ 1.1m vs avg"       deltaPositive={true}  />
        <MetricCard label="MTTR"           value="18m"  color="bg-violet-500" icon="🔧" delta="↓ 5m vs avg"         deltaPositive={true}  />
      </div>

      <div className="rounded-xl border border-white/8 bg-white/4 p-3 backdrop-blur-sm">
        <p className="text-white/40 text-[10px] uppercase tracking-widest mb-1">Organizational Risk Score</p>
        <RiskGauge score={72} />
      </div>

      <div className="rounded-xl border border-white/8 bg-white/4 p-3 backdrop-blur-sm">
        <p className="text-white/40 text-[10px] uppercase tracking-widest mb-1">Attack Vector Distribution</p>
        <AttackVectorDonut />
      </div>
    </div>
  );
}

// ─── SOC Analyst View ─────────────────────────────────────────────────────────

interface IncidentRow {
  id: string;
  severity: string;
  title: string;
  host: string;
  tactic: string;
  status: string;
  time: string;
}

const INCIDENTS: IncidentRow[] = [
  { id: 'INC-0041', severity: 'CRITICAL', title: 'Ransomware staging detected',        host: '10.100.2.1', tactic: 'Impact',            status: 'ACTIVE',       time: '2m ago' },
  { id: 'INC-0040', severity: 'CRITICAL', title: 'DDoS flood – 3.2 Gbps sustained',   host: '10.100.1.5', tactic: 'Impact',            status: 'ACTIVE',       time: '7m ago' },
  { id: 'INC-0039', severity: 'HIGH',     title: 'Lateral movement via SMB relay',    host: '192.168.5.12', tactic: 'Lateral Movement', status: 'INVESTIGATING', time: '15m ago' },
  { id: 'INC-0038', severity: 'HIGH',     title: 'SSH brute force – 490 attempts',    host: '192.168.1.20', tactic: 'Cred Access',     status: 'INVESTIGATING', time: '22m ago' },
  { id: 'INC-0037', severity: 'MEDIUM',   title: 'Anomalous C2 beacon detected',      host: '172.16.2.5',  tactic: 'C2',               status: 'CONTAINED',    time: '41m ago' },
  { id: 'INC-0036', severity: 'MEDIUM',   title: 'Port sweep across OT subnet',       host: '10.100.0.0/24', tactic: 'Recon',          status: 'CLOSED',       time: '1h ago'  },
];

const SEV_COLORS: Record<string, string> = {
  CRITICAL: 'text-red-400',
  HIGH:     'text-orange-400',
  MEDIUM:   'text-yellow-400',
  LOW:      'text-green-400',
};
const STATUS_COLORS: Record<string, string> = {
  ACTIVE:        'bg-red-500/20 text-red-300 border-red-500/30',
  INVESTIGATING: 'bg-orange-500/20 text-orange-300 border-orange-500/30',
  CONTAINED:     'bg-blue-500/20 text-blue-300 border-blue-500/30',
  CLOSED:        'bg-green-500/20 text-green-300 border-green-500/30',
};

export function SOCView() {
  return (
    <div className="space-y-4">
      <div className="grid grid-cols-3 gap-2">
        <MetricCard label="Open Incidents"    value="14" color="bg-red-500"    icon="🚨" />
        <MetricCard label="Events / min"      value="247" color="bg-blue-500"  icon="📡" />
        <MetricCard label="Playbooks Run"     value="38"  color="bg-violet-500" icon="⚡" />
      </div>

      <div className="rounded-xl border border-white/8 bg-white/4 p-3 backdrop-blur-sm">
        <p className="text-white/40 text-[10px] uppercase tracking-widest mb-2">24h Threat Timeline</p>
        <ThreatTimeline />
      </div>

      <div className="rounded-xl border border-white/8 bg-white/4 p-3 backdrop-blur-sm overflow-hidden">
        <p className="text-white/40 text-[10px] uppercase tracking-widest mb-2">Active Incident Queue</p>
        <div className="space-y-1.5">
          {INCIDENTS.map(inc => (
            <div
              key={inc.id}
              className="flex items-center gap-2 px-2 py-2 rounded-lg hover:bg-white/5 transition-colors cursor-pointer group"
            >
              <span className={`text-[10px] font-bold w-16 shrink-0 ${SEV_COLORS[inc.severity] ?? 'text-white/50'}`}>
                {inc.severity.slice(0, 4)}
              </span>
              <div className="flex-1 min-w-0">
                <p className="text-white/80 text-xs truncate group-hover:text-white transition-colors">{inc.title}</p>
                <p className="text-white/30 text-[10px] font-mono">{inc.id} · {inc.host}</p>
              </div>
              <span className={`text-[9px] px-1.5 py-0.5 rounded border ${STATUS_COLORS[inc.status] ?? ''} shrink-0`}>
                {inc.status}
              </span>
              <span className="text-white/25 text-[10px] shrink-0">{inc.time}</span>
            </div>
          ))}
        </div>
      </div>
    </div>
  );
}
