'use client';

import { useMemo } from 'react';
import ReactECharts from 'echarts-for-react';

// ─── Types ────────────────────────────────────────────────────────────────────

interface AnomalyPoint {
  timestamp: string;
  score: number;
  label: string;
  severity: 'CRITICAL' | 'HIGH' | 'MEDIUM' | 'LOW' | 'INFO';
}

interface AnomalyChartProps {
  points: AnomalyPoint[];
  height?: number;
}

// ─── Severity color map ────────────────────────────────────────────────────────

const SEV_COLOR: Record<string, string> = {
  CRITICAL: '#ff2d55',
  HIGH:     '#ff9500',
  MEDIUM:   '#ffcc00',
  LOW:      '#34c759',
  INFO:     '#0a84ff',
};

// ─── Anomaly Scatter Chart ─────────────────────────────────────────────────────

export default function AnomalyChart({ points, height = 200 }: AnomalyChartProps) {
  const option = useMemo(() => {
    // Group points by severity for separate series (different colors)
    const bySeverity: Record<string, [number, number, string][]> = {};
    points.forEach((p, i) => {
      if (!bySeverity[p.severity]) bySeverity[p.severity] = [];
      bySeverity[p.severity].push([i, p.score, p.label]);
    });

    const series = Object.entries(bySeverity).map(([sev, data]) => ({
      name: sev,
      type: 'scatter',
      data,
      symbolSize: (val: number[]) => Math.max(5, val[1] * 14),
      itemStyle: {
        color: SEV_COLOR[sev] ?? '#fff',
        opacity: 0.85,
        shadowBlur: sev === 'CRITICAL' ? 10 : 0,
        shadowColor: SEV_COLOR[sev] ?? 'transparent',
      },
    }));

    // Threshold line
    const markLine = {
      silent: true,
      lineStyle: { color: '#ff9500', type: 'dashed', width: 1.5 },
      data: [{ yAxis: 0.7, name: 'Threshold' }],
      label: { formatter: 'Anomaly threshold (0.7)', color: '#ff9500', fontSize: 9 },
    };

    return {
      backgroundColor: 'transparent',
      grid: { top: 16, right: 16, bottom: 28, left: 36 },
      tooltip: {
        trigger: 'item',
        backgroundColor: '#0d1b2a',
        borderColor: '#ffffff15',
        textStyle: { color: '#fff', fontSize: 11 },
        formatter: (params: { data: [number, number, string] }) => {
          const [, score, label] = params.data;
          return `<b>${label}</b><br/>Score: <b>${score.toFixed(3)}</b>`;
        },
      },
      legend: {
        bottom: 0,
        textStyle: { color: '#ffffff40', fontSize: 9 },
        itemWidth: 8,
        itemHeight: 8,
      },
      xAxis: {
        type: 'value',
        min: 0,
        max: Math.max(points.length - 1, 1),
        axisLine:  { lineStyle: { color: '#ffffff10' } },
        axisTick:  { show: false },
        axisLabel: { show: false },
        splitLine: { show: false },
      },
      yAxis: {
        type: 'value',
        min: 0,
        max: 1,
        axisLine:  { show: false },
        splitLine: { lineStyle: { color: '#ffffff08' } },
        axisLabel: { color: '#ffffff30', fontSize: 9 },
      },
      series: series.map(s => ({
        ...s,
        markLine: s.name === 'CRITICAL' ? markLine : undefined,
      })),
    };
  }, [points]);

  return (
    <ReactECharts
      option={option}
      style={{ height: `${height}px`, width: '100%' }}
      opts={{ renderer: 'canvas' }}
    />
  );
}
