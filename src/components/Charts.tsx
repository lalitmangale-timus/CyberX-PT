import type { ReactNode } from 'react';

export interface Slice {
  label: string;
  value: number;
  color: string;
}

export function Donut({ slices, centerValue, centerLabel }: { slices: Slice[]; centerValue: ReactNode; centerLabel: string }) {
  const total = slices.reduce((a, s) => a + s.value, 0) || 1;
  let acc = 0;
  const stops = slices
    .map((s) => {
      const from = (acc / total) * 100;
      acc += s.value;
      return `${s.color} ${from.toFixed(2)}% ${((acc / total) * 100).toFixed(2)}%`;
    })
    .join(',');
  return (
    <div className="donut" style={{ background: `conic-gradient(${stops})` }} role="img"
      aria-label={slices.map((s) => `${s.label}: ${s.value}`).join(', ')}>
      <div className="donut-center"><b>{centerValue}</b><small>{centerLabel}</small></div>
    </div>
  );
}

export function Legend({ slices }: { slices: Slice[] }) {
  return (
    <div className="legend">
      {slices.map((s) => (
        <div className="legend-item" key={s.label}>
          <span className="legleft"><i className="dot" style={{ background: s.color }} />{s.label}</span>
          <strong>{s.value}</strong>
        </div>
      ))}
    </div>
  );
}

export function Ring({ value, percent, label }: { value: number; percent?: number; label?: string }) {
  const fill = Math.max(0, Math.min(100, percent ?? value));
  return (
    <div className="metricring" style={{ background: `conic-gradient(var(--accent) 0 ${fill}%, var(--track) ${fill}% 100%)` }}
      role="img" aria-label={`${value} ${label ?? ''}`.trim()}>
      <div className="ringinner">
        <b>{value}</b>
        {label && <small>{label}</small>}
      </div>
    </div>
  );
}

const TREND = [35, 47, 40, 55, 49, 57, 52, 64, 50, 56, 77, 68, 72, 62, 83, 78, 90, 65, 72, 92, 82, 97, 87, 100, 95, 104, 97, 119];
const DAYS = ['Mon', 'Tue', 'Wed', 'Thu', 'Fri', 'Sat', 'Sun'];

export function TrendChart() {
  const w = 640, h = 240;
  const pts = TREND.map((v, i) => [48 + (i * (w - 65)) / (TREND.length - 1), 195 - v * 1.35]);
  const path = pts.map((p, i) => `${i ? 'L' : 'M'}${p[0].toFixed(1)} ${p[1].toFixed(1)}`).join(' ');
  const fill = `${path} L${pts[pts.length - 1][0]} 212 L48 212 Z`;
  return (
    <div className="chart">
      <svg viewBox={`0 0 ${w} ${h}`} role="img" aria-label="Illustrative weekly findings trend, rising through the week">
        <defs>
          <linearGradient id="linefill" x1="0" y1="0" x2="0" y2="1">
            <stop stopColor="#10b6ac" stopOpacity=".37" />
            <stop offset="1" stopColor="#10b6ac" stopOpacity="0" />
          </linearGradient>
        </defs>
        {[48, 88, 128, 168, 208].map((y) => <line key={y} className="gridline" x1="48" x2="620" y1={y} y2={y} />)}
        <path d={fill} fill="url(#linefill)" />
        <path d={path} stroke="#10b6ac" strokeWidth="2.5" fill="none" strokeLinecap="round" strokeLinejoin="round" />
        {DAYS.map((d, i) => <text key={d} className="axis" x={50 + i * 93} y="231">{d}</text>)}
      </svg>
    </div>
  );
}
