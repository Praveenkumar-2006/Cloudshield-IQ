import { useMemo, useState } from 'react';
import { Calendar, TrendingUp, BarChart3 } from 'lucide-react';
import type { Finding, TelemetryEvent } from '../api/client';

interface AttackTrendsChartProps {
  findings: Finding[];
  events: TelemetryEvent[];
}

interface Bucket {
  key: string;
  label: string;
  total: number;
  critical: number;
  high: number;
  other: number;
}

const MONTH_NAMES = [
  'Jan', 'Feb', 'Mar', 'Apr', 'May', 'Jun',
  'Jul', 'Aug', 'Sep', 'Oct', 'Nov', 'Dec',
];

function classifySeverity(sev?: string, riskScore?: number): 'critical' | 'high' | 'other' {
  const s = (sev || '').toUpperCase();
  if (s === 'CRITICAL' || (typeof riskScore === 'number' && riskScore >= 80)) return 'critical';
  if (s === 'HIGH' || (typeof riskScore === 'number' && riskScore >= 60)) return 'high';
  return 'other';
}

export function AttackTrendsChart({ findings, events }: AttackTrendsChartProps) {
  const [granularity, setGranularity] = useState<'month' | 'year'>('month');
  const [selectedYear, setSelectedYear] = useState<string>('ALL');
  const [hoveredKey, setHoveredKey] = useState<string | null>(null);

  // Normalize all attack/finding records with valid timestamps
  const records = useMemo(() => {
    const seen = new Set<string>();
    const items: Array<{ date: Date; tier: 'critical' | 'high' | 'other' }> = [];

    for (const f of findings) {
      const ts = f.detected_at;
      if (!ts) continue;
      const d = new Date(ts);
      if (Number.isNaN(d.getTime())) continue;
      seen.add(`finding:${f.id}`);
      items.push({ date: d, tier: classifySeverity(f.severity, f.riskScore) });
    }

    for (const e of events) {
      if (!e.timestamp) continue;
      const key = `event:${e.event_id}`;
      if (seen.has(key)) continue;
      const d = new Date(e.timestamp);
      if (Number.isNaN(d.getTime())) continue;
      const action = (e.canonical_action || '').toLowerCase();
      const isFailure = (e.outcome || '').toLowerCase() === 'failure';
      const isHighRiskAction = /privilege|escalat|root|public|credential|iam|policy|delete|disable/.test(action);
      if (!isFailure && !isHighRiskAction && e.mfa_used !== false) continue;
      const tier: 'critical' | 'high' | 'other' =
        isHighRiskAction && (isFailure || e.mfa_used === false)
          ? 'critical'
          : isHighRiskAction || isFailure
          ? 'high'
          : 'other';
      items.push({ date: d, tier });
    }

    return items;
  }, [findings, events]);

  const availableYears = useMemo(() => {
    const yrs = new Set<number>();
    for (const r of records) {
      yrs.add(r.date.getUTCFullYear());
    }
    if (yrs.size === 0) {
      yrs.add(new Date().getUTCFullYear());
    }
    return Array.from(yrs).sort((a, b) => a - b);
  }, [records]);

  const buckets: Bucket[] = useMemo(() => {
    if (granularity === 'year') {
      const map = new Map<number, Bucket>();
      for (const y of availableYears) {
        map.set(y, { key: String(y), label: String(y), total: 0, critical: 0, high: 0, other: 0 });
      }
      for (const r of records) {
        const y = r.date.getUTCFullYear();
        const b = map.get(y);
        if (b) {
          b.total += 1;
          b[r.tier] += 1;
        }
      }
      return Array.from(map.values());
    }

    // Monthly mode
    const targetYear =
      selectedYear === 'ALL'
        ? availableYears[availableYears.length - 1]
        : Number(selectedYear);

    // If ALL years and multiple years exist, show chronological YYYY-MM buckets for active months
    if (selectedYear === 'ALL' && availableYears.length > 1) {
      const map = new Map<string, Bucket>();
      for (const r of records) {
        const y = r.date.getUTCFullYear();
        const m = r.date.getUTCMonth();
        const key = `${y}-${String(m + 1).padStart(2, '0')}`;
        if (!map.has(key)) {
          map.set(key, {
            key,
            label: `${MONTH_NAMES[m]} '${String(y).slice(-2)}`,
            total: 0,
            critical: 0,
            high: 0,
            other: 0,
          });
        }
        const b = map.get(key)!;
        b.total += 1;
        b[r.tier] += 1;
      }
      return Array.from(map.entries())
        .sort(([a], [b]) => a.localeCompare(b))
        .map(([, v]) => v);
    }

    // Single year (or all records in one year): full 12-month Jan-Dec timeline
    const months: Bucket[] = MONTH_NAMES.map((name, idx) => ({
      key: `${targetYear}-${String(idx + 1).padStart(2, '0')}`,
      label: name,
      total: 0,
      critical: 0,
      high: 0,
      other: 0,
    }));

    for (const r of records) {
      if (r.date.getUTCFullYear() === targetYear) {
        const b = months[r.date.getUTCMonth()];
        b.total += 1;
        b[r.tier] += 1;
      }
    }
    return months;
  }, [records, granularity, selectedYear, availableYears]);

  const stats = useMemo(() => {
    const total = buckets.reduce((s, b) => s + b.total, 0);
    const critical = buckets.reduce((s, b) => s + b.critical, 0);
    const peak = buckets.reduce<Bucket | null>(
      (best, b) => (!best || b.total > best.total ? b : best),
      null
    );
    const maxVal = Math.max(1, ...buckets.map(b => b.total));

    // Compare last two non-zero buckets for trend delta
    const nonZero = buckets.filter(b => b.total > 0);
    let deltaText = 'Steady';
    let deltaColor = 'var(--text-secondary)';
    if (nonZero.length >= 2) {
      const prev = nonZero[nonZero.length - 2].total;
      const curr = nonZero[nonZero.length - 1].total;
      const pct = Math.round(((curr - prev) / prev) * 100);
      if (pct > 0) {
        deltaText = `+${pct}% vs prior`;
        deltaColor = 'var(--status-critical)';
      } else if (pct < 0) {
        deltaText = `${pct}% vs prior`;
        deltaColor = 'var(--status-pass)';
      }
    }

    return {
      total,
      criticalPct: total > 0 ? Math.round((critical / total) * 100) : 0,
      peakLabel: peak && peak.total > 0 ? `${peak.label} (${peak.total})` : 'No spikes',
      maxVal,
      deltaText,
      deltaColor,
    };
  }, [buckets]);

  const hoveredBucket = useMemo(
    () => buckets.find(b => b.key === hoveredKey) || null,
    [buckets, hoveredKey]
  );

  // SVG chart geometry
  const chartHeight = 190;
  const chartWidth = Math.max(520, buckets.length * 52);
  const padLeft = 36;
  const padRight = 16;
  const padTop = 18;
  const padBottom = 30;
  const plotW = chartWidth - padLeft - padRight;
  const plotH = chartHeight - padTop - padBottom;
  const slotW = buckets.length > 0 ? plotW / buckets.length : plotW;
  const barW = Math.min(30, Math.max(12, slotW * 0.54));

  const trendPoints = buckets
    .map((b, i) => {
      const cx = padLeft + slotW * i + slotW / 2;
      const cy = padTop + plotH - (b.total / stats.maxVal) * plotH;
      return `${cx},${cy}`;
    })
    .join(' ');

  return (
    <div className="surface-card" style={{ display: 'flex', flexDirection: 'column', gap: '16px' }}>
      {/* Header & Controls */}
      <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', flexWrap: 'wrap', gap: '12px' }}>
        <div style={{ display: 'flex', alignItems: 'center', gap: '10px' }}>
          <div style={{
            width: '32px',
            height: '32px',
            borderRadius: '6px',
            backgroundColor: 'rgba(239, 68, 68, 0.12)',
            border: '1px solid rgba(239, 68, 68, 0.3)',
            display: 'flex',
            alignItems: 'center',
            justifyContent: 'center',
          }}>
            <BarChart3 size={16} style={{ color: 'var(--status-critical)' }} />
          </div>
          <div>
            <h3 style={{ margin: 0 }}>Attack Activity by Year & Month</h3>
            <span className="caption">Temporal KPI distribution of detected threats &amp; high-risk findings</span>
          </div>
        </div>

        <div style={{ display: 'flex', alignItems: 'center', gap: '8px', flexWrap: 'wrap' }}>
          {granularity === 'month' && (
            <div style={{ display: 'flex', alignItems: 'center', gap: '6px' }}>
              <Calendar size={13} style={{ color: 'var(--text-secondary)' }} />
              <select
                aria-label="Filter attacks by year"
                value={selectedYear}
                onChange={e => setSelectedYear(e.target.value)}
                style={{
                  backgroundColor: 'var(--bg-primary)',
                  color: 'var(--text-primary)',
                  border: '1px solid var(--border)',
                  borderRadius: '6px',
                  padding: '4px 8px',
                  fontSize: '12px',
                  height: '28px',
                }}
              >
                <option value="ALL">All Years</option>
                {availableYears.map(y => (
                  <option key={y} value={String(y)}>{y}</option>
                ))}
              </select>
            </div>
          )}

          <div style={{ display: 'flex', gap: '4px' }}>
            <button
              type="button"
              className={`btn ${granularity === 'month' ? 'btn-primary' : 'btn-secondary'}`}
              style={{ height: '28px', minHeight: '28px', padding: '0 10px', fontSize: '12px' }}
              onClick={() => setGranularity('month')}
            >
              By Month
            </button>
            <button
              type="button"
              className={`btn ${granularity === 'year' ? 'btn-primary' : 'btn-secondary'}`}
              style={{ height: '28px', minHeight: '28px', padding: '0 10px', fontSize: '12px' }}
              onClick={() => setGranularity('year')}
            >
              By Year
            </button>
          </div>
        </div>
      </div>

      {/* Mini KPI Strip */}
      <div style={{
        display: 'grid',
        gridTemplateColumns: 'repeat(auto-fit, minmax(140px, 1fr))',
        gap: '10px',
      }}>
        <div style={{ backgroundColor: 'var(--bg-primary)', border: '1px solid var(--border)', borderRadius: '6px', padding: '10px 12px' }}>
          <div className="caption">Total Attacks</div>
          <div style={{ fontSize: '20px', fontWeight: 700, marginTop: '2px' }}>{stats.total}</div>
        </div>
        <div style={{ backgroundColor: 'var(--bg-primary)', border: '1px solid var(--border)', borderRadius: '6px', padding: '10px 12px' }}>
          <div className="caption">Peak Period</div>
          <div style={{ fontSize: '15px', fontWeight: 700, marginTop: '4px', color: 'var(--status-warning)' }}>{stats.peakLabel}</div>
        </div>
        <div style={{ backgroundColor: 'var(--bg-primary)', border: '1px solid var(--border)', borderRadius: '6px', padding: '10px 12px' }}>
          <div className="caption">Critical Share</div>
          <div style={{ fontSize: '20px', fontWeight: 700, marginTop: '2px', color: 'var(--status-critical)' }}>{stats.criticalPct}%</div>
        </div>
        <div style={{ backgroundColor: 'var(--bg-primary)', border: '1px solid var(--border)', borderRadius: '6px', padding: '10px 12px' }}>
          <div className="caption" style={{ display: 'flex', alignItems: 'center', gap: '4px' }}>
            <TrendingUp size={12} /> Period Trend
          </div>
          <div style={{ fontSize: '15px', fontWeight: 700, marginTop: '4px', color: stats.deltaColor }}>{stats.deltaText}</div>
        </div>
      </div>

      {/* SVG Stacked Bar + Trend Line Chart */}
      <div style={{ position: 'relative', overflowX: 'auto' }}>
        <svg
          viewBox={`0 0 ${chartWidth} ${chartHeight}`}
          style={{ width: '100%', minWidth: '500px', height: '200px', display: 'block' }}
          role="img"
          aria-label="Attacks by year and month chart"
        >
          {/* Horizontal grid lines */}
          {[0, 0.25, 0.5, 0.75, 1].map((ratio, idx) => {
            const y = padTop + plotH - ratio * plotH;
            const tickVal = Math.round(stats.maxVal * ratio);
            return (
              <g key={idx}>
                <line
                  x1={padLeft}
                  y1={y}
                  x2={chartWidth - padRight}
                  y2={y}
                  stroke="rgba(148, 163, 184, 0.14)"
                  strokeDasharray={ratio === 0 ? undefined : '3 3'}
                />
                <text
                  x={padLeft - 6}
                  y={y + 4}
                  textAnchor="end"
                  fill="var(--text-muted)"
                  fontSize="10"
                >
                  {tickVal}
                </text>
              </g>
            );
          })}

          {/* Stacked bars */}
          {buckets.map((b, i) => {
            const x = padLeft + slotW * i + (slotW - barW) / 2;
            const totalH = (b.total / stats.maxVal) * plotH;
            const critH = (b.critical / stats.maxVal) * plotH;
            const highH = (b.high / stats.maxVal) * plotH;
            const otherH = Math.max(0, totalH - critH - highH);

            const yOther = padTop + plotH - otherH;
            const yHigh = yOther - highH;
            const yCrit = yHigh - critH;
            const isHovered = hoveredKey === b.key;

            return (
              <g
                key={b.key}
                onMouseEnter={() => setHoveredKey(b.key)}
                onMouseLeave={() => setHoveredKey(null)}
                style={{ cursor: 'pointer' }}
              >
                {isHovered && (
                  <rect
                    x={padLeft + slotW * i + 2}
                    y={padTop}
                    width={slotW - 4}
                    height={plotH}
                    rx={4}
                    fill="rgba(148, 163, 184, 0.08)"
                  />
                )}

                {otherH > 0 && (
                  <rect x={x} y={yOther} width={barW} height={otherH} rx={2} fill="var(--accent)" opacity={0.85} />
                )}
                {highH > 0 && (
                  <rect x={x} y={yHigh} width={barW} height={highH} rx={2} fill="var(--status-warning)" opacity={0.9} />
                )}
                {critH > 0 && (
                  <rect x={x} y={yCrit} width={barW} height={critH} rx={2} fill="var(--status-critical)" />
                )}

                {b.total > 0 && (
                  <text
                    x={x + barW / 2}
                    y={padTop + plotH - totalH - 5}
                    textAnchor="middle"
                    fill="var(--text-primary)"
                    fontSize="10"
                    fontWeight="600"
                  >
                    {b.total}
                  </text>
                )}

                <text
                  x={x + barW / 2}
                  y={chartHeight - 8}
                  textAnchor="middle"
                  fill={isHovered ? 'var(--text-primary)' : 'var(--text-secondary)'}
                  fontSize="10"
                  fontWeight={isHovered ? '700' : '500'}
                >
                  {b.label}
                </text>
              </g>
            );
          })}

          {/* Trend polyline */}
          {buckets.length > 1 && (
            <polyline
              fill="none"
              stroke="#38bdf8"
              strokeWidth="1.75"
              strokeLinejoin="round"
              strokeLinecap="round"
              points={trendPoints}
              opacity={0.75}
            />
          )}
        </svg>
      </div>

      {/* Legend + Hover Inspection Bar */}
      <div style={{
        display: 'flex',
        justifyContent: 'space-between',
        alignItems: 'center',
        flexWrap: 'wrap',
        gap: '12px',
        paddingTop: '8px',
        borderTop: '1px solid var(--border)',
        fontSize: '12px',
      }}>
        <div style={{ display: 'flex', alignItems: 'center', gap: '14px', flexWrap: 'wrap' }}>
          <span style={{ display: 'inline-flex', alignItems: 'center', gap: '6px' }}>
            <span style={{ width: '10px', height: '10px', borderRadius: '2px', backgroundColor: 'var(--status-critical)' }} />
            Critical
          </span>
          <span style={{ display: 'inline-flex', alignItems: 'center', gap: '6px' }}>
            <span style={{ width: '10px', height: '10px', borderRadius: '2px', backgroundColor: 'var(--status-warning)' }} />
            High
          </span>
          <span style={{ display: 'inline-flex', alignItems: 'center', gap: '6px' }}>
            <span style={{ width: '10px', height: '10px', borderRadius: '2px', backgroundColor: 'var(--accent)' }} />
            Medium / Low
          </span>
          <span style={{ display: 'inline-flex', alignItems: 'center', gap: '6px' }}>
            <span style={{ width: '14px', height: '2px', backgroundColor: '#38bdf8' }} />
            Trend
          </span>
        </div>

        <div className="caption">
          {hoveredBucket
            ? `${hoveredBucket.label}: ${hoveredBucket.total} attacks (${hoveredBucket.critical} critical, ${hoveredBucket.high} high, ${hoveredBucket.other} other)`
            : 'Hover over any bar to inspect monthly/yearly breakdown'}
        </div>
      </div>
    </div>
  );
}
