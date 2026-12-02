import type { JSX } from 'preact';
import { useState } from 'preact/hooks';

interface PointXY {
  x: number;
  y: number;
}

const SVG_W = 320;
const SVG_H = 104;
const PAD_X = 6;
const PAD_TOP = 10;
const PAD_BOTTOM = 10;
const PLOT_W = SVG_W - PAD_X * 2;
const PLOT_H = SVG_H - PAD_TOP - PAD_BOTTOM;
const BASE_Y = PAD_TOP + PLOT_H;

function buildSmoothPath(pts: PointXY[]): string {
  if (pts.length === 0) return '';
  if (pts.length === 1) {
    return `M ${pts[0].x.toFixed(1)} ${pts[0].y.toFixed(1)}`;
  }
  if (pts.length === 2) {
    return `M ${pts[0].x.toFixed(1)} ${pts[0].y.toFixed(1)} L ${pts[1].x.toFixed(1)} ${pts[1].y.toFixed(1)}`;
  }
  const clampY = (y: number) => Math.max(PAD_TOP, Math.min(BASE_Y, y));
  let d = `M ${pts[0].x.toFixed(1)} ${pts[0].y.toFixed(1)}`;
  for (let i = 0; i < pts.length - 1; i++) {
    const p0 = pts[Math.max(0, i - 1)];
    const p1 = pts[i];
    const p2 = pts[i + 1];
    const p3 = pts[Math.min(pts.length - 1, i + 2)];
    const cp1x = p1.x + (p2.x - p0.x) / 6;
    const cp1y = clampY(p1.y + (p2.y - p0.y) / 6);
    const cp2x = p2.x - (p3.x - p1.x) / 6;
    const cp2y = clampY(p2.y - (p3.y - p1.y) / 6);
    d += ` C ${cp1x.toFixed(1)} ${cp1y.toFixed(1)}, ${cp2x.toFixed(1)} ${cp2y.toFixed(1)}, ${p2.x.toFixed(1)} ${p2.y.toFixed(1)}`;
  }
  return d;
}

function mapSeries(values: number[], maxVal: number): PointXY[] {
  const safeMax = maxVal > 0 ? maxVal : 1;
  const n = values.length;
  return values.map((v, i) => {
    const x = n <= 1 ? PAD_X + PLOT_W : PAD_X + (i / (n - 1)) * PLOT_W;
    const ratio = Math.max(0, Math.min(1, v / safeMax));
    const y = BASE_Y - ratio * PLOT_H;
    return { x, y };
  });
}

export interface M3ExpressiveChartProps {
  id: string;
  title: string;
  primary: number[];
  primaryLabel: string;
  primaryColor?: string;
  secondary?: number[];
  secondaryLabel?: string;
  secondaryColor?: string;
  fixedMax?: number;
  formatValue: (v: number) => string;
  isLive?: boolean;
  emptyHint?: string;
}

export function M3ExpressiveChart({
  id,
  title,
  primary,
  primaryLabel,
  primaryColor = 'var(--md-primary)',
  secondary,
  secondaryLabel,
  secondaryColor = 'var(--md-warning)',
  fixedMax,
  formatValue,
  isLive = false,
  emptyHint = '',
}: M3ExpressiveChartProps): JSX.Element {
  const [hoverIdx, setHoverIdx] = useState<number | null>(null);

  const count = primary.length;
  const peakPrimary = primary.reduce((m, v) => Math.max(m, v), 0);
  const peakSecondary = secondary ? secondary.reduce((m, v) => Math.max(m, v), 0) : 0;
  const rawMax = Math.max(peakPrimary, peakSecondary);
  const scaleMax =
    fixedMax != null ? fixedMax : rawMax > 0 ? rawMax * 1.15 : 1;

  const pts1 = mapSeries(primary, scaleMax);
  const pts2 = secondary ? mapSeries(secondary, scaleMax) : [];
  const line1 = buildSmoothPath(pts1);
  const line2 = pts2.length > 0 ? buildSmoothPath(pts2) : '';
  const area1 =
    pts1.length >= 2
      ? `${line1} L ${pts1[pts1.length - 1].x.toFixed(1)} ${BASE_Y} L ${pts1[0].x.toFixed(1)} ${BASE_Y} Z`
      : '';

  const activeIdx =
    hoverIdx != null && hoverIdx >= 0 && hoverIdx < count
      ? hoverIdx
      : Math.max(0, count - 1);
  const activeVal1 = count > 0 ? primary[activeIdx] : 0;
  const activeVal2 =
    secondary && activeIdx < secondary.length ? secondary[activeIdx] : null;
  const activePt1 = count > 0 ? pts1[activeIdx] : null;
  const activePt2 = pts2.length > activeIdx ? pts2[activeIdx] : null;

  const handlePointer = (e: PointerEvent) => {
    if (count < 2) return;
    const svg = e.currentTarget as SVGSVGElement;
    const rect = svg.getBoundingClientRect();
    if (rect.width <= 0) return;
    const relX = ((e.clientX - rect.left) / rect.width) * SVG_W;
    const clamped = Math.max(PAD_X, Math.min(PAD_X + PLOT_W, relX));
    const idx = Math.round(((clamped - PAD_X) / PLOT_W) * (count - 1));
    setHoverIdx(Math.max(0, Math.min(count - 1, idx)));
  };

  const gradId = `m3g-${id}`;

  return (
    <div className="m3-card chart-card">
      <div className="card-header" style={{ marginBottom: 0 }}>
        <h3 className="card-title">{title}</h3>
        <div className="chart-readout">
          <span style={{ color: primaryColor }}>{formatValue(activeVal1)}</span>
          {activeVal2 != null && (
            <span style={{ color: secondaryColor, fontSize: '0.78rem' }}>
              / {formatValue(activeVal2)}
            </span>
          )}
        </div>
      </div>

      <div className="chart-wrap">
        <svg
          className="chart-svg"
          viewBox={`0 0 ${SVG_W} ${SVG_H}`}
          preserveAspectRatio="none"
          role="img"
          aria-label={title}
          onPointerMove={handlePointer}
          onPointerLeave={() => setHoverIdx(null)}
        >
          <defs>
            <linearGradient id={gradId} x1="0" y1="0" x2="0" y2="1">
              <stop offset="0%" stop-color={primaryColor} stop-opacity="0.32" />
              <stop offset="100%" stop-color={primaryColor} stop-opacity="0.02" />
            </linearGradient>
          </defs>

          {/* Subtle M3E reference guide lines */}
          <line
            x1={PAD_X}
            y1={PAD_TOP + PLOT_H * 0.5}
            x2={PAD_X + PLOT_W}
            y2={PAD_TOP + PLOT_H * 0.5}
            stroke="var(--md-outline-variant)"
            stroke-width="1"
            stroke-dasharray="3 4"
            opacity="0.55"
          />
          <line
            x1={PAD_X}
            y1={BASE_Y}
            x2={PAD_X + PLOT_W}
            y2={BASE_Y}
            stroke="var(--md-outline-variant)"
            stroke-width="1"
            opacity="0.4"
          />

          {area1 && <path d={area1} fill={`url(#${gradId})`} />}

          {line2 && (
            <path
              d={line2}
              fill="none"
              stroke={secondaryColor}
              stroke-width="1.8"
              stroke-linecap="round"
              stroke-linejoin="round"
              opacity="0.88"
            />
          )}

          {line1 && (
            <path
              d={line1}
              fill="none"
              stroke={primaryColor}
              stroke-width="2.4"
              stroke-linecap="round"
              stroke-linejoin="round"
            />
          )}

          {hoverIdx != null && activePt1 && (
            <line
              x1={activePt1.x}
              y1={PAD_TOP}
              x2={activePt1.x}
              y2={BASE_Y}
              stroke="var(--md-outline)"
              stroke-width="1"
              stroke-dasharray="2 3"
            />
          )}

          {activePt2 && (
            <circle cx={activePt2.x} cy={activePt2.y} r="3" fill={secondaryColor} />
          )}

          {activePt1 && (
            <>
              {(isLive || hoverIdx != null) && (
                <circle
                  cx={activePt1.x}
                  cy={activePt1.y}
                  r="7"
                  fill={primaryColor}
                  opacity="0.22"
                />
              )}
              <circle
                cx={activePt1.x}
                cy={activePt1.y}
                r="3.8"
                fill={primaryColor}
                stroke="var(--md-surface-low)"
                stroke-width="1.5"
              />
            </>
          )}
        </svg>
      </div>

      <div className="chart-legend">
        <div className="chip-row" style={{ gap: '10px' }}>
          <span className="legend-pill">
            <span className="legend-swatch" style={{ background: primaryColor }} />
            {primaryLabel}
          </span>
          {secondaryLabel && (
            <span className="legend-pill">
              <span className="legend-swatch" style={{ background: secondaryColor }} />
              {secondaryLabel}
            </span>
          )}
        </div>
        <span className="tabular">
          {count <= 1 && emptyHint
            ? emptyHint
            : `peak ${formatValue(Math.max(peakPrimary, peakSecondary))}`}
        </span>
      </div>
    </div>
  );
}
