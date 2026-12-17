"use client";

import * as React from "react";

import { cn } from "@/lib/utils";

interface SparklineProps {
  values: number[];
  width?: number;
  height?: number;
  /** Stroke colour. Defaults to the plasma signal. */
  color?: string;
  className?: string;
  /** Accessible summary. Decorative by default because the number sits next to it. */
  label?: string;
  /** Draw the area under the line. */
  area?: boolean;
  /** Enable interactive pointer scrubbing with crosshair & bucket readout. */
  interactive?: boolean;
  /** Format hovered bucket label (index 0..values.length-1). */
  formatBucket?: (index: number, value: number, total: number) => string;
}

function buildPath(values: number[], width: number, height: number, pad: number) {
  const max = Math.max(...values, 1);
  const min = Math.min(...values, 0);
  const span = max - min || 1;
  const innerH = height - pad * 2;
  const step = values.length > 1 ? (width - pad * 2) / (values.length - 1) : 0;

  const points = values.map((value, index) => {
    const x = pad + index * step;
    const y = pad + innerH - ((value - min) / span) * innerH;
    return [x, y] as const;
  });

  if (points.length === 1) {
    return { line: `M ${points[0][0]} ${points[0][1]} L ${width - pad} ${points[0][1]}`, points };
  }

  // A sharp polyline reads as instrumentation; a smoothed curve reads as a
  // marketing chart. The console uses the former.
  const line = points.map(([x, y], index) => `${index === 0 ? "M" : "L"} ${x.toFixed(2)} ${y.toFixed(2)}`).join(" ");
  return { line, points };
}

export function Sparkline({
  values,
  width = 260,
  height = 56,
  color = "var(--signal)",
  className,
  label,
  area = true,
  interactive = true,
  formatBucket,
}: SparklineProps) {
  const id = React.useId().replace(/[:]/g, "");
  const data = values.length > 0 ? values : [0];
  const pad = 4;
  const { line, points } = React.useMemo(() => buildPath(data, width, height, pad), [data, width, height]);
  const areaPath = `${line} L ${width - pad} ${height - pad} L ${pad} ${height - pad} Z`;

  const [hoverIdx, setHoverIdx] = React.useState<number | null>(null);

  const handlePointerMove = React.useCallback(
    (e: React.PointerEvent<SVGSVGElement>) => {
      if (!interactive || points.length === 0) return;
      const rect = e.currentTarget.getBoundingClientRect();
      if (rect.width <= 0) return;
      const ratio = Math.max(0, Math.min(1, (e.clientX - rect.left) / rect.width));
      const idx = Math.round(ratio * (points.length - 1));
      setHoverIdx(idx);
    },
    [interactive, points.length],
  );

  const activePoint = hoverIdx !== null && hoverIdx < points.length ? points[hoverIdx] : null;
  const activeVal = hoverIdx !== null && hoverIdx < data.length ? data[hoverIdx] : null;

  const hoverLabel =
    hoverIdx !== null && activeVal !== null
      ? formatBucket
        ? formatBucket(hoverIdx, activeVal, data.length)
        : `-${(data.length - 1 - hoverIdx) * 2}m · ${activeVal}`
      : null;

  return (
    <div className={cn("relative w-full", className)}>
      {hoverLabel && activePoint && (
        <div
          className="pointer-events-none absolute -top-6 z-10 -translate-x-1/2 whitespace-nowrap rounded border border-border bg-popover/95 px-1.5 py-0.5 font-mono text-[9px] tabular-nums text-popover-foreground shadow-sm"
          style={{ left: `${Math.max(14, Math.min(86, (activePoint[0] / width) * 100))}%` }}
        >
          {hoverLabel}
        </div>
      )}
      <svg
        viewBox={`0 0 ${width} ${height}`}
        width="100%"
        height={height}
        preserveAspectRatio="none"
        className={cn("overflow-visible", interactive && "cursor-crosshair")}
        style={{ filter: `drop-shadow(0 0 5px ${color})` }}
        role={label ? "img" : undefined}
        aria-label={label}
        aria-hidden={label ? undefined : true}
        onPointerMove={interactive ? handlePointerMove : undefined}
        onPointerLeave={interactive ? () => setHoverIdx(null) : undefined}
      >
        <defs>
          <linearGradient id={`spark-${id}`} x1="0" y1="0" x2="0" y2="1">
            <stop offset="0%" stopColor={color} stopOpacity="0.3" />
            <stop offset="100%" stopColor={color} stopOpacity="0" />
          </linearGradient>
          <linearGradient id={`spark-stroke-${id}`} x1="0" y1="0" x2="1" y2="0">
            <stop offset="0%" stopColor={color} />
            <stop offset="65%" stopColor="var(--signal-2)" />
            <stop offset="100%" stopColor="var(--ion)" />
          </linearGradient>
        </defs>
        {area && <path d={areaPath} fill={`url(#spark-${id})`} />}
        <path
          d={line}
          fill="none"
          stroke={`url(#spark-stroke-${id})`}
          strokeWidth="1.65"
          strokeLinecap="round"
          strokeLinejoin="round"
          pathLength={1}
          className="spark-draw"
        />
        {activePoint && (
          <g>
            <line
              x1={activePoint[0]}
              y1={pad}
              x2={activePoint[0]}
              y2={height - pad}
              stroke="var(--ion)"
              strokeOpacity="0.45"
              strokeWidth="1"
              strokeDasharray="2 2"
            />
            <circle cx={activePoint[0]} cy={activePoint[1]} r="5" fill="var(--ion)" fillOpacity="0.22" />
            <circle
              cx={activePoint[0]}
              cy={activePoint[1]}
              r="2.4"
              fill="var(--ion)"
              stroke="var(--card)"
              strokeWidth="1"
            />
          </g>
        )}
      </svg>
    </div>
  );
}
