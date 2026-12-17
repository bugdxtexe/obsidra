import * as React from "react";

import { cn } from "@/lib/utils";

interface RadialGaugeProps {
  /** 0 to 100. */
  value: number;
  size?: number;
  strokeWidth?: number;
  color?: string;
  className?: string;
  label?: string;
  children?: React.ReactNode;
}

export function RadialGauge({
  value,
  size = 76,
  strokeWidth = 6,
  color = "var(--signal)",
  className,
  label,
  children,
}: RadialGaugeProps) {
  const uid = React.useId().replace(/[:]/g, "");
  const radius = (size - strokeWidth) / 2;
  const center = size / 2;
  const circumference = 2 * Math.PI * radius;
  const safe = Math.max(0, Math.min(100, Number.isFinite(value) ? value : 0));
  const offset = circumference * (1 - safe / 100);

  // Tip dot coordinates in unrotated space (-90° starts at top).
  const tipAngle = (safe / 100) * 2 * Math.PI - Math.PI / 2;
  const tipX = center + radius * Math.cos(tipAngle);
  const tipY = center + radius * Math.sin(tipAngle);

  return (
    <div
      className={cn(
        "group/gauge relative inline-flex shrink-0 items-center justify-center transition-transform duration-200 hover:scale-105",
        className,
      )}
      style={{ width: size, height: size }}
      role="img"
      aria-label={label ?? `${Math.round(safe)} percent`}
    >
      <svg
        width={size}
        height={size}
        viewBox={`0 0 ${size} ${size}`}
        className="overflow-visible"
        style={{ filter: `drop-shadow(0 0 6px ${color})` }}
        aria-hidden="true"
      >
        <defs>
          <linearGradient id={`gauge-grad-${uid}`} x1="0%" y1="0%" x2="100%" y2="100%">
            <stop offset="0%" stopColor={color} />
            <stop offset="60%" stopColor="var(--signal-2)" />
            <stop offset="100%" stopColor="var(--ion)" />
          </linearGradient>
        </defs>
        <g transform={`rotate(-90 ${center} ${center})`}>
          <circle cx={center} cy={center} r={radius} fill="none" stroke="var(--border)" strokeWidth={strokeWidth} />
          <circle
            cx={center}
            cy={center}
            r={radius}
            fill="none"
            stroke={`url(#gauge-grad-${uid})`}
            strokeWidth={strokeWidth}
            strokeLinecap="round"
            className="gauge-draw"
            style={
              {
                "--gauge-circumference": circumference,
                "--gauge-offset": offset,
              } as React.CSSProperties
            }
          />
        </g>
        {safe > 0 && (
          <g>
            <circle cx={tipX} cy={tipY} r={strokeWidth * 0.8} fill="var(--ion)" fillOpacity="0.22" />
            <circle cx={tipX} cy={tipY} r={strokeWidth * 0.36} fill="var(--ion)" />
          </g>
        )}
      </svg>
      <div className="absolute inset-0 flex flex-col items-center justify-center leading-none">{children}</div>
    </div>
  );
}
