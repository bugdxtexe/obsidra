"use client";

import * as React from "react";

import { ObsidraLogo } from "@/components/fx/obsidra-logo";
import { cn } from "@/lib/utils";

interface RadarBlip {
  id: string;
  label: string;
  tone: "ion" | "signal" | "rose" | "amber";
  angleDeg: number;
  radiusPct: number;
}

interface HuntRadarVisualProps {
  runningTasks: number;
  criticalFindings: number;
  highFindings: number;
  totalFindings: number;
  captureOn: boolean;
  className?: string;
}

const TONE_FILL: Record<RadarBlip["tone"], string> = {
  ion: "var(--ion)",
  signal: "var(--signal)",
  rose: "#f43f5e",
  amber: "#f59e0b",
};

/**
 * Interactive tactical scope visualization for the Dashboard hero.
 * Every ring and blip maps directly to real live telemetry — no invented metrics:
 * - Orbital sweep runs only when hunts are actively running.
 * - Blips correspond to real running tasks and real critical/high findings.
 * - Clicking triggers a manual sonar ping; hovering a blip reveals its live readout.
 */
export function HuntRadarVisual({
  runningTasks,
  criticalFindings,
  highFindings,
  totalFindings,
  captureOn,
  className,
}: HuntRadarVisualProps) {
  const [pulseKey, setPulseKey] = React.useState(0);
  const [hoveredBlip, setHoveredBlip] = React.useState<RadarBlip | null>(null);

  const blips = React.useMemo<RadarBlip[]>(() => {
    const out: RadarBlip[] = [];
    const runN = Math.min(runningTasks, 4);
    for (let i = 0; i < runN; i++) {
      out.push({
        id: `run-${i}`,
        label: `Active hunt #${i + 1} (${runningTasks} running)`,
        tone: "ion",
        angleDeg: 35 + i * 82,
        radiusPct: 33 + (i % 2) * 8,
      });
    }
    const critN = Math.min(criticalFindings, 3);
    for (let i = 0; i < critN; i++) {
      out.push({
        id: `crit-${i}`,
        label: `${criticalFindings} critical finding${criticalFindings === 1 ? "" : "s"}`,
        tone: "rose",
        angleDeg: 145 + i * 54,
        radiusPct: 43,
      });
    }
    if (highFindings > 0) {
      out.push({
        id: "high-0",
        label: `${highFindings} high finding${highFindings === 1 ? "" : "s"}`,
        tone: "amber",
        angleDeg: 265,
        radiusPct: 38,
      });
    }
    return out;
  }, [runningTasks, criticalFindings, highFindings]);

  const active = runningTasks > 0;

  return (
    <div
      className={cn(
        "group/radar relative flex flex-col items-center justify-center rounded-xl border border-border/80 bg-background/25 px-3 py-3",
        className,
      )}
    >
      <button
        type="button"
        onClick={() => setPulseKey((n) => n + 1)}
        className="relative flex size-[122px] cursor-pointer items-center justify-center rounded-full focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring"
        aria-label={`Obsidra live telemetry scope: ${runningTasks} running hunts, ${totalFindings} findings, traffic capture ${captureOn ? "on" : "off"}. Activate to ping.`}
        title="Click to ping scope"
      >
        {/* Concentric tactical rings */}
        <svg viewBox="0 0 120 120" className="absolute inset-0 size-full overflow-visible" aria-hidden="true">
          <circle cx="60" cy="60" r="56" fill="none" stroke="var(--border)" strokeWidth="1" strokeDasharray="3 3" />
          <circle
            cx="60"
            cy="60"
            r="41"
            fill="none"
            stroke={captureOn ? "var(--ion)" : "var(--border)"}
            strokeOpacity={captureOn ? 0.35 : 0.7}
            strokeWidth="1"
          />
          <circle cx="60" cy="60" r="25" fill="none" stroke="var(--signal-line)" strokeWidth="1" />
          <line x1="60" y1="2" x2="60" y2="12" stroke="var(--border)" strokeWidth="1" />
          <line x1="60" y1="108" x2="60" y2="118" stroke="var(--border)" strokeWidth="1" />
          <line x1="2" y1="60" x2="12" y2="60" stroke="var(--border)" strokeWidth="1" />
          <line x1="108" y1="60" x2="118" y2="60" stroke="var(--border)" strokeWidth="1" />

          {/* Sweeping radar wedge — rotates only while hunts are genuinely running */}
          {active && (
            <g className="obsidra-radar-sweep">
              <path d="M60 60 L60 4 A56 56 0 0 1 106 28 Z" fill="var(--signal)" fillOpacity="0.14" />
              <line x1="60" y1="60" x2="60" y2="4" stroke="var(--ion)" strokeWidth="1.2" strokeOpacity="0.7" />
            </g>
          )}

          {/* Real telemetry blips */}
          {blips.map((b) => {
            const rad = ((b.angleDeg - 90) * Math.PI) / 180;
            const x = 60 + Math.cos(rad) * (b.radiusPct * 1.12);
            const y = 60 + Math.sin(rad) * (b.radiusPct * 1.12);
            const isSel = hoveredBlip?.id === b.id;
            return (
              <g
                key={b.id}
                onPointerEnter={() => setHoveredBlip(b)}
                onPointerLeave={() => setHoveredBlip(null)}
                className="cursor-pointer"
              >
                <circle
                  cx={x}
                  cy={y}
                  r={isSel ? 7 : 5}
                  fill={TONE_FILL[b.tone]}
                  fillOpacity={isSel ? 0.32 : 0.16}
                  className="transition-all duration-150"
                />
                <circle cx={x} cy={y} r={isSel ? 3.2 : 2.3} fill={TONE_FILL[b.tone]} />
              </g>
            );
          })}
        </svg>

        {/* Interactive Obsidra mark at the center */}
        <ObsidraLogo size={54} interactive={false} live={active} pulseKey={pulseKey} />
      </button>

      <div className="mt-1.5 min-h-[14px] max-w-[144px] truncate text-center font-mono text-[8.5px] uppercase tracking-[0.11em] text-muted-foreground">
        {hoveredBlip
          ? hoveredBlip.label
          : active
            ? `${runningTasks} live · ${totalFindings} findings`
            : captureOn
              ? "scope ready · capture on"
              : "scope standby"}
      </div>
    </div>
  );
}
