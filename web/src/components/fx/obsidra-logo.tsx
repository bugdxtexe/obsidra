"use client";

import * as React from "react";

import { cn } from "@/lib/utils";

type LogoSize = "xs" | "sm" | "md" | "lg";

const SIZE_PX: Record<LogoSize, number> = {
  xs: 20,
  sm: 32,
  md: 56,
  lg: 184,
};

interface ObsidraLogoProps {
  /** Preset size or explicit pixel width (viewBox is 120×96, matching the real mark). */
  size?: LogoSize | number;
  /** Enable hover shear, plasma glint sweep, and click-to-pulse sonar ring. */
  interactive?: boolean;
  /** Enable subtle pointer-tracked 3D tilt (ideal for md/lg hero emblems). */
  tilt?: boolean;
  /** Show a fine rotating orbital scan arc around the obsidian ring (real live state). */
  live?: boolean;
  /** Incrementing external trigger to fire the plasma blade sweep & sonar pulse. */
  pulseKey?: number;
  onPulse?: () => void;
  className?: string;
}

/**
 * Interactive vector emblem faithfully sculpted from the Obsidra mark:
 * an obsidian-chrome split ring sheared diagonally from bottom-left to top-right
 * by a violet-magenta plasma slash with twin seam glints.
 */
export function ObsidraLogo({
  size = "sm",
  interactive = true,
  tilt = false,
  live = false,
  pulseKey = 0,
  onPulse,
  className,
}: ObsidraLogoProps) {
  const uid = React.useId().replace(/[:]/g, "");
  const px = typeof size === "number" ? size : SIZE_PX[size];
  const height = Math.round((px * 96) / 120);

  const [localPulse, setLocalPulse] = React.useState(0);
  const [tiltStyle, setTiltStyle] = React.useState<{ rx: number; ry: number; lx: number; ly: number }>({
    rx: 0,
    ry: 0,
    lx: 50,
    ly: 35,
  });

  const activePulse = localPulse + pulseKey;

  const handlePointerMove = React.useCallback(
    (e: React.PointerEvent<HTMLSpanElement>) => {
      if (!tilt) return;
      const rect = e.currentTarget.getBoundingClientRect();
      if (rect.width <= 0 || rect.height <= 0) return;
      const nx = (e.clientX - rect.left) / rect.width;
      const ny = (e.clientY - rect.top) / rect.height;
      setTiltStyle({
        rx: (0.5 - ny) * 16,
        ry: (nx - 0.5) * 18,
        lx: Math.round(nx * 100),
        ly: Math.round(ny * 100),
      });
    },
    [tilt],
  );

  const handlePointerLeave = React.useCallback(() => {
    if (!tilt) return;
    setTiltStyle({ rx: 0, ry: 0, lx: 50, ly: 35 });
  }, [tilt]);

  const handleClick = React.useCallback(() => {
    if (!interactive) return;
    setLocalPulse((n) => n + 1);
    onPulse?.();
  }, [interactive, onPulse]);

  const showDetail = px >= 44;

  return (
    <span
      onPointerMove={tilt ? handlePointerMove : undefined}
      onPointerLeave={tilt ? handlePointerLeave : undefined}
      onClick={interactive ? handleClick : undefined}
      className={cn(
        "relative inline-flex select-none items-center justify-center",
        interactive && "obsidra-logo-interactive cursor-pointer",
        className,
      )}
      style={{
        width: px,
        height,
        perspective: tilt ? "520px" : undefined,
      }}
      aria-hidden="true"
    >
      {/* Click-triggered sonar ring */}
      {activePulse > 0 && (
        <span
          key={`sonar-${activePulse}`}
          className="obsidra-sonar-ring pointer-events-none absolute rounded-full border border-signal/70"
          style={{
            width: Math.round(height * 0.86),
            height: Math.round(height * 0.86),
          }}
        />
      )}

      <svg
        aria-hidden="true"
        viewBox="0 0 120 96"
        width={px}
        height={height}
        fill="none"
        className="overflow-visible transition-transform duration-200 ease-out"
        style={
          tilt
            ? {
                transform: `rotateX(${tiltStyle.rx.toFixed(1)}deg) rotateY(${tiltStyle.ry.toFixed(1)}deg)`,
              }
            : undefined
        }
      >
        <defs>
          {/* Upper obsidian-chrome arc metallic gradient */}
          <linearGradient id={`chrome-top-${uid}`} x1={`${Math.max(0, tiltStyle.lx - 35)}%`} y1="0%" x2="95%" y2="100%">
            <stop offset="0%" stopColor="#f5f3ff" />
            <stop offset="32%" stopColor="#d4d0e4" />
            <stop offset="72%" stopColor="#8d83a8" />
            <stop offset="100%" stopColor="#5c4d7a" />
          </linearGradient>

          {/* Lower obsidian-chrome arc metallic gradient */}
          <linearGradient id={`chrome-bot-${uid}`} x1="10%" y1="0%" x2="92%" y2="100%">
            <stop offset="0%" stopColor="#e2def0" />
            <stop offset="38%" stopColor="#8e87a6" />
            <stop offset="78%" stopColor="#3f3a4d" />
            <stop offset="100%" stopColor="#201d29" />
          </linearGradient>

          {/* Plasma diagonal blade gradient */}
          <linearGradient id={`blade-${uid}`} x1="8%" y1="92%" x2="94%" y2="8%">
            <stop offset="0%" stopColor="#6d28d9" />
            <stop offset="28%" stopColor="#a855f7" />
            <stop offset="56%" stopColor="#e879f9" />
            <stop offset="82%" stopColor="#a855f7" />
            <stop offset="100%" stopColor="#f0abfc" />
          </linearGradient>

          {/* Crisp specular highlight along the blade */}
          <linearGradient id={`blade-edge-${uid}`} x1="12%" y1="88%" x2="90%" y2="12%">
            <stop offset="0%" stopColor="#c4b5fd" stopOpacity="0.4" />
            <stop offset="48%" stopColor="#ffffff" stopOpacity="0.95" />
            <stop offset="100%" stopColor="#f5d0fe" stopOpacity="0.7" />
          </linearGradient>

          {/* Subtle orbital telemetry arc gradient */}
          <linearGradient id={`orbit-${uid}`} x1="0%" y1="0%" x2="100%" y2="100%">
            <stop offset="0%" stopColor="var(--ion)" stopOpacity="0.9" />
            <stop offset="50%" stopColor="var(--signal)" stopOpacity="0.65" />
            <stop offset="100%" stopColor="var(--signal-2)" stopOpacity="0" />
          </linearGradient>

          {/* Soft glow filter reserved solely for the plasma cut on large/medium emblems */}
          {showDetail && (
            <filter id={`plasma-glow-${uid}`} x="-25%" y="-25%" width="150%" height="150%">
              <feGaussianBlur stdDeviation="2.4" result="blur" />
              <feMerge>
                <feMergeNode in="blur" />
                <feMergeNode in="SourceGraphic" />
              </feMerge>
            </filter>
          )}
        </defs>

        {/* Live orbital scanner ring (only rendered when live=true) */}
        {live && (
          <g className="obsidra-orbit">
            <circle
              cx="60"
              cy="48"
              r="42"
              stroke={`url(#orbit-${uid})`}
              strokeWidth={showDetail ? 1.15 : 1.7}
              strokeDasharray="48 216"
              strokeLinecap="round"
            />
            <circle cx="96" cy="26" r={showDetail ? 1.8 : 2.2} fill="var(--ion)" />
          </g>
        )}

        {/* Upper-left sheared obsidian chrome arc (from ~135° clockwise to ~315°) */}
        <g className="obsidra-mark-upper">
          <path
            d="M 33.8 66.2 A 31.8 31.8 0 0 1 82.8 26.2 L 73.6 33.4 A 20.8 20.8 0 0 0 42.4 59.6 Z"
            fill={`url(#chrome-top-${uid})`}
            stroke="rgba(255,255,255,0.48)"
            strokeWidth={showDetail ? 0.75 : 1.05}
            strokeLinejoin="round"
          />
          {showDetail && (
            <path
              d="M 36.4 63.4 A 28.5 28.5 0 0 1 79.4 28.4"
              stroke="rgba(255,255,255,0.42)"
              strokeWidth="0.9"
              strokeLinecap="round"
            />
          )}
        </g>

        {/* Lower-right sheared obsidian chrome arc */}
        <g className="obsidra-mark-lower">
          <path
            d="M 86.2 29.8 A 31.8 31.8 0 0 1 37.2 69.8 L 46.4 62.6 A 20.8 20.8 0 0 0 77.6 36.4 Z"
            fill={`url(#chrome-bot-${uid})`}
            stroke="rgba(255,255,255,0.34)"
            strokeWidth={showDetail ? 0.75 : 1.05}
            strokeLinejoin="round"
          />
          {showDetail && (
            <path
              d="M 83.2 33.0 A 28.5 28.5 0 0 1 40.6 67.6"
              stroke="rgba(167,139,250,0.35)"
              strokeWidth="0.9"
              strokeLinecap="round"
            />
          )}
        </g>

        {/* Diagonal razor plasma slash */}
        <g className="obsidra-mark-blade" filter={showDetail ? `url(#plasma-glow-${uid})` : undefined}>
          <polygon
            points="7,90 48,51 56,50 113,6 70,45 62,47"
            fill={`url(#blade-${uid})`}
            stroke="rgba(245,208,254,0.62)"
            strokeWidth={showDetail ? 0.55 : 0.75}
            strokeLinejoin="round"
          />
          {/* Razor core specular line */}
          <line
            x1="15"
            y1="83.5"
            x2="105"
            y2="12.5"
            stroke={`url(#blade-edge-${uid})`}
            strokeWidth={showDetail ? 1.2 : 1.5}
            strokeLinecap="round"
          />
          {/* Traveling sheen flash on hover or click pulse */}
          <line
            key={`sheen-${activePulse}`}
            x1="9"
            y1="88"
            x2="111"
            y2="8"
            stroke="#ffffff"
            strokeWidth={showDetail ? 2.1 : 2.5}
            strokeLinecap="round"
            className={cn("obsidra-blade-sheen", activePulse > 0 && "obsidra-blade-sheen-pulse")}
          />
        </g>

        {/* Dual seam lens-flare glints (bottom-left cut & top-right cut) */}
        <g className="obsidra-mark-glint">
          <g transform="translate(36, 65)">
            <line
              x1="-8"
              y1="0"
              x2="8"
              y2="0"
              stroke="#f0abfc"
              strokeWidth={showDetail ? 1.1 : 1.4}
              strokeLinecap="round"
            />
            <line
              x1="0"
              y1="-4.5"
              x2="0"
              y2="4.5"
              stroke="#ffffff"
              strokeWidth={showDetail ? 0.9 : 1.2}
              strokeLinecap="round"
            />
            <circle cx="0" cy="0" r={showDetail ? 1.7 : 2.1} fill="#ffffff" />
          </g>
          <g transform="translate(86, 26)">
            <line
              x1="-6"
              y1="0"
              x2="6"
              y2="0"
              stroke="#c4b5fd"
              strokeWidth={showDetail ? 0.95 : 1.2}
              strokeLinecap="round"
            />
            <line
              x1="0"
              y1="-3.5"
              x2="0"
              y2="3.5"
              stroke="#ffffff"
              strokeWidth={showDetail ? 0.8 : 1.0}
              strokeLinecap="round"
            />
            <circle cx="0" cy="0" r={showDetail ? 1.3 : 1.6} fill="#ffffff" />
          </g>
        </g>
      </svg>
    </span>
  );
}
