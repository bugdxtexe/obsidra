"use client";

import type * as React from "react";

import { cn } from "@/lib/utils";

interface AnimatedIconProps {
  className?: string;
  active?: boolean;
}

/**
 * Bespoke interactive SVG icons for Obsidra's core security & navigation surfaces.
 * Motion triggers on parent hover (`.group/nav-item:hover`, `.group:hover`) or
 * active state (`[data-active="true"]`), keeping resting chrome calm and crisp.
 */
export function NavAnimatedIcon({
  id,
  active = false,
  fallback: Fallback,
  className,
}: {
  id: string;
  active?: boolean;
  fallback?: React.ComponentType<{ className?: string }>;
  className?: string;
}) {
  const cls = cn("oi-svg size-4 shrink-0", className);
  const accent = active ? "var(--signal)" : "currentColor";

  switch (id) {
    case "dashboard":
      return (
        <svg
          viewBox="0 0 24 24"
          fill="none"
          stroke="currentColor"
          strokeWidth="1.75"
          strokeLinecap="round"
          strokeLinejoin="round"
          className={cls}
          aria-hidden="true"
        >
          <rect x="3.5" y="3.5" width="7" height="7" rx="1.5" />
          <rect
            x="13.5"
            y="3.5"
            width="7"
            height="7"
            rx="1.5"
            className="oi-part oi-cell-pop"
            stroke={accent}
            fill={active ? "var(--signal-soft)" : "none"}
          />
          <rect x="3.5" y="13.5" width="7" height="7" rx="1.5" />
          <rect x="13.5" y="13.5" width="7" height="7" rx="1.5" />
        </svg>
      );

    case "hunt":
    case "tasks":
      return (
        <svg
          viewBox="0 0 24 24"
          fill="none"
          stroke="currentColor"
          strokeWidth="1.75"
          strokeLinecap="round"
          strokeLinejoin="round"
          className={cls}
          aria-hidden="true"
        >
          <circle cx="12" cy="12" r="8.25" />
          <g className="oi-part oi-reticle">
            <line x1="12" y1="2" x2="12" y2="5.5" stroke={accent} />
            <line x1="12" y1="18.5" x2="12" y2="22" stroke={accent} />
            <line x1="2" y1="12" x2="5.5" y2="12" stroke={accent} />
            <line x1="18.5" y1="12" x2="22" y2="12" stroke={accent} />
          </g>
          <circle cx="12" cy="12" r="2.1" className="oi-part oi-reticle-core" fill={accent} stroke="none" />
        </svg>
      );

    case "findings":
      return (
        <svg
          viewBox="0 0 24 24"
          fill="none"
          stroke="currentColor"
          strokeWidth="1.75"
          strokeLinecap="round"
          strokeLinejoin="round"
          className={cls}
          aria-hidden="true"
        >
          <path d="M12 3L4.5 6.5V12c0 4.5 3.1 7.6 7.5 9" className="oi-part oi-crack-left" />
          <path d="M12 3l7.5 3.5V12c0 4.5-3.1 7.6-7.5 9" className="oi-part oi-crack-right" />
          <path d="M13.2 7.5L10.3 12h3.4l-2.9 4.5" stroke={accent} className="oi-part oi-node-pulse" />
        </svg>
      );

    case "traffic":
      return (
        <svg
          viewBox="0 0 24 24"
          fill="none"
          stroke="currentColor"
          strokeWidth="1.75"
          strokeLinecap="round"
          strokeLinejoin="round"
          className={cls}
          aria-hidden="true"
        >
          <line x1="2.5" y1="12" x2="21.5" y2="12" strokeOpacity="0.22" />
          <path d="M2.5 12h3.5l2.3-6.2 3.4 12.4 2.8-8.2 1.8 2h5.2" className="oi-part oi-wave" stroke={accent} />
        </svg>
      );

    case "programs":
      return (
        <svg
          viewBox="0 0 24 24"
          fill="none"
          stroke="currentColor"
          strokeWidth="1.75"
          strokeLinecap="round"
          strokeLinejoin="round"
          className={cls}
          aria-hidden="true"
        >
          <circle cx="12" cy="12" r="9" strokeOpacity="0.85" />
          <circle cx="12" cy="12" r="5" strokeOpacity="0.5" />
          <g className="oi-part oi-radar-needle">
            <line x1="12" y1="12" x2="18.2" y2="5.8" stroke={accent} />
            <circle cx="16.5" cy="7.5" r="1.35" fill={accent} stroke="none" />
          </g>
          <circle cx="12" cy="12" r="1.4" fill="currentColor" stroke="none" />
        </svg>
      );

    case "assets":
      return (
        <svg
          viewBox="0 0 24 24"
          fill="none"
          stroke="currentColor"
          strokeWidth="1.75"
          strokeLinecap="round"
          strokeLinejoin="round"
          className={cls}
          aria-hidden="true"
        >
          <line x1="12" y1="7" x2="6.5" y2="16" strokeOpacity="0.65" />
          <line x1="12" y1="7" x2="17.5" y2="16" strokeOpacity="0.65" />
          <line x1="7.5" y1="17.5" x2="16.5" y2="17.5" strokeOpacity="0.45" />
          <circle cx="12" cy="5.5" r="2.4" className="oi-part oi-node-pulse" stroke={accent} />
          <circle cx="5.5" cy="17.5" r="2.1" className="oi-part oi-crack-left" />
          <circle cx="18.5" cy="17.5" r="2.1" className="oi-part oi-crack-right" />
        </svg>
      );

    case "hunt-board":
      return (
        <svg
          viewBox="0 0 24 24"
          fill="none"
          stroke="currentColor"
          strokeWidth="1.75"
          strokeLinecap="round"
          strokeLinejoin="round"
          className={cls}
          aria-hidden="true"
        >
          <path
            d="M12 3c2.4 3 5.5 5.4 5.5 10a5.5 5.5 0 0 1-11 0c0-2.2 1-4.1 2.2-5.6.2 1.5 1 2.3 1.9 2.3 0-2.7.5-4.7 1.4-6.7z"
            className="oi-part oi-flame"
          />
          <path
            d="M12 13.5c1.1 1.1 1.7 2.1 1.7 3.2a1.7 1.7 0 0 1-3.4 0c0-1.1.6-2.1 1.7-3.2z"
            stroke={accent}
            className="oi-part oi-node-pulse"
          />
        </svg>
      );

    case "chat":
      return (
        <svg
          viewBox="0 0 24 24"
          fill="none"
          stroke="currentColor"
          strokeWidth="1.75"
          strokeLinecap="round"
          strokeLinejoin="round"
          className={cls}
          aria-hidden="true"
        >
          <path d="M4.5 5.5h15a1.5 1.5 0 0 1 1.5 1.5v8.5a1.5 1.5 0 0 1-1.5 1.5H9.5L5 20.5V17H4.5A1.5 1.5 0 0 1 3 15.5V7a1.5 1.5 0 0 1 1.5-1.5z" />
          <line x1="7.5" y1="10.2" x2="12.5" y2="10.2" className="oi-part oi-slider-a" stroke={accent} />
          <line x1="7.5" y1="13.2" x2="15.5" y2="13.2" strokeOpacity="0.65" />
        </svg>
      );

    case "commands":
      return (
        <svg
          viewBox="0 0 24 24"
          fill="none"
          stroke="currentColor"
          strokeWidth="1.75"
          strokeLinecap="round"
          strokeLinejoin="round"
          className={cls}
          aria-hidden="true"
        >
          <rect x="3" y="4.5" width="18" height="15" rx="2.2" />
          <path d="M7 9.5l3 2.5-3 2.5" className="oi-part oi-slider-a" />
          <line x1="12.5" y1="14.5" x2="16.8" y2="14.5" className="oi-part oi-cursor" stroke={accent} />
        </svg>
      );

    case "llm-records":
      return (
        <svg
          viewBox="0 0 24 24"
          fill="none"
          stroke="currentColor"
          strokeWidth="1.75"
          strokeLinecap="round"
          strokeLinejoin="round"
          className={cls}
          aria-hidden="true"
        >
          <circle cx="12" cy="12" r="2" fill={accent} stroke="none" />
          <path d="M8.5 8.5a5 5 0 0 0 0 7M15.5 8.5a5 5 0 0 1 0 7" className="oi-part oi-radio-1" stroke={accent} />
          <path
            d="M5.6 5.6a9 9 0 0 0 0 12.8M18.4 5.6a9 9 0 0 1 0 12.8"
            className="oi-part oi-radio-2"
            strokeOpacity="0.7"
          />
        </svg>
      );

    case "llm":
    case "system":
      return (
        <svg
          viewBox="0 0 24 24"
          fill="none"
          stroke="currentColor"
          strokeWidth="1.75"
          strokeLinecap="round"
          strokeLinejoin="round"
          className={cls}
          aria-hidden="true"
        >
          <polygon points="12,3 19.5,7.3 19.5,16.7 12,21 4.5,16.7 4.5,7.3" />
          <circle cx="12" cy="12" r="3" className="oi-part oi-node-pulse" stroke={accent} />
          <g className="oi-part oi-spin-tick" strokeOpacity="0.6">
            <line x1="12" y1="3" x2="12" y2="9" />
            <line x1="12" y1="15" x2="12" y2="21" />
          </g>
        </svg>
      );

    case "agents":
      return (
        <svg
          viewBox="0 0 24 24"
          fill="none"
          stroke="currentColor"
          strokeWidth="1.75"
          strokeLinecap="round"
          strokeLinejoin="round"
          className={cls}
          aria-hidden="true"
        >
          <rect x="4" y="6.5" width="16" height="12" rx="3" />
          <line x1="12" y1="3" x2="12" y2="6.5" />
          <line x1="7.5" y1="12.5" x2="16.5" y2="12.5" strokeOpacity="0.25" />
          <line
            x1="10.2"
            y1="12.5"
            x2="13.8"
            y2="12.5"
            strokeWidth="2.4"
            className="oi-part oi-visor"
            stroke={accent}
          />
        </svg>
      );

    case "mcp":
      return (
        <svg
          viewBox="0 0 24 24"
          fill="none"
          stroke="currentColor"
          strokeWidth="1.75"
          strokeLinecap="round"
          strokeLinejoin="round"
          className={cls}
          aria-hidden="true"
        >
          <g className="oi-part oi-plug-a">
            <path d="M14.5 9.5l4-4" stroke={accent} />
            <path d="M12.5 7.5l4 4-2.2 2.2a2.8 2.8 0 0 1-4 0l0 0a2.8 2.8 0 0 1 0-4z" />
          </g>
          <g className="oi-part oi-plug-b">
            <path d="M5.5 18.5l4-4" />
            <path d="M8.5 11.5l4 4" strokeOpacity="0.55" />
          </g>
        </svg>
      );

    case "skills":
      return (
        <svg
          viewBox="0 0 24 24"
          fill="none"
          stroke="currentColor"
          strokeWidth="1.75"
          strokeLinecap="round"
          strokeLinejoin="round"
          className={cls}
          aria-hidden="true"
        >
          <path
            d="M12 3l2.2 6.8L21 12l-6.8 2.2L12 21l-2.2-6.8L3 12l6.8-2.2z"
            className="oi-part oi-spin-tick"
            stroke={accent}
          />
          <circle cx="12" cy="12" r="1.4" fill="currentColor" stroke="none" />
        </svg>
      );

    case "tools":
      return (
        <svg
          viewBox="0 0 24 24"
          fill="none"
          stroke="currentColor"
          strokeWidth="1.75"
          strokeLinecap="round"
          strokeLinejoin="round"
          className={cls}
          aria-hidden="true"
        >
          <path
            d="M14.7 6.3a4 4 0 0 0 5.4 5.4l-9.2 9.2a1.8 1.8 0 0 1-2.5 0l-1.3-1.3a1.8 1.8 0 0 1 0-2.5l9.2-9.2"
            className="oi-part oi-tilt"
          />
          <circle cx="8.5" cy="17.5" r="0.9" fill={accent} stroke="none" />
        </svg>
      );

    case "sync":
      return (
        <svg
          viewBox="0 0 24 24"
          fill="none"
          stroke="currentColor"
          strokeWidth="1.75"
          strokeLinecap="round"
          strokeLinejoin="round"
          className={cls}
          aria-hidden="true"
        >
          <g className="oi-part oi-spin-half">
            <path d="M4.5 12a7.5 7.5 0 0 1 12.8-5.3L19 8.5" stroke={accent} />
            <path d="M19.5 12a7.5 7.5 0 0 1-12.8 5.3L5 15.5" />
            <polyline points="19 4.5 19 8.5 15 8.5" stroke={accent} />
            <polyline points="5 19.5 5 15.5 9 15.5" />
          </g>
        </svg>
      );

    case "workspace":
      return (
        <svg
          viewBox="0 0 24 24"
          fill="none"
          stroke="currentColor"
          strokeWidth="1.75"
          strokeLinecap="round"
          strokeLinejoin="round"
          className={cls}
          aria-hidden="true"
        >
          <path d="M3.5 7a2 2 0 0 1 2-2h4.2l2 2.2H18.5a2 2 0 0 1 2 2v8a2 2 0 0 1-2 2h-13a2 2 0 0 1-2-2V7z" />
          <line x1="7.5" y1="12.5" x2="16.5" y2="12.5" className="oi-part oi-lift" stroke={accent} />
        </svg>
      );

    case "accounts":
      return (
        <svg
          viewBox="0 0 24 24"
          fill="none"
          stroke="currentColor"
          strokeWidth="1.75"
          strokeLinecap="round"
          strokeLinejoin="round"
          className={cls}
          aria-hidden="true"
        >
          <g className="oi-part oi-tilt">
            <circle cx="8" cy="14" r="4" stroke={accent} />
            <path d="M11 11l8.5-6.5" />
            <path d="M16.5 6.8l2 2.2" />
            <path d="M14 8.8l1.6 1.8" />
          </g>
        </svg>
      );

    case "intercept":
    case "admin":
      return (
        <svg
          viewBox="0 0 24 24"
          fill="none"
          stroke="currentColor"
          strokeWidth="1.75"
          strokeLinecap="round"
          strokeLinejoin="round"
          className={cls}
          aria-hidden="true"
        >
          <path d="M12 3l7.5 3v5.5c0 4.6-3.1 8-7.5 9.5-4.4-1.5-7.5-4.9-7.5-9.5V6L12 3z" />
          <line x1="8.5" y1="12" x2="15.5" y2="12" className="oi-part oi-spin-tick" stroke={accent} />
          <line x1="12" y1="8.5" x2="12" y2="15.5" className="oi-part oi-node-pulse" stroke={accent} />
        </svg>
      );

    case "notify":
      return (
        <svg
          viewBox="0 0 24 24"
          fill="none"
          stroke="currentColor"
          strokeWidth="1.75"
          strokeLinecap="round"
          strokeLinejoin="round"
          className={cls}
          aria-hidden="true"
        >
          <path d="M6.5 15.5V10a5.5 5.5 0 0 1 11 0v5.5l1.5 2H5l1.5-2z" className="oi-part oi-tilt" />
          <path d="M10 19.5a2 2 0 0 0 4 0" stroke={accent} />
        </svg>
      );

    case "settings":
      return (
        <svg
          viewBox="0 0 24 24"
          fill="none"
          stroke="currentColor"
          strokeWidth="1.75"
          strokeLinecap="round"
          strokeLinejoin="round"
          className={cls}
          aria-hidden="true"
        >
          <line x1="4" y1="8" x2="20" y2="8" strokeOpacity="0.6" />
          <line x1="4" y1="16" x2="20" y2="16" strokeOpacity="0.6" />
          <circle cx="9" cy="8" r="2.2" fill="var(--sidebar)" stroke={accent} className="oi-part oi-slider-a" />
          <circle cx="15" cy="16" r="2.2" fill="var(--sidebar)" stroke={accent} className="oi-part oi-slider-b" />
        </svg>
      );

    default:
      return Fallback ? <Fallback className={className} /> : null;
  }
}

/**
 * Live state glyph for engine badges. Animates ONLY when the engine is genuinely
 * exploring (scanning); idle/paused/stalled/done stay calm and unambiguous.
 */
export function EngineStateGlyph({ state, className }: { state: string; className?: string }) {
  const s = state.toLowerCase();
  const cls = cn("size-3.5 shrink-0", className);

  if (s === "exploring" || s === "running") {
    return (
      <svg viewBox="0 0 16 16" fill="none" className={cls} aria-hidden="true">
        <circle cx="8" cy="8" r="5.75" stroke="currentColor" strokeOpacity="0.22" strokeWidth="1.5" />
        <circle
          cx="8"
          cy="8"
          r="5.75"
          stroke="currentColor"
          strokeWidth="1.6"
          strokeLinecap="round"
          strokeDasharray="13 24"
          className="obsidra-orbit-fast"
        />
        <circle cx="8" cy="8" r="2" fill="currentColor" />
      </svg>
    );
  }

  if (s === "paused") {
    return (
      <svg viewBox="0 0 16 16" fill="none" className={cls} aria-hidden="true">
        <rect x="4.5" y="4" width="2.2" height="8" rx="0.8" fill="currentColor" />
        <rect x="9.3" y="4" width="2.2" height="8" rx="0.8" fill="currentColor" />
      </svg>
    );
  }

  if (s === "stalled") {
    return (
      <svg viewBox="0 0 16 16" fill="none" className={cls} aria-hidden="true">
        <circle cx="8" cy="8" r="5.75" stroke="currentColor" strokeWidth="1.5" strokeDasharray="6 3" />
        <line x1="8" y1="5" x2="8" y2="8.6" stroke="currentColor" strokeWidth="1.6" strokeLinecap="round" />
        <circle cx="8" cy="11.1" r="0.95" fill="currentColor" />
      </svg>
    );
  }

  if (s === "done" || s === "completed" || s === "met") {
    return (
      <svg viewBox="0 0 16 16" fill="none" className={cls} aria-hidden="true">
        <circle cx="8" cy="8" r="5.75" stroke="currentColor" strokeWidth="1.4" strokeOpacity="0.45" />
        <path
          d="M5.4 8.2l1.8 1.8 3.6-4"
          stroke="currentColor"
          strokeWidth="1.6"
          strokeLinecap="round"
          strokeLinejoin="round"
        />
      </svg>
    );
  }

  return (
    <svg viewBox="0 0 16 16" fill="none" className={cls} aria-hidden="true">
      <circle cx="8" cy="8" r="4.8" stroke="currentColor" strokeWidth="1.5" strokeOpacity="0.6" />
      <circle cx="8" cy="8" r="1.4" fill="currentColor" />
    </svg>
  );
}

/**
 * Compact 4-bar telemetry waveform for active worker count. Animates only while
 * workers are genuinely executing (`active === true`).
 */
export function WorkerWaveGlyph({ active, className }: { active: boolean; className?: string }) {
  if (!active) {
    return (
      <svg
        viewBox="0 0 14 12"
        fill="none"
        className={cn("size-3 shrink-0 text-muted-foreground", className)}
        aria-hidden="true"
      >
        <line
          x1="1"
          y1="6"
          x2="13"
          y2="6"
          stroke="currentColor"
          strokeWidth="1.4"
          strokeLinecap="round"
          strokeOpacity="0.55"
        />
      </svg>
    );
  }
  return (
    <span className={cn("live-eq", className)} aria-hidden="true">
      <span />
      <span />
      <span />
      <span />
    </span>
  );
}

/**
 * Micro circular progress ring showing exact goals met / total ratio.
 */
export function GoalRingGlyph({ met, total, className }: { met: number; total: number; className?: string }) {
  const r = 5.5;
  const c = 2 * Math.PI * r;
  const pct = total > 0 ? Math.max(0, Math.min(1, met / total)) : 0;
  const offset = c * (1 - pct);

  return (
    <svg viewBox="0 0 16 16" fill="none" className={cn("size-3.5 shrink-0 -rotate-90", className)} aria-hidden="true">
      <circle cx="8" cy="8" r={r} stroke="currentColor" strokeOpacity="0.22" strokeWidth="1.8" />
      <circle
        cx="8"
        cy="8"
        r={r}
        stroke="currentColor"
        strokeWidth="1.8"
        strokeLinecap="round"
        strokeDasharray={c}
        strokeDashoffset={offset}
        className="transition-[stroke-dashoffset] duration-500 ease-out"
      />
    </svg>
  );
}

export type { AnimatedIconProps };
