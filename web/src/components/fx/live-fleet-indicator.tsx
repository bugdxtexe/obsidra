"use client";

import * as React from "react";

import Link from "next/link";

import { EngineStateGlyph, WorkerWaveGlyph } from "@/components/fx/animated-icons";
import { usePolling } from "@/hooks/use-polling";
import { api } from "@/lib/api";
import { cn } from "@/lib/utils";

/**
 * Compact live telemetry badge in the global header bar.
 * Polls `/api/stats` gently (10s, cached server-side) and reflects real
 * engine state across every screen in the console. Clicking jumps to Tasks.
 */
export function LiveFleetIndicator({ className }: { className?: string }) {
  const [mode, setMode] = React.useState<string>("idle");
  const [inFlight, setInFlight] = React.useState<number>(0);
  const [captureOn, setCaptureOn] = React.useState<boolean>(false);
  const [loaded, setLoaded] = React.useState<boolean>(false);

  usePolling(
    async (signal) => {
      try {
        const s = await api.stats();
        if (signal.aborted) return;
        setMode(s.engine_mode ?? "idle");
        setInFlight(s.active_task?.in_flight ?? 0);
        setCaptureOn(Boolean(s.traffic_enabled));
        setLoaded(true);
      } catch {
        // Keep last known telemetry on transient failure.
      }
    },
    { intervalMs: 10_000 },
  );

  if (!loaded) return null;

  const isExploring = mode === "exploring" || inFlight > 0;

  return (
    <Link
      href="/function/tasks"
      prefetch={false}
      className={cn(
        "hidden items-center gap-1.5 rounded-md border px-2 py-1 font-mono text-[10px] tracking-[0.04em] transition-colors md:inline-flex",
        isExploring
          ? "border-cyan-400/25 bg-cyan-400/[0.08] text-ion hover:bg-cyan-400/[0.14]"
          : "border-border bg-muted/40 text-muted-foreground hover:border-[var(--signal-line)] hover:text-foreground",
        className,
      )}
      title={
        isExploring
          ? `Engine exploring · ${inFlight} active ${inFlight === 1 ? "worker" : "workers"} · capture ${captureOn ? "on" : "off"}`
          : `Engine ${mode} · capture ${captureOn ? "on" : "off"}`
      }
    >
      {isExploring ? (
        <>
          <EngineStateGlyph state="exploring" className="size-3" />
          <span className="tabular-nums">{inFlight > 0 ? `${inFlight} active` : "exploring"}</span>
          <WorkerWaveGlyph active className="ml-0.5 h-2.5" />
        </>
      ) : (
        <>
          <EngineStateGlyph state={mode} className="size-3" />
          <span>{captureOn ? "capture on" : mode}</span>
        </>
      )}
    </Link>
  );
}
