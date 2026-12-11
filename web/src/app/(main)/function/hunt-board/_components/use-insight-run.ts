"use client";

import * as React from "react";

import { usePolling } from "@/hooks/use-polling";
import { api } from "@/lib/api";
import type { InsightStatus } from "@/lib/types";

const POLL_MS = 2000;

/**
 * Tracks the LLM analysis run. The status is read once on mount, then every two seconds
 * for as long as a run is in progress, so a run started by the automatic refresh shows up
 * too. onSettled fires once when a run that was running has ended.
 */
export function useInsightRun(onSettled: (status: InsightStatus) => void) {
  const [status, setStatus] = React.useState<InsightStatus | null>(null);
  const wasRunning = React.useRef(false);
  const settled = React.useRef(onSettled);

  React.useEffect(() => {
    settled.current = onSettled;
  }, [onSettled]);

  const refresh = React.useCallback(async (): Promise<InsightStatus | null> => {
    try {
      const next = await api.programs.insightStatus();
      setStatus(next);
      const ended = wasRunning.current && !next.running;
      wasRunning.current = next.running;
      if (ended) settled.current(next);
      return next;
    } catch {
      // A failed poll keeps the last known status; the next tick tries again.
      return null;
    }
  }, []);

  /** Call right after asking for a run, so a run that ends before the first poll still settles. */
  const markStarted = React.useCallback(() => {
    wasRunning.current = true;
  }, []);

  React.useEffect(() => {
    void refresh();
  }, [refresh]);

  const running = status?.running === true;
  usePolling(
    async (signal) => {
      if (signal.aborted) return;
      await refresh();
    },
    { intervalMs: POLL_MS, immediate: false, enabled: running },
  );

  return { status, refresh, markStarted };
}
