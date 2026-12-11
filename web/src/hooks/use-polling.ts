"use client";

import * as React from "react";

import { createPoller, type PollEnv, type PollTask } from "@/lib/poller";

/**
 * usePolling — the shared periodic-refetch hook (FE-6).
 *
 * Documented pattern for every poller in the app (the engine lives in
 * lib/poller.ts, modeled on hooks/use-program-feed.ts):
 *
 *   usePolling(async (signal) => {
 *     const data = await fetchSomething();
 *     if (signal.aborted) return;   // unmounted / hidden / stopped mid-flight
 *     setState(data);
 *   }, { intervalMs: 5000 });
 *
 * Guarantees the raw setInterval sites lacked: the next run is chained only
 * after the previous settles (no overlap), hidden tabs pause (and abort
 * in-flight work), failures back off exponentially with jitter instead of
 * hammering a down backend, and unmount stops everything. Let fetch errors
 * propagate out of the task so backoff engages; use onError to surface them.
 * The latest task closure is always invoked, so changing deps (taskId, …)
 * needs no effect rewiring — just capture them in the task.
 */

export interface UsePollingOptions {
  intervalMs: number;
  maxBackoffMs?: number;
  /** Poll immediately on mount (default true). */
  immediate?: boolean;
  /** When false, the poller is stopped (default true). */
  enabled?: boolean;
  onError?: (error: unknown, failures: number) => void;
}

/** Browser PollEnv for imperative createPoller users (e.g. recon scan launch). */
export const browserPollEnv: PollEnv = {
  setTimer: (run, ms) => window.setTimeout(run, ms),
  clearTimer: (handle) => window.clearTimeout(handle as number),
  isVisible: () => document.visibilityState === "visible",
  onVisibilityChange: (run) => {
    document.addEventListener("visibilitychange", run);
    return () => document.removeEventListener("visibilitychange", run);
  },
};

export function usePolling(task: PollTask, options: UsePollingOptions): void {
  const taskRef = React.useRef(task);
  taskRef.current = task;
  const onErrorRef = React.useRef(options.onError);
  onErrorRef.current = options.onError;

  const { enabled = true, immediate = true, intervalMs, maxBackoffMs } = options;

  React.useEffect(() => {
    if (!enabled) return;
    const poller = createPoller(browserPollEnv, (signal) => taskRef.current(signal), {
      intervalMs,
      maxBackoffMs,
      immediate,
      onError: (error, failures) => onErrorRef.current?.(error, failures),
    });
    poller.start();
    return () => poller.stop();
  }, [enabled, immediate, intervalMs, maxBackoffMs]);
}
