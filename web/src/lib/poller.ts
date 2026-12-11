/**
 * Shared polling engine (FE-6). One correct implementation for every periodic
 * refetch in the app, modeled on the program-feed store (lib/program-feed.ts):
 *
 *  - Chained setTimeout scheduled AFTER each run settles — never setInterval —
 *    so a slow request can never overlap the next tick.
 *  - AbortController per run: stop()/hide aborts in-flight work, and a run-id
 *    sequence guard drops completions from superseded runs (stop then start).
 *  - Pauses while the tab is hidden (visibilityState); becoming visible polls
 *    immediately instead of waiting out the interval.
 *  - Exponential backoff with ±20% jitter on failure (capped), reset on success,
 *    so an outage does not turn every open tab into a retry hammer.
 *
 * Usage (React): prefer the usePolling hook in hooks/use-polling.ts, which
 * wires this to the browser env. Migrated sites: sessions-tab, dashboard,
 * tasks list. New pollers should use this helper, not a raw setInterval:
 * the task receives an AbortSignal, should bail out when it aborts, and should
 * let errors propagate so backoff engages (onError can surface them).
 */

/** Everything the poller touches outside itself, so it can be tested without a browser. */
export interface PollEnv {
  setTimer(run: () => void, ms: number): unknown;
  clearTimer(handle: unknown): void;
  isVisible(): boolean;
  onVisibilityChange(run: () => void): () => void;
  /** Jitter source in [0, 1). Defaults to Math.random. */
  random?: () => number;
}

export type PollTask = (signal: AbortSignal) => Promise<void> | void;

export interface PollerOptions {
  /** Cadence at rest, in milliseconds. */
  intervalMs: number;
  /** Longest backoff between retries. Defaults to 60s. */
  maxBackoffMs?: number;
  /** Poll immediately on start (default true); false waits for the first timer. */
  immediate?: boolean;
  /** Called with the consecutive-failure count after each failed run. */
  onError?: (error: unknown, failures: number) => void;
}

export interface Poller {
  start(): void;
  stop(): void;
  /** Run one poll now if idle (started pollers reschedule from it). Resolves when the run settles. */
  pollNow(): Promise<void>;
  readonly running: boolean;
  /** Consecutive failures since the last success. */
  readonly failures: number;
}

export const DEFAULT_MAX_BACKOFF_MS = 60_000;

/**
 * Delay before the next run: intervalMs doubled per consecutive failure,
 * capped at maxBackoffMs, then jittered by ±20% (random() = 0.5 is neutral).
 */
export function pollDelay(
  intervalMs: number,
  failures: number,
  maxBackoffMs: number,
  random: () => number = Math.random,
): number {
  const exponent = Math.min(Math.max(failures, 0), 10);
  const nominal = Math.min(intervalMs * 2 ** exponent, maxBackoffMs);
  const jitter = 0.8 + random() * 0.4;
  return Math.round(nominal * jitter);
}

/**
 * Creates a chained-timeout poller over the given task. The poller is inert
 * until start(); stop() is idempotent and aborts any in-flight run.
 */
export function createPoller(env: PollEnv, task: PollTask, options: PollerOptions): Poller {
  const intervalMs = options.intervalMs;
  const maxBackoffMs = options.maxBackoffMs ?? DEFAULT_MAX_BACKOFF_MS;
  const random = env.random ?? Math.random;
  const immediate = options.immediate ?? true;

  let started = false;
  let timer: unknown = null;
  let failures = 0;
  // Monotonic run id: bumped on every run start and on stop/hide, so a
  // completion from a superseded run can never schedule over the current one.
  // activeRunId is the id of the run currently executing (0 when idle); only
  // that run may clear it when it settles.
  let runSeq = 0;
  let activeRunId = 0;
  let controller: AbortController | null = null;
  let detachVisibility: (() => void) | null = null;
  let currentRun: Promise<void> | null = null;

  function clearPendingTimer() {
    if (timer === null) return;
    env.clearTimer(timer);
    timer = null;
  }

  function schedule() {
    if (!started || activeRunId !== 0 || timer !== null) return;
    timer = env.setTimer(
      () => {
        timer = null;
        void run();
      },
      pollDelay(intervalMs, failures, maxBackoffMs, random),
    );
  }

  /** Supersede whatever is running: its late completion becomes a no-op. */
  function supersede() {
    runSeq += 1;
    activeRunId = 0;
    currentRun = null;
    controller?.abort();
    controller = null;
  }

  async function run(): Promise<void> {
    if (activeRunId !== 0) return currentRun ?? Promise.resolve();
    const seq = ++runSeq;
    activeRunId = seq;
    const mine = new AbortController();
    controller = mine;
    // Holder so the settle block can recognize its own promise even when a
    // synchronously-throwing task settles before the const assignment below.
    const self: { promise: Promise<void> | null } = { promise: null };
    const execution = (async () => {
      let failed = false;
      let error: unknown = null;
      try {
        await task(mine.signal);
      } catch (caught) {
        // Our own abort (stop/hide) is cancellation, not a failure.
        if (!mine.signal.aborted) {
          failed = true;
          error = caught;
        }
      }
      if (seq === activeRunId) {
        activeRunId = 0;
        if (self.promise !== null && currentRun === self.promise) currentRun = null;
      }
      if (controller === mine) controller = null;
      if (!started || seq !== runSeq) return;
      if (failed) {
        failures += 1;
        try {
          options.onError?.(error, failures);
        } catch {
          // A reporting hook that throws must not kill the poller.
        }
      } else {
        failures = 0;
      }
      if (env.isVisible()) schedule();
    })();
    self.promise = execution;
    currentRun = execution;
    return execution;
  }

  function onVisibility() {
    if (!env.isVisible()) {
      clearPendingTimer();
      supersede();
      return;
    }
    if (started) void run();
  }

  return {
    start() {
      if (started) return;
      started = true;
      detachVisibility = env.onVisibilityChange(onVisibility);
      if (!env.isVisible()) return;
      if (immediate) void run();
      else schedule();
    },
    stop() {
      if (!started) return;
      started = false;
      supersede();
      clearPendingTimer();
      detachVisibility?.();
      detachVisibility = null;
    },
    pollNow() {
      if (activeRunId !== 0) return currentRun ?? Promise.resolve();
      // A manual poll replaces any pending timer; run() reschedules from here.
      clearPendingTimer();
      return run();
    },
    get running() {
      return started;
    },
    get failures() {
      return failures;
    },
  };
}
