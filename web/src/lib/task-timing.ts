/**
 * Timing fields shared by the task detail header and its budget rail.
 * All timestamps are Unix seconds. `paused` is the live task-control state,
 * which can be true while the persisted status still says "running".
 */
export interface TaskTimingFields {
  status: string;
  created_unix?: number;
  completed_unix?: number;
  paused_unix?: number;
  active_seconds?: number;
  active_since_unix?: number;
  timeout_seconds?: number;
  deadline_unix?: number;
}

export interface TaskTimingView {
  endRefUnix: number;
  activeElapsedSec: number;
  remainingSec: number | null;
  budgetPctUsed: number | null;
}

const TERMINAL_STATUSES = new Set(["done", "failed", "timeout"]);

export function computeTaskTiming(task: TaskTimingFields, paused: boolean, nowUnix: number): TaskTimingView {
  const terminal = TERMINAL_STATUSES.has(task.status);
  const completedAt = task.completed_unix ?? 0;
  const pausedAt = task.paused_unix ?? 0;
  const endRefUnix = terminal && completedAt > 0 ? completedAt : paused && pausedAt > 0 ? pausedAt : nowUnix;

  const activeSeconds = task.active_seconds ?? 0;
  const activeSince = task.active_since_unix ?? 0;
  const liveSpan = !terminal && !paused && activeSince > 0 ? Math.max(0, nowUnix - activeSince) : 0;
  let activeElapsedSec = 0;
  if (activeSeconds > 0 || activeSince > 0) {
    activeElapsedSec = activeSeconds + liveSpan;
  } else if ((task.created_unix ?? 0) > 0) {
    activeElapsedSec = Math.max(0, endRefUnix - (task.created_unix ?? 0));
  }

  const timeoutSec = task.timeout_seconds ?? 0;
  const deadlineUnix = task.deadline_unix ?? 0;
  const remainingSec = deadlineUnix > 0 ? Math.max(0, deadlineUnix - endRefUnix) : null;
  const budgetPctUsed =
    timeoutSec > 0 && remainingSec !== null
      ? Math.min(100, Math.max(0, Math.round(((timeoutSec - remainingSec) / timeoutSec) * 100)))
      : timeoutSec > 0
        ? Math.min(100, Math.round((activeElapsedSec / timeoutSec) * 100))
        : null;

  return { endRefUnix, activeElapsedSec, remainingSec, budgetPctUsed };
}
