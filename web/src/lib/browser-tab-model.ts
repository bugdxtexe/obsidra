import type { BrowserLeaseView, BrowserTakeoverState } from "./types";

/**
 * A browser lease is live-streamable only while its durable row is
 * active/degraded, unexpired, and its takeover state is not releasing,
 * interrupted, blocked, or released. Released history must never be treated
 * as an agent-active browser.
 */
export function isLeaseStreamable(lease: BrowserLeaseView, nowMs = Date.now()): boolean {
  if (lease.status !== "active" && lease.status !== "degraded") return false;
  if (lease.expires_at && Date.parse(lease.expires_at) <= nowMs) return false;
  const state = lease.takeover ? lease.takeover.state : "agent_active";
  return state === "agent_active" || state === "operator_paused" || state === "operator_controlled";
}

/**
 * The UI's effective state for a lease. `takeover === null` means
 * agent-active only for a live lease; a terminal lease is ended history.
 */
export function effectiveTakeoverState(
  lease: BrowserLeaseView | null | undefined,
  nowMs = Date.now(),
): BrowserTakeoverState {
  if (!lease) return "released";
  if (lease.takeover) return lease.takeover.state;
  return isLeaseStreamable(lease, nowMs) ? "agent_active" : "released";
}

/**
 * Pick the lease to show. A pinned history inspection wins while that lease
 * still exists; otherwise keep a still-live selection, fall back to the
 * newest live lease, and select nothing when the task has no live browser.
 * Selecting nothing is what prevents a dead black "live" viewport.
 */
export function selectLeaseId(
  leases: BrowserLeaseView[],
  previousId: number | null,
  pinnedHistoryId: number | null,
  nowMs = Date.now(),
): number | null {
  if (pinnedHistoryId !== null && leases.some((lease) => lease.id === pinnedHistoryId)) {
    return pinnedHistoryId;
  }
  const live = leases.filter((lease) => isLeaseStreamable(lease, nowMs)).sort((a, b) => b.id - a.id);
  if (previousId !== null && live.some((lease) => lease.id === previousId)) return previousId;
  return live[0]?.id ?? null;
}

/** Live leases first (newest first), then history (newest first). */
export function orderedLeases(leases: BrowserLeaseView[], nowMs = Date.now()): BrowserLeaseView[] {
  return [...leases].sort(
    (a, b) => Number(isLeaseStreamable(b, nowMs)) - Number(isLeaseStreamable(a, nowMs)) || b.id - a.id,
  );
}

export function leaseCounts(leases: BrowserLeaseView[], nowMs = Date.now()): { live: number; history: number } {
  let live = 0;
  for (const lease of leases) {
    if (isLeaseStreamable(lease, nowMs)) live += 1;
  }
  return { live, history: leases.length - live };
}
