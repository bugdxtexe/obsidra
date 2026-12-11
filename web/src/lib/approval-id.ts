/**
 * Structured approval identity (FE-3, frontend part).
 *
 * An approval Allow/Deny used to target whichever approval id a regex could
 * mine out of the summary text ("Tool Bash requests approval (#42)") — tool
 * output containing "(#99)" could point a decision at the wrong approval.
 *
 * Resolution order now:
 *  1. Structured fields: activity metadata.pending_id, then the persisted
 *     detail JSON's pending_id (backend emit of these fields is the
 *     integrator follow-up; until then they are simply absent).
 *  2. Summary regex — fallback only, and every use warns loudly in dev so
 *     the remaining unstructured surface stays visible.
 *
 * A structured value that is present but unusable (negative, fractional,
 * non-numeric) warns and falls through; absence is silent.
 */

export interface PendingIdSources {
  /** Activity.metadata (structured fields live here when the backend emits them). */
  metadata?: unknown;
  /** Persisted detail: an object, or its raw JSON text. */
  detail?: unknown;
  /** Human summary text — regex fallback of last resort. */
  summary?: string | null;
}

export interface ApprovalIdOptions {
  /** Receives loud dev warnings. Defaults to console.warn outside production. */
  warn?: (message: string) => void;
}

function defaultWarn(message: string): void {
  if (typeof process !== "undefined" && process.env?.NODE_ENV === "production") return;
  console.warn(message);
}

function asRecord(value: unknown): Record<string, unknown> | null {
  return typeof value === "object" && value !== null && !Array.isArray(value)
    ? (value as Record<string, unknown>)
    : null;
}

/** A usable approval id: positive safe integer, as a number or a decimal string. */
function usableId(value: unknown): number | null {
  if (typeof value === "number" && Number.isSafeInteger(value) && value > 0) return value;
  if (typeof value === "string" && /^\d+$/.test(value.trim())) {
    const parsed = Number(value.trim());
    if (Number.isSafeInteger(parsed) && parsed > 0) return parsed;
  }
  return null;
}

/** First pending_id-shaped field in a record: pending_id, then pendingId. */
function structuredIdIn(record: Record<string, unknown>): { found: boolean; id: number | null } {
  for (const key of ["pending_id", "pendingId"]) {
    if (key in record) return { found: true, id: usableId(record[key]) };
  }
  return { found: false, id: null };
}

function detailRecord(detail: unknown): Record<string, unknown> | null {
  if (typeof detail === "string") {
    try {
      return asRecord(JSON.parse(detail));
    } catch {
      return null;
    }
  }
  return asRecord(detail);
}

// Warn once per distinct summary (per warn sink) so a mounted card does not
// spam per render, while independent sinks — tests, a future telemetry
// hook — each get their own first warning.
const warnedSummaries = new WeakMap<(message: string) => void, Set<string>>();

function warnSummaryFallback(summary: string, warn: (message: string) => void): void {
  let seen = warnedSummaries.get(warn);
  if (!seen) {
    seen = new Set<string>();
    warnedSummaries.set(warn, seen);
  }
  if (seen.has(summary)) return;
  seen.add(summary);
  warn(
    `[approval-id] pending_id resolved by regex from summary text (unstructured fallback): ${summary} ` +
      "— structured pending_id should be emitted by the backend; decisions scraping summaries can target the wrong approval.",
  );
}

/**
 * Resolve the pending approval id for an intercept activity, structured
 * fields first. Returns null when no source yields a usable id.
 */
export function resolvePendingId(sources: PendingIdSources, options: ApprovalIdOptions = {}): number | null {
  const warn = options.warn ?? defaultWarn;

  const candidates: Record<string, unknown>[] = [];
  const metadata = asRecord(sources.metadata);
  if (metadata) {
    candidates.push(metadata);
    const nested = asRecord(metadata.intercept);
    if (nested) candidates.push(nested);
  }
  const detail = detailRecord(sources.detail);
  if (detail) candidates.push(detail);

  let warnedInvalid = false;
  for (const candidate of candidates) {
    const { found, id } = structuredIdIn(candidate);
    if (!found) continue;
    if (id !== null) return id;
    if (!warnedInvalid) {
      warnedInvalid = true;
      warn("[approval-id] structured pending_id present but invalid (not a positive integer); falling through.");
    }
  }

  const summary = sources.summary ?? "";
  const match = /\(#(\d+)\)/.exec(summary);
  if (!match) return null;
  const id = usableId(match[1]);
  if (id !== null) warnSummaryFallback(summary, warn);
  return id;
}

export interface PendingApprovalRow {
  agent_name?: string;
  intent_id?: string | number;
  session_key?: string;
  conv_agent_key?: string;
}

function intentIdFromSessionKey(key: string): string | null {
  const match = /^intent:(\d+)$/.exec(key.trim());
  return match ? match[1] : null;
}

const warnedAgentNames = new WeakMap<(message: string) => void, Set<string>>();

/**
 * The intent a pending approval belongs to, structured fields first
 * (intent_id, then session_key / conv_agent_key of the form "intent:<id>").
 * Falls back to the agent_name suffix ("work#2 · #17") with a loud warning.
 */
export function pendingIntentId(row: PendingApprovalRow, options: ApprovalIdOptions = {}): string | null {
  const warn = options.warn ?? defaultWarn;

  if (row.intent_id !== undefined && row.intent_id !== null && String(row.intent_id).trim() !== "") {
    return String(row.intent_id).trim();
  }
  for (const key of [row.session_key, row.conv_agent_key]) {
    if (key) {
      const fromKey = intentIdFromSessionKey(key);
      if (fromKey) return fromKey;
    }
  }

  const agentName = row.agent_name ?? "";
  const match = /·\s*#(\d+)$/.exec(agentName);
  if (!match) return null;
  let seenNames = warnedAgentNames.get(warn);
  if (!seenNames) {
    seenNames = new Set<string>();
    warnedAgentNames.set(warn, seenNames);
  }
  if (!seenNames.has(agentName)) {
    seenNames.add(agentName);
    warn(
      `[approval-id] approval→intent mapping fell back to agent_name regex for "${agentName}" ` +
        "— structured intent_id/session_key should be emitted by the backend.",
    );
  }
  return match[1];
}

/** True when the approval row belongs to the given intent (structured-first). */
export function approvalCoversIntent(
  row: PendingApprovalRow,
  intentId: string,
  options: ApprovalIdOptions = {},
): boolean {
  return pendingIntentId(row, options) === intentId;
}
