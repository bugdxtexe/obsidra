// Centralised status → color/label semantics, reused across the whole app.
// Spec §8.3: intent / coverage / task / severity each have a consistent color set.

export type Tone = "neutral" | "blue" | "green" | "amber" | "red" | "rose" | "violet" | "slate";

export const toneClasses: Record<Tone, string> = {
  neutral: "bg-muted text-muted-foreground border-transparent",
  blue: "bg-cyan-500/15 text-cyan-800 shadow-[0_0_12px_-2px_rgb(34_211_238/0.45)] dark:text-cyan-200 border-cyan-400/35",
  green:
    "bg-emerald-500/15 text-emerald-700 shadow-[0_0_12px_-2px_rgb(0_255_163/0.35)] dark:text-emerald-300 border-emerald-400/30",
  amber:
    "bg-amber-500/15 text-amber-800 shadow-[0_0_12px_-2px_rgb(255_154_61/0.45)] dark:text-amber-300 border-amber-400/35",
  red: "bg-red-500/15 text-red-700 shadow-[0_0_12px_-2px_rgb(255_56_96/0.5)] dark:text-red-300 border-red-400/35",
  // rose is used for "critical" - a solid high-emphasis fill, clearly above the soft red outline of "high".
  rose: "bg-gradient-to-r from-rose-600 via-[#ff3860] to-orange-500 text-white border-rose-400 shadow-[0_0_14px_-2px_rgb(255_56_96/0.75)] dark:text-white",
  violet:
    "bg-[var(--signal-soft)] text-[var(--signal)] border-[var(--signal-line)] shadow-[0_0_12px_-2px_rgb(168_85_247/0.5)]",
  slate: "bg-slate-500/15 text-slate-700 dark:text-slate-300 border-slate-500/20",
};

export const toneDot: Record<Tone, string> = {
  neutral: "bg-muted-foreground",
  blue: "bg-cyan-400 shadow-[0_0_6px_rgb(34_211_238/0.9)]",
  green: "bg-emerald-400 shadow-[0_0_6px_rgb(0_255_163/0.8)]",
  amber: "bg-amber-400 shadow-[0_0_6px_rgb(255_154_61/0.9)]",
  red: "bg-red-400 shadow-[0_0_6px_rgb(255_56_96/0.9)]",
  rose: "bg-white shadow-[0_0_6px_rgb(255_255_255/0.9)]",
  violet: "bg-[var(--signal)] shadow-[0_0_6px_rgb(168_85_247/0.9)]",
  slate: "bg-slate-400",
};

interface StatusMeta {
  label: string;
  tone: Tone;
}

const intent: Record<string, StatusMeta> = {
  open: { label: "Open", tone: "slate" },
  running: { label: "Running", tone: "blue" },
  paused: { label: "Paused", tone: "amber" },
  done: { label: "Done", tone: "green" },
  // blocked = model/API/network failures exhausted the retries, so the intent was basically never explored (not a goal block).
  blocked: { label: "Errored", tone: "red" },
  // exhausted = hit the step/time budget and was cut off midway, writing back only partial results (not that the direction is fully explored).
  exhausted: { label: "Budget spent", tone: "violet" },
  // stopped = legacy soft-deleted state (kept for historical data).
  stopped: { label: "Stopped", tone: "slate" },
  // deleted = the user soft-deleted the intent (node and lineage kept; see delete_reason for why).
  deleted: { label: "Deleted", tone: "slate" },
};

const task: Record<string, StatusMeta> = {
  created: { label: "Created", tone: "slate" },
  queued: { label: "Queued", tone: "amber" },
  running: { label: "Running", tone: "blue" },
  paused: { label: "Paused", tone: "amber" },
  done: { label: "Done", tone: "green" },
  failed: { label: "Failed", tone: "red" },
  timeout: { label: "Timed out", tone: "amber" },
};

const severity: Record<string, StatusMeta> = {
  critical: { label: "Critical", tone: "rose" },
  high: { label: "High", tone: "red" },
  medium: { label: "Medium", tone: "amber" },
  low: { label: "Low", tone: "slate" },
};

const finding: Record<string, StatusMeta> = {
  pending: { label: "Open", tone: "amber" },
  in_progress: { label: "In progress", tone: "blue" },
  confirmed: { label: "Confirmed", tone: "red" },
  resolved: { label: "Resolved", tone: "green" },
  fixed: { label: "Fixed", tone: "green" },
  false_positive: { label: "False positive", tone: "slate" },
  ignored: { label: "Ignored", tone: "neutral" },
  duplicate: { label: "Duplicate", tone: "neutral" },
  quarantined: { label: "Quarantined", tone: "neutral" },
  needs_review: { label: "Needs review", tone: "violet" },
  needs_evidence: { label: "Needs evidence", tone: "amber" },
  risk_accepted: { label: "Risk accepted", tone: "violet" },
};

const engine: Record<string, StatusMeta> = {
  exploring: { label: "Exploring", tone: "blue" },
  paused: { label: "Paused", tone: "amber" },
  stalled: { label: "Stalled", tone: "red" },
  idle: { label: "Idle", tone: "neutral" },
};

const goal: Record<string, StatusMeta> = {
  open: { label: "Open", tone: "blue" },
  met: { label: "Met", tone: "green" },
  abandoned: { label: "Abandoned", tone: "slate" },
};

const audit: Record<string, StatusMeta> = {
  allow: { label: "Allow", tone: "green" },
  block: { label: "Block", tone: "red" },
};

const node: Record<string, StatusMeta> = {
  observed: { label: "Observed", tone: "slate" },
  confirmed: { label: "Confirmed", tone: "green" },
  tombstoned: { label: "Tombstoned", tone: "neutral" },
};

// Push delivery status. sending is blue rather than amber: it does not mean "something is wrong",
// but "claimed and being sent", which must be distinguishable from pending's waiting semantics.
const delivery: Record<string, StatusMeta> = {
  pending: { label: "Pending", tone: "amber" },
  sending: { label: "Sending", tone: "blue" },
  sent: { label: "Sent", tone: "green" },
  failed: { label: "Failed", tone: "red" },
  skipped: { label: "Skipped", tone: "neutral" },
};

const maps = {
  intent,
  task,
  severity,
  finding,
  engine,
  goal,
  audit,
  node,
  delivery,
} as const;

export type StatusDomain = keyof typeof maps;

export function statusMeta(domain: StatusDomain, key: string): StatusMeta {
  return maps[domain][key] ?? { label: key, tone: "neutral" };
}
