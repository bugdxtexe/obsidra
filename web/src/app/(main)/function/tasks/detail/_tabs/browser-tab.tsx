"use client";

import * as React from "react";

import {
  ArrowLeftIcon,
  ArrowRightIcon,
  CircleAlertIcon,
  CompassIcon,
  HandIcon,
  HistoryIcon,
  MonitorIcon,
  MousePointerClickIcon,
  PanelRightCloseIcon,
  PanelRightOpenIcon,
  PauseIcon,
  PlayIcon,
  RefreshCwIcon,
  RotateCcwIcon,
  RotateCwIcon,
  ShieldCheckIcon,
  WifiOffIcon,
} from "lucide-react";
import { toast } from "sonner";

import { Alert, AlertDescription, AlertTitle } from "@/components/ui/alert";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Spinner } from "@/components/ui/spinner";
import { Tooltip, TooltipContent, TooltipTrigger } from "@/components/ui/tooltip";
import { usePolling } from "@/hooks/use-polling";
import { api } from "@/lib/api";
import {
  effectiveTakeoverState,
  isLeaseStreamable,
  leaseCounts,
  orderedLeases as orderLeaseViews,
  selectLeaseId as pickLeaseId,
} from "@/lib/browser-tab-model";
import {
  parseTakeoverServerMessage,
  type TakeoverControlPayload,
  type TakeoverPageInfo,
  takeoverStreamUrl,
} from "@/lib/takeover-ws";
import type {
  BrowserLeaseView,
  BrowserTakeoverActionResponse,
  BrowserTakeoverCheckpointStatus,
  BrowserTakeoverEvent,
  BrowserTakeoverState,
  BrowserTakeoverView,
} from "@/lib/types";
import { cn } from "@/lib/utils";

const LEASE_POLL_MS = 2000;
const EVENTS_LIMIT = 50;
// Frames arrive at most twice a second; three missed ticks marks the viewport stale.
const FRAME_STALE_MS = 2500;
const ACK_TIMEOUT_MS = 10_000;
const RECONNECT_BASE_MS = 800;
const RECONNECT_MAX_MS = 6000;
const MAX_TEXT_LENGTH = 8192;
const MAX_SCROLL_DELTA = 10000;

// CDP modifier bitmask: Alt=1, Ctrl=2, Meta=4, Shift=8. The remote engine runs
// on Linux, so Cmd shortcuts from a Mac are translated to Ctrl.
function inputModifiers(event: { altKey: boolean; ctrlKey: boolean; metaKey: boolean; shiftKey: boolean }): number {
  let bits = 0;
  if (event.altKey) bits |= 1;
  if (event.ctrlKey || event.metaKey) bits |= 2;
  if (event.shiftKey) bits |= 8;
  return bits;
}

type WsStatus = "idle" | "connecting" | "open" | "reconnecting" | "disconnected";

type ActionKind = "pause" | "takeover" | "release" | "release_resume" | "resume" | "recover_release" | "recover_resume";

const ACTION_LABELS: Record<ActionKind, string> = {
  pause: "Pause",
  takeover: "Take over",
  release: "Release",
  release_resume: "Release & resume",
  resume: "Resume",
  recover_release: "Recover release",
  recover_resume: "Recover & resume",
};

const ACTION_BUTTONS: Array<{ kind: ActionKind; icon: React.ReactNode }> = [
  { kind: "pause", icon: <PauseIcon data-icon="inline-start" /> },
  { kind: "takeover", icon: <MousePointerClickIcon data-icon="inline-start" /> },
  { kind: "release", icon: <HandIcon data-icon="inline-start" /> },
  { kind: "release_resume", icon: <PlayIcon data-icon="inline-start" /> },
  { kind: "resume", icon: <PlayIcon data-icon="inline-start" /> },
  { kind: "recover_release", icon: <RotateCcwIcon data-icon="inline-start" /> },
  { kind: "recover_resume", icon: <ShieldCheckIcon data-icon="inline-start" /> },
];

const STATE_LABELS: Record<BrowserTakeoverState, string> = {
  agent_active: "Agent active",
  operator_paused: "Operator paused",
  operator_controlled: "Operator controlling",
  releasing: "Releasing…",
  interrupted: "Interrupted",
  blocked: "Blocked",
  released: "Released",
};

interface LiveFrame {
  src: string;
  seq: number;
  width: number;
  height: number;
  capturedAt: string;
  /** Local receive time; freshness is judged from this, never from a server clock. */
  receivedAt: number;
  page: TakeoverPageInfo | null;
}

interface PendingCommand {
  id: string;
  /** Action kind only — never operator text or key values. */
  action: string;
}

interface ControlAck {
  id: string;
  ok: boolean;
  code: string;
  message: string;
  action: string;
  at: number;
}

interface ActionAvailability {
  enabled: boolean;
  reason: string;
}

const ALLOWED_ACTION: ActionAvailability = { enabled: true, reason: "" };

function errorMessage(error: unknown, fallback: string): string {
  if (error instanceof Error && error.message.trim()) return error.message.trim();
  return fallback;
}

/** Bounded, control-character-free label for audit metadata. */
function safeLabel(value: string | undefined, max = 160): string {
  if (!value) return "—";
  let cleaned = "";
  for (const ch of value) {
    const code = ch.codePointAt(0) ?? 0;
    cleaned += code < 32 || code === 127 ? " " : ch;
  }
  cleaned = cleaned.replace(/\s+/g, " ").trim();
  if (!cleaned) return "—";
  return cleaned.length > max ? `${cleaned.slice(0, max - 1)}…` : cleaned;
}

function parseTimestamp(value: string | null | undefined): Date | null {
  if (!value) return null;
  const date = new Date(value);
  return Number.isNaN(date.getTime()) ? null : date;
}

function fmtLocal(value: string | null | undefined): string {
  const date = parseTimestamp(value);
  if (!date) return value ? safeLabel(value, 32) : "—";
  return date.toLocaleString(undefined, {
    month: "short",
    day: "2-digit",
    hour: "2-digit",
    minute: "2-digit",
    second: "2-digit",
  });
}

function fmtClock(ms: number): string {
  return new Date(ms).toLocaleTimeString(undefined, { hour: "2-digit", minute: "2-digit", second: "2-digit" });
}

function fmtRemaining(value: string | null | undefined, nowMs: number): string {
  const date = parseTimestamp(value);
  if (!date) return "—";
  const diff = date.getTime() - nowMs;
  if (diff <= 0) return "expired";
  const totalSec = Math.floor(diff / 1000);
  const hours = Math.floor(totalSec / 3600);
  const minutes = Math.floor((totalSec % 3600) / 60);
  const seconds = totalSec % 60;
  if (hours > 0) return `in ${hours}h ${String(minutes).padStart(2, "0")}m`;
  if (minutes > 0) return `in ${minutes}m ${String(seconds).padStart(2, "0")}s`;
  return `in ${seconds}s`;
}

function stateTone(state: BrowserTakeoverState): string {
  switch (state) {
    case "agent_active":
      return "border-emerald-400/40 bg-emerald-500/15 text-emerald-700 dark:text-emerald-300";
    case "operator_paused":
      return "border-amber-400/40 bg-amber-500/15 text-amber-700 dark:text-amber-300";
    case "operator_controlled":
      return "border-violet-400/40 bg-violet-500/15 text-violet-700 dark:text-violet-300";
    case "releasing":
      return "border-sky-400/40 bg-sky-500/15 text-sky-700 dark:text-sky-300";
    case "interrupted":
      return "border-orange-400/40 bg-orange-500/15 text-orange-700 dark:text-orange-300";
    case "blocked":
      return "border-rose-400/40 bg-rose-500/15 text-rose-700 dark:text-rose-300";
    case "released":
      return "border-border bg-muted text-muted-foreground";
  }
}

function leaseStatusTone(status: string): string {
  const normalized = status.toLowerCase();
  if (normalized === "active") return "border-emerald-400/40 bg-emerald-500/10 text-emerald-700 dark:text-emerald-300";
  if (normalized === "degraded") return "border-amber-400/40 bg-amber-500/10 text-amber-700 dark:text-amber-300";
  if (normalized === "awaiting_approval") return "border-sky-400/40 bg-sky-500/10 text-sky-700 dark:text-sky-300";
  if (normalized === "blocked" || normalized === "failed")
    return "border-rose-400/40 bg-rose-500/10 text-rose-700 dark:text-rose-300";
  return "border-border bg-muted text-muted-foreground";
}

function checkpointTone(status: BrowserTakeoverCheckpointStatus): string {
  if (status === "verified") return "border-emerald-400/40 bg-emerald-500/15 text-emerald-700 dark:text-emerald-300";
  if (status === "failed") return "border-rose-400/40 bg-rose-500/15 text-rose-700 dark:text-rose-300";
  if (status === "pending") return "border-sky-400/40 bg-sky-500/15 text-sky-700 dark:text-sky-300";
  return "border-border bg-muted text-muted-foreground";
}

function outcomeTone(outcome: string): string {
  const normalized = outcome.toLowerCase();
  if (normalized === "allowed" || normalized === "ok" || normalized === "success") {
    return "bg-emerald-500/15 text-emerald-700 dark:text-emerald-300";
  }
  if (normalized === "denied" || normalized === "refused") return "bg-amber-500/15 text-amber-700 dark:text-amber-300";
  if (normalized === "failed" || normalized === "error") return "bg-rose-500/15 text-rose-700 dark:text-rose-300";
  return "bg-muted text-muted-foreground";
}

function unavailableForState(state: BrowserTakeoverState): string {
  switch (state) {
    case "releasing":
      return "A checkpoint is being captured; wait for the release to finish.";
    case "released":
      return "This takeover has ended.";
    case "interrupted":
      return "Takeover was interrupted; use Recover release or Recover & resume.";
    case "blocked":
      return "Takeover is blocked; use Recover release or Recover & resume.";
    default:
      return "Unavailable in the current state.";
  }
}

function actionAvailability(
  kind: ActionKind,
  state: BrowserTakeoverState,
  lease: BrowserLeaseView,
): ActionAvailability {
  const ineligible = lease.takeover_unavailable_reason || "This lease is not eligible for takeover right now.";
  switch (kind) {
    case "pause": {
      if (state === "agent_active")
        return lease.takeover_eligible ? ALLOWED_ACTION : { enabled: false, reason: ineligible };
      if (state === "operator_paused") return { enabled: false, reason: "The agent is already paused." };
      if (state === "operator_controlled") {
        return { enabled: false, reason: "Release operator control first; Pause applies to an agent-active lease." };
      }
      return { enabled: false, reason: unavailableForState(state) };
    }
    case "takeover": {
      if (state === "agent_active" || state === "operator_paused") {
        return lease.takeover_eligible ? ALLOWED_ACTION : { enabled: false, reason: ineligible };
      }
      if (state === "operator_controlled") return { enabled: false, reason: "Operator control is already active." };
      return { enabled: false, reason: unavailableForState(state) };
    }
    case "release": {
      if (state === "operator_controlled") return ALLOWED_ACTION;
      if (state === "operator_paused")
        return lease.takeover_eligible ? ALLOWED_ACTION : { enabled: false, reason: ineligible };
      if (state === "agent_active") return { enabled: false, reason: "No operator takeover is active." };
      return { enabled: false, reason: unavailableForState(state) };
    }
    case "release_resume": {
      if (state === "operator_controlled") return ALLOWED_ACTION;
      if (state === "operator_paused")
        return { enabled: false, reason: "Use Resume to return a paused takeover to the agent." };
      if (state === "agent_active") return { enabled: false, reason: "No operator takeover is active." };
      return { enabled: false, reason: unavailableForState(state) };
    }
    case "resume": {
      if (state === "operator_paused")
        return lease.takeover_eligible ? ALLOWED_ACTION : { enabled: false, reason: ineligible };
      if (state === "operator_controlled")
        return { enabled: false, reason: "Release operator control before resuming the agent." };
      if (state === "agent_active") return { enabled: false, reason: "The agent already has control." };
      return { enabled: false, reason: unavailableForState(state) };
    }
    case "recover_release":
    case "recover_resume": {
      if (state === "interrupted" || state === "blocked") return ALLOWED_ACTION;
      return { enabled: false, reason: "Recovery is only available for interrupted or blocked takeovers." };
    }
  }
}

function headerActionKinds(state: BrowserTakeoverState): ActionKind[] {
  switch (state) {
    case "agent_active":
      return ["takeover", "pause"];
    case "operator_paused":
      return ["takeover", "resume", "release"];
    case "operator_controlled":
      return ["release_resume", "release"];
    case "interrupted":
    case "blocked":
      return ["recover_resume", "recover_release"];
    default:
      return [];
  }
}

function primaryAction(state: BrowserTakeoverState): ActionKind | null {
  if (state === "agent_active" || state === "operator_paused") return "takeover";
  if (state === "operator_controlled") return "release_resume";
  if (state === "interrupted" || state === "blocked") return "recover_resume";
  return null;
}

function stateSummary(
  state: BrowserTakeoverState,
  lease: BrowserLeaseView,
  takeover: BrowserTakeoverView | null,
): string {
  switch (state) {
    case "agent_active":
      return lease.takeover_eligible
        ? "The agent has control of this browser. The live view is read-only while the agent works; pause to hold its browser actions, or take over to control the page yourself."
        : `The live view is read-only while the agent works. Takeover is unavailable: ${lease.takeover_unavailable_reason || "this lease is not eligible"}.`;
    case "operator_paused":
      return "The agent is paused and blocked from browser actions. The live view is read-only until you take over, resume the agent, or release the paused handoff.";
    case "operator_controlled":
      return `Operator control is active${takeover?.controller ? ` (${takeover.controller})` : ""}. Agent browser actions are blocked until you release control.`;
    case "releasing":
      return "A checkpoint is being captured and verified. Actions are locked until the transition finishes.";
    case "interrupted":
      return "The takeover was interrupted (service restart or lost engine). Recover to capture a checkpoint and release or resume the agent.";
    case "blocked":
      return `The takeover is blocked${takeover?.checkpoint_error ? `: ${takeover.checkpoint_error}` : ""}. Recover after the engine is live; the agent stays blocked until a verified checkpoint.`;
    case "released":
      return `The takeover has ended${takeover?.end_reason ? ` (${takeover.end_reason})` : ""}.`;
  }
}

function actionSuccessMessage(kind: ActionKind, result: BrowserTakeoverActionResponse): string {
  const checkpoint = result.checkpoint_status
    ? `checkpoint ${result.checkpoint_status}${typeof result.checkpoint_seq === "number" ? ` #${result.checkpoint_seq}` : ""}`
    : "checkpoint verified";
  switch (kind) {
    case "pause":
      return "Agent paused — its browser actions are held";
    case "takeover":
      return "Operator control active";
    case "release":
      return result.agent_active ? "Released — agent resumed" : `Released — ${checkpoint}, agent remains paused`;
    case "release_resume":
      return result.agent_active === false
        ? `Control released — ${checkpoint}; the lease is no longer active, so the agent was not resumed`
        : `Released — ${checkpoint}; agent resumed`;
    case "resume":
      return result.agent_active === false
        ? `Checkpoint verified — the lease is no longer active, so the agent was not resumed`
        : `Agent resumed — ${checkpoint}`;
    case "recover_release":
      return `Recovered — ${checkpoint}, agent remains paused`;
    case "recover_resume":
      return result.agent_active === false
        ? `Recovered — ${checkpoint}; the lease is no longer active`
        : `Recovered — ${checkpoint}; agent resumed`;
  }
}

function mergeLease(previous: BrowserLeaseView[], lease: BrowserLeaseView): BrowserLeaseView[] {
  let found = false;
  const next = previous.map((item) => {
    if (item.id !== lease.id) return item;
    found = true;
    return lease;
  });
  return found ? next : [lease, ...next];
}

function TakeoverStateBadge({ state }: { state: BrowserTakeoverState }) {
  return (
    <span
      className={cn(
        "inline-flex items-center gap-1 rounded-full border px-2 py-0.5 text-[11px] font-medium whitespace-nowrap",
        stateTone(state),
      )}
    >
      {state === "operator_controlled" && <span className="size-1.5 animate-pulse rounded-full bg-current" />}
      {STATE_LABELS[state]}
    </span>
  );
}

function LeaseStatusBadge({ status }: { status: string }) {
  return (
    <span
      className={cn(
        "inline-flex items-center rounded-full border px-2 py-0.5 font-mono text-[10px] whitespace-nowrap",
        leaseStatusTone(status),
      )}
    >
      {safeLabel(status || "unknown", 32)}
    </span>
  );
}

function CheckpointBadge({ status }: { status: BrowserTakeoverCheckpointStatus }) {
  return (
    <span
      className={cn(
        "inline-flex items-center rounded-full border px-1.5 py-0.5 font-mono text-[10px]",
        checkpointTone(status),
      )}
    >
      {status}
    </span>
  );
}

function ConnectionBadge({ live, status, fresh }: { live: boolean; status: WsStatus; fresh: boolean }) {
  if (!live) {
    return (
      <span className="inline-flex items-center gap-1 rounded-full border border-border bg-muted px-2 py-0.5 text-[11px] text-muted-foreground">
        Stream closed
      </span>
    );
  }
  if (status === "open" && fresh) {
    return (
      <span className="inline-flex items-center gap-1 rounded-full border border-emerald-400/40 bg-emerald-500/15 px-2 py-0.5 text-[11px] font-medium text-emerald-700 dark:text-emerald-300">
        <span className="size-1.5 animate-pulse rounded-full bg-current" aria-hidden="true" />
        Live
      </span>
    );
  }
  if (status === "open") {
    return (
      <span className="inline-flex items-center gap-1 rounded-full border border-amber-400/40 bg-amber-500/15 px-2 py-0.5 text-[11px] font-medium text-amber-700 dark:text-amber-300">
        Stale
      </span>
    );
  }
  if (status === "connecting" || status === "reconnecting") {
    return (
      <span className="inline-flex items-center gap-1 rounded-full border border-amber-400/40 bg-amber-500/15 px-2 py-0.5 text-[11px] font-medium text-amber-700 dark:text-amber-300">
        <Spinner className="size-3" />
        {status === "connecting" ? "Connecting…" : "Reconnecting…"}
      </span>
    );
  }
  return (
    <span className="inline-flex items-center gap-1 rounded-full border border-rose-400/40 bg-rose-500/15 px-2 py-0.5 text-[11px] font-medium text-rose-700 dark:text-rose-300">
      Disconnected
    </span>
  );
}

function ActionButton({
  label,
  icon,
  onClick,
  enabled,
  busy,
  reason,
  primary,
}: {
  label: string;
  icon: React.ReactNode;
  onClick: () => void;
  enabled: boolean;
  busy: boolean;
  reason: string;
  primary: boolean;
}) {
  const disabled = !enabled || busy;
  const button = (
    <Button type="button" size="sm" variant={primary ? "default" : "outline"} onClick={onClick} disabled={disabled}>
      {busy ? <Spinner data-icon="inline-start" /> : icon}
      {label}
    </Button>
  );
  if (!disabled || busy) return button;
  return (
    <Tooltip>
      <TooltipTrigger asChild>
        <span className="inline-flex" title={reason || "Unavailable"}>
          {button}
        </span>
      </TooltipTrigger>
      <TooltipContent>{reason || "Unavailable in the current state"}</TooltipContent>
    </Tooltip>
  );
}

function InfoCell({ label, children, tone }: { label: string; children: React.ReactNode; tone?: "danger" }) {
  return (
    <div className="flex min-w-0 flex-col gap-0.5">
      <dt className="text-[11px] tracking-wide text-muted-foreground uppercase">{label}</dt>
      <dd
        className={cn(
          "min-w-0 text-xs break-words text-foreground",
          tone === "danger" && "text-rose-600 dark:text-rose-400",
        )}
      >
        {children}
      </dd>
    </div>
  );
}

function AuditEventRow({ event }: { event: BrowserTakeoverEvent }) {
  const prior = event.prior_state ? safeLabel(event.prior_state, 64) : "";
  const next = event.new_state ? safeLabel(event.new_state, 64) : "";
  return (
    <li className="flex flex-col gap-1 rounded-md border border-border/70 bg-background/40 px-2.5 py-1.5 text-xs">
      <div className="flex flex-wrap items-center gap-1.5">
        <span className="font-mono text-[11px] tabular-nums text-muted-foreground">{fmtLocal(event.created_at)}</span>
        <span className="rounded bg-muted px-1.5 py-0.5 font-mono text-[10px] text-foreground">
          {safeLabel(event.event, 64)}
        </span>
        <span className="text-[11px] text-muted-foreground">by {safeLabel(event.actor, 64)}</span>
        {event.outcome && (
          <span className={cn("rounded px-1.5 py-0.5 text-[10px] font-medium", outcomeTone(event.outcome))}>
            {safeLabel(event.outcome, 32)}
          </span>
        )}
      </div>
      {(prior || next) && (
        <div className="flex flex-wrap items-center gap-1 text-[11px] text-muted-foreground">
          <span>State</span>
          <span className="rounded bg-muted px-1.5 py-0.5 font-mono">{prior || "—"}</span>
          <ArrowRightIcon className="size-3" aria-hidden="true" />
          <span className="rounded bg-muted px-1.5 py-0.5 font-mono">{next || "—"}</span>
        </div>
      )}
      {event.reason && (
        <p className="text-[11px] break-words text-muted-foreground">Reason: {safeLabel(event.reason, 200)}</p>
      )}
    </li>
  );
}

export function BrowserTab({ taskId }: { taskId: string }) {
  const [leases, setLeases] = React.useState<BrowserLeaseView[]>([]);
  const [loading, setLoading] = React.useState(true);
  const [loadError, setLoadError] = React.useState<string | null>(null);
  const [lastLoadedAt, setLastLoadedAt] = React.useState<number | null>(null);
  const [refreshing, setRefreshing] = React.useState(false);
  const [selectedLeaseId, setSelectedLeaseId] = React.useState<number | null>(null);
  // Explicit history inspection only: null means "follow the live session".
  // This keeps a released lease from being silently rendered as the live view.
  const [pinnedHistoryId, setPinnedHistoryId] = React.useState<number | null>(null);

  const [busyAction, setBusyAction] = React.useState<ActionKind | null>(null);
  const [actionError, setActionError] = React.useState<string | null>(null);

  const [events, setEvents] = React.useState<BrowserTakeoverEvent[]>([]);
  const [eventsLoading, setEventsLoading] = React.useState(false);
  const [eventsError, setEventsError] = React.useState<string | null>(null);

  const [wsStatus, setWsStatus] = React.useState<WsStatus>("idle");
  const [frame, setFrame] = React.useState<LiveFrame | null>(null);
  const [frameHealthy, setFrameHealthy] = React.useState(false);
  const [page, setPage] = React.useState<TakeoverPageInfo | null>(null);
  const [streamError, setStreamError] = React.useState<{ code: string; message: string } | null>(null);

  const [pendingCmd, setPendingCmd] = React.useState<PendingCommand | null>(null);
  const [lastAck, setLastAck] = React.useState<ControlAck | null>(null);
  const [controlError, setControlError] = React.useState<string | null>(null);
  const [urlInput, setUrlInput] = React.useState("");

  const [nowMs, setNowMs] = React.useState(() => Date.now());
  const [showSidePanel, setShowSidePanel] = React.useState(true);
  const [showHistory, setShowHistory] = React.useState(false);
  const [sideTab, setSideTab] = React.useState<"controls" | "audit" | "session">("audit");
  const [streamPaused, setStreamPaused] = React.useState(false);
  const [reconnectNonce, setReconnectNonce] = React.useState(0);

  const urlInputId = React.useId();

  const taskRef = React.useRef(taskId);
  taskRef.current = taskId;
  const lastTaskIdRef = React.useRef<string | null>(null);
  const selectedLeaseIdRef = React.useRef<number | null>(null);
  selectedLeaseIdRef.current = selectedLeaseId;
  const pinnedHistoryRef = React.useRef<number | null>(null);
  pinnedHistoryRef.current = pinnedHistoryId;
  const leasesSeqRef = React.useRef(0);
  const eventsSeqRef = React.useRef(0);
  const prevSelectedRef = React.useRef<number | null>(null);
  const wsRef = React.useRef<WebSocket | null>(null);
  const pendingRef = React.useRef<PendingCommand | null>(null);
  const ackTimerRef = React.useRef<number | null>(null);
  const cmdCounterRef = React.useRef(0);
  const lastWheelAtRef = React.useRef(0);
  const viewportRef = React.useRef<HTMLDivElement | null>(null);
  const viewportImageRef = React.useRef<HTMLImageElement | null>(null);
  const inputRef = React.useRef<HTMLTextAreaElement | null>(null);
  const liveStateRef = React.useRef<BrowserTakeoverState>("agent_active");
  const refreshLeasesRef = React.useRef<
    ((options?: { manual?: boolean; signal?: AbortSignal }) => Promise<void>) | null
  >(null);
  const refreshEventsRef = React.useRef<((leaseId: number, options?: { silent?: boolean }) => Promise<void>) | null>(
    null,
  );

  const refreshLeases = React.useCallback(
    async (options?: { manual?: boolean; signal?: AbortSignal }) => {
      const seq = ++leasesSeqRef.current;
      if (options?.manual) setRefreshing(true);
      try {
        const res = await api.listBrowserLeases(taskId);
        if (options?.signal?.aborted || seq !== leasesSeqRef.current || taskRef.current !== taskId) return;
        setLeases(res.leases);
        setLoadError(null);
        setLastLoadedAt(Date.now());
        const pinned = pinnedHistoryRef.current;
        if (pinned !== null && !res.leases.some((lease) => lease.id === pinned)) {
          pinnedHistoryRef.current = null;
          setPinnedHistoryId(null);
        }
        const next = pickLeaseId(res.leases, selectedLeaseIdRef.current, pinned);
        selectedLeaseIdRef.current = next;
        setSelectedLeaseId(next);
      } catch (error) {
        if (options?.signal?.aborted || seq !== leasesSeqRef.current || taskRef.current !== taskId) return;
        setLoadError(errorMessage(error, "Failed to load browser leases"));
      } finally {
        if (options?.manual) setRefreshing(false);
        if (seq === leasesSeqRef.current && taskRef.current === taskId) setLoading(false);
      }
    },
    [taskId],
  );

  const refreshEvents = React.useCallback(
    async (leaseId: number, options?: { silent?: boolean }) => {
      const seq = ++eventsSeqRef.current;
      if (!options?.silent) setEventsLoading(true);
      try {
        const res = await api.listBrowserTakeoverEvents(taskId, leaseId, EVENTS_LIMIT);
        if (seq !== eventsSeqRef.current || taskRef.current !== taskId) return;
        setEvents(res.events);
        setEventsError(null);
      } catch (error) {
        if (seq !== eventsSeqRef.current || taskRef.current !== taskId) return;
        setEventsError(errorMessage(error, "Failed to load audit events"));
      } finally {
        if (seq === eventsSeqRef.current && taskRef.current === taskId) setEventsLoading(false);
      }
    },
    [taskId],
  );

  refreshLeasesRef.current = refreshLeases;
  refreshEventsRef.current = refreshEvents;

  const selectedLease = React.useMemo(
    () => leases.find((lease) => lease.id === selectedLeaseId) ?? null,
    [leases, selectedLeaseId],
  );
  const liveLeases = React.useMemo(() => leases.filter((lease) => isLeaseStreamable(lease, nowMs)), [leases, nowMs]);
  const historyLeases = React.useMemo(
    () => leases.filter((lease) => !isLeaseStreamable(lease, nowMs)),
    [leases, nowMs],
  );
  const counts = React.useMemo(() => leaseCounts(leases, nowMs), [leases, nowMs]);
  const takeover = selectedLease?.takeover ?? null;
  const takeoverState: BrowserTakeoverState = effectiveTakeoverState(selectedLease, nowMs);
  liveStateRef.current = takeoverState;
  const leaseLiveEligible = selectedLease !== null && isLeaseStreamable(selectedLease, nowMs);
  const leaseHasActiveStatus =
    selectedLease !== null &&
    (selectedLease.status === "active" || selectedLease.status === "degraded") &&
    (!selectedLease.expires_at || Date.parse(selectedLease.expires_at) > nowMs);
  const historyInspect = selectedLease !== null && !leaseLiveEligible && !leaseHasActiveStatus;
  // Agent-active leases stream read-only so the operator can watch the agent
  // work; controls remain locked until an operator takeover is active.
  const liveStream =
    selectedLeaseId !== null &&
    leaseLiveEligible &&
    (takeoverState === "agent_active"
      ? leaseLiveEligible
      : takeoverState === "operator_paused" || takeoverState === "operator_controlled");
  const streamRequested = liveStream && !streamPaused;
  const orderedLeases = React.useMemo(() => orderLeaseViews(leases, nowMs), [leases, nowMs]);
  const selectedStateKey = selectedLease
    ? `${selectedLease.id}:${takeoverState}:${takeover?.checkpoint_status ?? "none"}:${takeover?.checkpoint_seq ?? ""}`
    : "";

  // Reset every view of the previous task when the task id changes.
  React.useEffect(() => {
    taskRef.current = taskId;
    const taskChanged = lastTaskIdRef.current !== null && lastTaskIdRef.current !== taskId;
    lastTaskIdRef.current = taskId;
    leasesSeqRef.current += 1;
    eventsSeqRef.current += 1;
    prevSelectedRef.current = null;
    setLeases([]);
    setSelectedLeaseId(null);
    setPinnedHistoryId(null);
    pinnedHistoryRef.current = null;
    selectedLeaseIdRef.current = null;
    setLoading(true);
    setLoadError(null);
    setLastLoadedAt(null);
    setEvents([]);
    setEventsError(null);
    setEventsLoading(false);
    setBusyAction(null);
    setActionError(null);
    setFrame(null);
    setFrameHealthy(false);
    setPage(null);
    setStreamError(null);
    setLastAck(null);
    setControlError(null);
    setUrlInput("");
    setWsStatus("idle");
    setShowHistory(false);
    setStreamPaused(false);
    setReconnectNonce(0);
    // usePolling keeps its interval across a task change; fetch the new task's leases now.
    if (taskChanged) void refreshLeasesRef.current?.();
  }, [taskId]);

  usePolling(
    async (signal) => {
      if (signal.aborted) return;
      await refreshLeases({ signal });
    },
    { intervalMs: LEASE_POLL_MS, immediate: true },
  );

  // Fetch the audit timeline when the lease changes and whenever its takeover state moves.
  React.useEffect(() => {
    if (selectedLeaseId === null || selectedStateKey === "") {
      prevSelectedRef.current = null;
      eventsSeqRef.current += 1;
      setEvents([]);
      setEventsError(null);
      setEventsLoading(false);
      return;
    }
    const leaseChanged = prevSelectedRef.current !== selectedLeaseId;
    prevSelectedRef.current = selectedLeaseId;
    if (leaseChanged) {
      eventsSeqRef.current += 1;
      setEvents([]);
      setEventsError(null);
    }
    void refreshEvents(selectedLeaseId, { silent: !leaseChanged });
  }, [selectedLeaseId, selectedStateKey, refreshEvents]);

  // Local clock only: drives stale-frame age and deadline countdowns, never fetches (FE-6 guard).
  React.useEffect(() => {
    let timer = 0;
    const tick = () => {
      setNowMs(Date.now());
      timer = window.setTimeout(tick, 1000);
    };
    timer = window.setTimeout(tick, 1000);
    return () => window.clearTimeout(timer);
  }, []);

  // Live channel: open for the read-only agent-active view and while the
  // selected lease is paused or operator-controlled. Transitions to
  // releasing/interrupted/blocked/released close the socket; a closed or
  // failed stream never leaves a frame presented as live or controls enabled.
  React.useEffect(() => {
    if (!streamRequested || selectedLeaseId === null) return;
    const leaseId = selectedLeaseId;
    let stopped = false;
    let socket: WebSocket | null = null;
    let reconnectTimer: number | null = null;
    let attempt = 0;
    let everOpened = false;
    let lastSeenState: string | null = null;

    const clearAckTimer = () => {
      if (ackTimerRef.current !== null) {
        window.clearTimeout(ackTimerRef.current);
        ackTimerRef.current = null;
      }
    };
    const clearPending = () => {
      clearAckTimer();
      pendingRef.current = null;
      setPendingCmd(null);
    };

    setFrame(null);
    setFrameHealthy(false);
    setPage(null);
    setStreamError(null);
    setLastAck(null);
    setControlError(null);
    clearPending();
    setWsStatus("connecting");

    const scheduleReconnect = () => {
      if (stopped) return;
      const delay = Math.min(RECONNECT_MAX_MS, RECONNECT_BASE_MS * 2 ** attempt) + Math.floor(Math.random() * 250);
      attempt += 1;
      reconnectTimer = window.setTimeout(() => {
        reconnectTimer = null;
        connect();
      }, delay);
    };

    const connect = () => {
      if (stopped) return;
      setWsStatus(everOpened ? "reconnecting" : "connecting");
      let nextSocket: WebSocket;
      try {
        nextSocket = new WebSocket(takeoverStreamUrl(taskId, leaseId));
      } catch {
        setWsStatus("disconnected");
        setStreamError({ code: "stream_unavailable", message: "The live stream could not be opened; retrying." });
        scheduleReconnect();
        return;
      }
      socket = nextSocket;
      wsRef.current = nextSocket;

      nextSocket.onopen = () => {
        if (stopped || socket !== nextSocket) {
          nextSocket.close();
          return;
        }
        everOpened = true;
        attempt = 0;
        setWsStatus("open");
        setStreamError(null);
      };

      nextSocket.onmessage = (event: MessageEvent) => {
        if (stopped || socket !== nextSocket) return;
        if (typeof event.data !== "string") return;
        const message = parseTakeoverServerMessage(event.data);
        if (!message) return;
        switch (message.type) {
          case "state": {
            const nextTakeover = message.takeover;
            const nextLease = message.lease;
            const nextState: BrowserTakeoverState = nextTakeover ? nextTakeover.state : "agent_active";
            const stateChanged = lastSeenState !== null && lastSeenState !== nextState;
            lastSeenState = nextState;
            setLeases((prev) =>
              prev.map((lease) => {
                if (lease.id !== leaseId) return lease;
                return {
                  ...lease,
                  takeover: nextTakeover,
                  status: nextLease ? nextLease.status : lease.status,
                };
              }),
            );
            if (message.page) setPage({ url: message.page.url, title: message.page.title });
            if (stateChanged) {
              void refreshLeasesRef.current?.();
              void refreshEventsRef.current?.(leaseId, { silent: true });
            }
            break;
          }
          case "frame": {
            const receivedAt = Date.now();
            setFrame({
              src: `data:${message.mime};base64,${message.data}`,
              seq: message.seq,
              width: message.width,
              height: message.height,
              capturedAt: message.captured_at,
              receivedAt,
              page: message.page ?? null,
            });
            setFrameHealthy(true);
            setStreamError(null);
            if (message.page) setPage({ url: message.page.url, title: message.page.title });
            break;
          }
          case "ack": {
            const pending = pendingRef.current;
            if (!pending || pending.id !== message.id) return;
            clearAckTimer();
            pendingRef.current = null;
            setPendingCmd(null);
            setLastAck({
              id: message.id,
              ok: message.ok,
              code: message.code ?? "",
              message: message.message ?? "",
              action: pending.action,
              at: Date.now(),
            });
            void refreshEventsRef.current?.(leaseId, { silent: true });
            break;
          }
          case "error": {
            setFrameHealthy(false);
            setStreamError({ code: message.code, message: message.message });
            break;
          }
          case "heartbeat":
            break;
        }
      };

      nextSocket.onerror = () => {
        // Browsers expose no detail here; onclose owns the retry/backoff decision.
      };

      nextSocket.onclose = () => {
        if (socket !== nextSocket) return;
        socket = null;
        if (wsRef.current === nextSocket) wsRef.current = null;
        clearPending();
        // Keep the last frame only as visibly stale: freshness requires an open socket.
        setFrameHealthy(false);
        if (stopped) {
          setWsStatus("idle");
          return;
        }
        setWsStatus("reconnecting");
        setStreamError(
          (prev) => prev ?? { code: "stream_unavailable", message: "The live stream is unavailable; retrying." },
        );
        if (everOpened) void refreshLeasesRef.current?.();
        scheduleReconnect();
      };
    };

    connect();

    return () => {
      stopped = true;
      if (reconnectTimer !== null) window.clearTimeout(reconnectTimer);
      clearAckTimer();
      const openSocket = socket;
      socket = null;
      if (openSocket) {
        openSocket.onopen = null;
        openSocket.onmessage = null;
        openSocket.onerror = null;
        openSocket.onclose = null;
        try {
          openSocket.close();
        } catch {
          // Already closing; nothing to clean up.
        }
      }
      if (wsRef.current === openSocket) wsRef.current = null;
      pendingRef.current = null;
      setPendingCmd(null);
      setFrame(null);
      setFrameHealthy(false);
      setPage(null);
      setStreamError(null);
      setLastAck(null);
      setControlError(null);
      setWsStatus("idle");
    };
  }, [streamRequested, selectedLeaseId, taskId, reconnectNonce]);

  const sendControl = React.useCallback((payload: TakeoverControlPayload, actionLabel: string): boolean => {
    const socket = wsRef.current;
    if (!socket || socket.readyState !== WebSocket.OPEN) {
      setLastAck({
        id: "",
        ok: false,
        code: "disconnected",
        message: "The live stream is not connected.",
        action: actionLabel,
        at: Date.now(),
      });
      return false;
    }
    if (liveStateRef.current !== "operator_controlled") {
      setLastAck({
        id: "",
        ok: false,
        code: "not_controller",
        message: "Operator control is not active.",
        action: actionLabel,
        at: Date.now(),
      });
      return false;
    }
    cmdCounterRef.current += 1;
    const id = `cmd-${Date.now().toString(36)}-${cmdCounterRef.current}`;
    const pending: PendingCommand = { id, action: actionLabel };
    pendingRef.current = pending;
    setPendingCmd(pending);
    setLastAck(null);
    setControlError(null);
    try {
      // Control text only travels on the wire here; it is never stored in history or acks.
      socket.send(JSON.stringify({ type: "control", id, ...payload }));
    } catch {
      pendingRef.current = null;
      setPendingCmd(null);
      setLastAck({
        id,
        ok: false,
        code: "send_failed",
        message: "The command could not be sent on the live stream.",
        action: actionLabel,
        at: Date.now(),
      });
      return false;
    }
    if (ackTimerRef.current !== null) window.clearTimeout(ackTimerRef.current);
    ackTimerRef.current = window.setTimeout(() => {
      ackTimerRef.current = null;
      const current = pendingRef.current;
      if (!current || current.id !== id) return;
      pendingRef.current = null;
      setPendingCmd(null);
      setLastAck({
        id,
        ok: false,
        code: "timeout",
        message: "No acknowledgement arrived from the live stream.",
        action: current.action,
        at: Date.now(),
      });
    }, ACK_TIMEOUT_MS);
    return true;
  }, []);

  const controlled = takeoverState === "operator_controlled";
  // Start the editable URL bar from the page the agent left behind.
  React.useEffect(() => {
    if (controlled) setUrlInput((current) => current || page?.url || "");
  }, [controlled, page?.url]);
  // Controls are only useful when this operator actually holds control. Keep
  // read-only viewing clean: no disabled input forms in Audit/Session.
  React.useEffect(() => {
    if (controlled) setSideTab("controls");
  }, [controlled]);
  React.useEffect(() => {
    if (!controlled && sideTab === "controls") setSideTab("audit");
  }, [controlled, sideTab]);
  const streamOpen = wsStatus === "open";
  const inputDisabled = !controlled || !streamOpen;
  // Direct input is pipelined: keystrokes/clicks queue on the ordered
  // WebSocket instead of being dropped while a previous ack is in flight.
  const canSend = !inputDisabled;
  const frameAgeMs = frame ? Math.max(0, nowMs - frame.receivedAt) : null;
  const frameFresh =
    streamRequested &&
    streamOpen &&
    frame !== null &&
    frameHealthy &&
    frameAgeMs !== null &&
    frameAgeMs <= FRAME_STALE_MS;
  const canClick = canSend && frameFresh && frame !== null;
  const hasFrame = frame !== null;
  const sendControlRef = React.useRef(sendControl);
  sendControlRef.current = sendControl;
  const controlledRef = React.useRef(controlled);
  controlledRef.current = controlled;
  const streamOpenRef = React.useRef(streamOpen);
  streamOpenRef.current = streamOpen;

  // React attaches wheel listeners passively at the root, so preventDefault
  // from a synthetic onWheel cannot stop the host page from scrolling. Attach
  // a non-passive listener directly to the viewport while a frame is mounted.
  React.useEffect(() => {
    const element = viewportRef.current;
    if (!element || !hasFrame) return;
    const onWheel = (event: WheelEvent) => {
      if (!controlledRef.current || !streamOpenRef.current) return;
      event.preventDefault();
      const now = Date.now();
      if (now - lastWheelAtRef.current < 45) return;
      lastWheelAtRef.current = now;
      const clamp = (value: number) => Math.max(-MAX_SCROLL_DELTA, Math.min(MAX_SCROLL_DELTA, Math.round(value)));
      const dx = clamp(event.deltaX);
      const dy = clamp(event.deltaY);
      if (dx === 0 && dy === 0) return;
      sendControlRef.current({ action: "scroll", dx, dy }, "scroll");
    };
    element.addEventListener("wheel", onWheel, { passive: false });
    return () => element.removeEventListener("wheel", onWheel);
  }, [hasFrame]);

  // Keyboard and paste events live on a hidden textarea so native paste
  // (Ctrl/Cmd+V) works, while focus stays out of the visual page chrome.
  React.useEffect(() => {
    const input = inputRef.current;
    if (!input) return;
    if (!controlled || !streamOpen) {
      input.blur();
      return;
    }
    const timer = window.setTimeout(() => {
      input.focus({ preventScroll: true });
    }, 0);
    return () => window.clearTimeout(timer);
  }, [controlled, streamOpen, selectedLeaseId, hasFrame]);

  let controlsHint: string;
  if (controlled) {
    controlsHint = streamOpen
      ? "Direct control is active. Click the viewport, then type, scroll, or paste as you would in a browser."
      : "Controls are locked until the live stream is connected.";
  } else if (takeoverState === "operator_paused") {
    controlsHint = "Read-only: the agent is paused but you do not control the browser. Take over to enable input.";
  } else if (takeoverState === "releasing") {
    controlsHint = "Controls are locked while a checkpoint is being captured and verified.";
  } else if (takeoverState === "interrupted" || takeoverState === "blocked") {
    controlsHint = "Controls are locked: recover the takeover and take it over again before sending input.";
  } else if (takeoverState === "released") {
    controlsHint = "Controls are locked: this takeover has ended.";
  } else {
    controlsHint = "Read-only: watching the agent live. Take over to enable input.";
  }

  let liveUnavailableReason = "Live view is unavailable while this browser lease is not active or degraded.";
  if (takeoverState === "releasing") {
    liveUnavailableReason =
      "A checkpoint is being captured; the live view reopens if the transition returns to a paused takeover.";
  } else if (takeoverState === "interrupted") {
    liveUnavailableReason =
      "The live view is closed while the takeover is interrupted. Recover the takeover to reopen it.";
  } else if (takeoverState === "blocked") {
    liveUnavailableReason =
      "The live view is closed while the takeover is blocked. Recover the takeover once the engine is live.";
  } else if (takeoverState === "released") {
    liveUnavailableReason = "This takeover has ended; the live view is closed.";
  }

  let viewportOverlay: { text: string; tone: "warn" | "info" } | null = null;
  if (liveStream && frame) {
    if (wsStatus === "connecting" || wsStatus === "reconnecting") {
      viewportOverlay = {
        text: wsStatus === "connecting" ? "Connecting to the live stream…" : "Stream disconnected — reconnecting…",
        tone: "info",
      };
    } else if (wsStatus === "open" && !frameHealthy) {
      viewportOverlay = {
        text: streamError
          ? `Stream error (${safeLabel(streamError.code, 48)}) — the last frame is stale`
          : "Waiting for a fresh frame — the last frame is stale",
        tone: "warn",
      };
    } else if (wsStatus === "open" && frameAgeMs !== null && frameAgeMs > FRAME_STALE_MS) {
      viewportOverlay = {
        text: `Frame is stale — last update ${Math.max(1, Math.round(frameAgeMs / 1000))}s ago`,
        tone: "warn",
      };
    } else if (wsStatus === "disconnected" || wsStatus === "idle") {
      viewportOverlay = { text: "Live stream disconnected — the last frame is stale", tone: "warn" };
    }
  }

  async function runAction(kind: ActionKind) {
    const lease = selectedLease;
    if (!lease || busyAction) return;
    if (!actionAvailability(kind, takeoverState, lease).enabled) return;
    const leaseId = lease.id;
    setBusyAction(kind);
    setActionError(null);
    try {
      let result: BrowserTakeoverActionResponse;
      switch (kind) {
        case "pause":
          result = await api.pauseBrowserTakeover(taskId, leaseId);
          break;
        case "takeover":
          result = await api.startBrowserTakeover(taskId, leaseId);
          break;
        case "release":
          result = await api.releaseBrowserTakeover(taskId, leaseId, false);
          break;
        case "release_resume":
          result = await api.releaseBrowserTakeover(taskId, leaseId, true);
          break;
        case "resume":
          result = await api.resumeBrowserTakeover(taskId, leaseId);
          break;
        case "recover_release":
          result = await api.recoverBrowserTakeover(taskId, leaseId, "release");
          break;
        case "recover_resume":
          result = await api.recoverBrowserTakeover(taskId, leaseId, "release_and_resume");
          break;
      }
      if (result.lease) {
        setLeases((prev) => mergeLease(prev, result.lease));
      } else if (result.takeover) {
        const nextTakeover = result.takeover;
        setLeases((prev) => prev.map((item) => (item.id === leaseId ? { ...item, takeover: nextTakeover } : item)));
      }
      if (result.error) {
        setActionError(result.error);
        toast.error(result.error);
      } else {
        toast.success(actionSuccessMessage(kind, result));
      }
      // Re-read the authoritative state and audit trail after every action.
      await Promise.all([refreshLeases(), refreshEvents(leaseId, { silent: true })]);
    } catch (error) {
      const message = errorMessage(error, `${ACTION_LABELS[kind]} failed`);
      setActionError(message);
      toast.error(`${ACTION_LABELS[kind]} failed: ${message}`);
      // A checkpoint failure moves the takeover to blocked and answers 409; refresh to show it.
      await Promise.all([refreshLeases(), refreshEvents(leaseId, { silent: true })]);
    } finally {
      setBusyAction(null);
    }
  }

  function handleViewportKeyDown(event: React.KeyboardEvent<HTMLTextAreaElement>) {
    if (!controlled || !streamOpen) return;
    if (event.nativeEvent.isComposing || event.key === "Process" || event.key === "Unidentified") return;
    const key = event.key;
    const special: Record<string, string> = {
      Enter: "Enter",
      Tab: "Tab",
      Backspace: "Backspace",
      Delete: "Delete",
      Escape: "Escape",
      Esc: "Escape",
      ArrowUp: "ArrowUp",
      ArrowDown: "ArrowDown",
      ArrowLeft: "ArrowLeft",
      ArrowRight: "ArrowRight",
      Home: "Home",
      End: "End",
      PageUp: "PageUp",
      PageDown: "PageDown",
    };
    const mapped = special[key];
    const ctrlOrMeta = event.ctrlKey || event.metaKey;
    if (ctrlOrMeta) {
      // Let native paste land in the hidden textarea; onPaste forwards the
      // clipboard text to the remote page.
      if (!event.altKey && key.toLowerCase() === "v") return;
      const shortcutKey = mapped ?? (/^[a-zA-Z0-9]$/.test(key) ? key : null);
      if (shortcutKey) {
        event.preventDefault();
        sendControl({ action: "key", key: shortcutKey, modifiers: inputModifiers(event) }, `key ${shortcutKey}`);
      }
      return;
    }
    if (event.altKey) {
      const shortcutKey = mapped ?? (/^[a-zA-Z0-9]$/.test(key) ? key : null);
      if (shortcutKey) {
        event.preventDefault();
        sendControl({ action: "key", key: shortcutKey, modifiers: inputModifiers(event) }, `key ${shortcutKey}`);
      }
      return;
    }
    if (key.length === 1) {
      event.preventDefault();
      sendControl({ action: "type", text: key }, "type");
      return;
    }
    if (mapped) {
      event.preventDefault();
      sendControl({ action: "key", key: mapped, modifiers: inputModifiers(event) || undefined }, `key ${mapped}`);
    }
  }

  function handleViewportPaste(event: React.ClipboardEvent<HTMLTextAreaElement>) {
    if (!controlled || !streamOpen) return;
    const text = event.clipboardData.getData("text").slice(0, MAX_TEXT_LENGTH);
    event.preventDefault();
    event.currentTarget.value = "";
    if (!text) return;
    sendControl({ action: "type", text }, "paste");
  }

  function handleViewportCompositionEnd(event: React.CompositionEvent<HTMLTextAreaElement>) {
    if (!controlled || !streamOpen) return;
    const text = (event.data || event.currentTarget.value).slice(0, MAX_TEXT_LENGTH);
    event.currentTarget.value = "";
    if (!text) return;
    sendControl({ action: "type", text }, "type");
  }

  function handleSendNavigate() {
    if (!canSend) return;
    const raw = urlInput.trim();
    if (!raw) {
      setControlError("Enter an http:// or https:// URL to navigate to.");
      return;
    }
    let parsed: URL;
    try {
      parsed = new URL(raw);
    } catch {
      setControlError("Enter a valid http:// or https:// URL.");
      return;
    }
    if (
      (parsed.protocol !== "http:" && parsed.protocol !== "https:") ||
      !parsed.hostname ||
      parsed.username ||
      parsed.password
    ) {
      setControlError("Only plain http:// or https:// URLs without embedded credentials are allowed.");
      return;
    }
    // Scope enforcement stays server-side: refusals arrive as an ack (out_of_scope / redirect_out_of_scope).
    sendControl({ action: "navigate", url: raw }, "navigate");
  }

  function handleViewportPointerDown(event: React.PointerEvent<HTMLDivElement>) {
    if (!canClick || !frame) return;
    if (event.button !== 0 && event.button !== 1 && event.button !== 2) return;
    event.preventDefault();
    inputRef.current?.focus({ preventScroll: true });
    const image = viewportImageRef.current;
    if (!image) return;
    const rect = image.getBoundingClientRect();
    if (rect.width <= 0 || rect.height <= 0) return;
    // The frame is object-contain inside the image box. Map pointer coordinates
    // against the rendered image content, not the surrounding letterbox bars.
    const frameAspect = frame.width / frame.height;
    const boxAspect = rect.width / rect.height;
    let contentWidth = rect.width;
    let contentHeight = rect.height;
    let offsetX = 0;
    let offsetY = 0;
    if (boxAspect > frameAspect) {
      contentWidth = rect.height * frameAspect;
      offsetX = (rect.width - contentWidth) / 2;
    } else if (boxAspect < frameAspect) {
      contentHeight = rect.width / frameAspect;
      offsetY = (rect.height - contentHeight) / 2;
    }
    const localX = event.clientX - rect.left - offsetX;
    const localY = event.clientY - rect.top - offsetY;
    if (localX < 0 || localY < 0 || localX > contentWidth || localY > contentHeight) return;
    const nx = Math.min(1, Math.max(0, localX / contentWidth));
    const ny = Math.min(1, Math.max(0, localY / contentHeight));
    const x = Math.min(frame.width - 1, Math.max(0, Math.floor(nx * frame.width)));
    const y = Math.min(frame.height - 1, Math.max(0, Math.floor(ny * frame.height)));
    let button: "left" | "middle" | "right" = "left";
    if (event.button === 1) button = "middle";
    else if (event.button === 2) button = "right";
    sendControl({ action: "click", x, y, button, modifiers: inputModifiers(event) }, "click");
  }

  const reversedEvents = React.useMemo(() => [...events].reverse(), [events]);
  const primaryKind = selectedLease ? primaryAction(takeoverState) : null;
  const sideTabs: Array<{ id: "controls" | "audit" | "session"; label: string; icon: React.ReactNode }> = [
    ...(controlled
      ? [
          {
            id: "controls" as const,
            label: "Controls",
            icon: <MousePointerClickIcon className="size-3.5" aria-hidden="true" />,
          },
        ]
      : []),
    { id: "audit", label: "Audit", icon: <HistoryIcon className="size-3.5" aria-hidden="true" /> },
    { id: "session", label: "Session", icon: <ShieldCheckIcon className="size-3.5" aria-hidden="true" /> },
  ];

  return (
    <div className="flex flex-col gap-4">
      {loadError && (
        <Alert variant="destructive">
          <CircleAlertIcon />
          <AlertTitle>{leases.length === 0 ? "Could not load browser leases" : "Lease refresh failed"}</AlertTitle>
          <AlertDescription>
            <p>{loadError}</p>
            {leases.length > 0 && lastLoadedAt !== null && (
              <p>
                Showing the last successful state from {fmtClock(lastLoadedAt)}. Actions re-check the server before
                changing anything.
              </p>
            )}
            <div className="mt-2">
              <Button
                type="button"
                size="xs"
                variant="outline"
                onClick={() => void refreshLeases({ manual: true })}
                disabled={refreshing}
              >
                <RefreshCwIcon data-icon="inline-start" />
                Retry
              </Button>
            </div>
          </AlertDescription>
        </Alert>
      )}

      {/* Console header bar: one selected lease, its state, and the primary actions. */}
      <div className="flex flex-wrap items-center justify-between gap-2 rounded-lg border border-border bg-card px-3 py-2">
        <div className="flex min-w-0 flex-wrap items-center gap-2">
          <MonitorIcon className="size-4 shrink-0 text-muted-foreground" aria-hidden="true" />
          <select
            aria-label="Select browser lease"
            value={selectedLeaseId ?? ""}
            onChange={(event) => {
              const next = Number(event.target.value);
              if (Number.isFinite(next) && next > 0) {
                const chosen = leases.find((lease) => lease.id === next);
                if (chosen && isLeaseStreamable(chosen, nowMs)) {
                  pinnedHistoryRef.current = null;
                  setPinnedHistoryId(null);
                } else {
                  pinnedHistoryRef.current = next;
                  setPinnedHistoryId(next);
                }
                setSelectedLeaseId(next);
                setShowHistory(false);
              } else {
                pinnedHistoryRef.current = null;
                setPinnedHistoryId(null);
                setSelectedLeaseId(null);
              }
            }}
            disabled={leases.length === 0}
            className="h-8 max-w-[min(100%,340px)] rounded-md border border-input bg-background px-2 font-mono text-xs text-foreground focus:outline-none focus:ring-1 focus:ring-ring disabled:cursor-not-allowed disabled:opacity-50"
          >
            {selectedLeaseId === null && (
              <option value="">{counts.live === 0 ? "No active browser session" : "Select browser"}</option>
            )}
            {orderedLeases.map((lease) => {
              const state = effectiveTakeoverState(lease, nowMs);
              return (
                <option key={lease.id} value={lease.id}>
                  {`Lease #${lease.id} · ${safeLabel(lease.profile_slot || lease.engine || "unknown", 28)} · ${lease.status} · ${STATE_LABELS[state]}`}
                </option>
              );
            })}
          </select>
          {selectedLease && (
            <>
              <span
                className={cn(
                  "inline-flex items-center gap-1.5 rounded-md border px-2 py-1 font-mono text-[11px]",
                  leaseHasActiveStatus
                    ? "border-emerald-400/40 bg-emerald-500/15 text-emerald-300 shadow-[0_0_12px_-2px_rgb(0_255_163/0.45)]"
                    : "border-border bg-muted/40 text-muted-foreground",
                )}
              >
                <span
                  className={cn(
                    "size-1.5 rounded-full",
                    leaseHasActiveStatus
                      ? "bg-emerald-400 shadow-[0_0_8px_rgb(0_255_163/0.9)]"
                      : "bg-muted-foreground/60",
                  )}
                />
                {safeLabel(selectedLease.status, 32)}
              </span>
              <TakeoverStateBadge state={takeoverState} />
            </>
          )}
        </div>

        <div className="flex flex-wrap items-center gap-1.5">
          {selectedLease &&
            headerActionKinds(takeoverState).map((kind) => {
              const meta = ACTION_BUTTONS.find((entry) => entry.kind === kind);
              const availability = actionAvailability(kind, takeoverState, selectedLease);
              let reason = availability.reason;
              if (busyAction !== null && busyAction !== kind) reason = "Another action is still in progress.";
              return (
                <ActionButton
                  key={kind}
                  label={ACTION_LABELS[kind]}
                  icon={meta?.icon}
                  onClick={() => void runAction(kind)}
                  enabled={availability.enabled && busyAction === null}
                  busy={busyAction === kind}
                  reason={reason}
                  primary={primaryKind === kind && availability.enabled}
                />
              );
            })}
          <Button
            type="button"
            size="sm"
            variant="ghost"
            className="h-8 gap-1 px-2 text-xs"
            onClick={() => {
              void refreshLeases({ manual: true });
              if (selectedLease) void refreshEvents(selectedLease.id, { silent: events.length > 0 });
            }}
            disabled={refreshing}
            title="Refresh leases and audit events"
          >
            <RefreshCwIcon className={cn("size-3.5", refreshing && "animate-spin")} />
            Sync ({counts.live} live)
          </Button>
          {historyLeases.length > 0 && (
            <Button
              type="button"
              size="sm"
              variant={showHistory ? "secondary" : "outline"}
              className="h-8 gap-1.5 px-2.5 text-xs"
              onClick={() => setShowHistory((value) => !value)}
              aria-expanded={showHistory}
              title="Show expired and ended browser leases"
            >
              <HistoryIcon className="size-3.5" />
              History ({historyLeases.length})
            </Button>
          )}
          {pinnedHistoryId !== null && liveLeases.length > 0 && (
            <Button
              type="button"
              size="sm"
              variant="outline"
              className="h-8 gap-1.5 px-2.5 text-xs"
              onClick={() => {
                const next = pickLeaseId(leases, null, null, nowMs);
                pinnedHistoryRef.current = null;
                setPinnedHistoryId(null);
                setSelectedLeaseId(next);
              }}
            >
              <PlayIcon className="size-3.5" />
              Back to live
            </Button>
          )}
          {selectedLease && (
            <Button
              type="button"
              size="sm"
              variant={showSidePanel ? "secondary" : "outline"}
              className="h-8 gap-1.5 px-2.5 text-xs"
              aria-expanded={showSidePanel}
              onClick={() => setShowSidePanel((value) => !value)}
              title="Show or hide the Controls, Audit, and Session panel"
            >
              {showSidePanel ? (
                <PanelRightCloseIcon className="size-3.5" />
              ) : (
                <PanelRightOpenIcon className="size-3.5" />
              )}
              {showSidePanel ? "Hide Panel" : "Controls & Audit"}
            </Button>
          )}
          {lastLoadedAt !== null && (
            <span className="hidden font-mono text-[10px] text-muted-foreground xl:inline">
              Updated {fmtClock(lastLoadedAt)}
            </span>
          )}
        </div>
      </div>

      {showHistory && (
        <div className="rounded-lg border border-border bg-card p-3">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div>
              <h2 className="text-sm font-medium">Lease history</h2>
              <p className="text-xs text-muted-foreground">
                Expired and ended leases stay inspectable here; a fresh live view appears when the agent opens a new
                browser session.
              </p>
            </div>
            <Button type="button" size="sm" variant="ghost" onClick={() => setShowHistory(false)}>
              Close
            </Button>
          </div>
          <div className="mt-2 grid gap-2 sm:grid-cols-2">
            {historyLeases.map((lease) => {
              const state = effectiveTakeoverState(lease, nowMs);
              return (
                <button
                  key={lease.id}
                  type="button"
                  onClick={() => {
                    pinnedHistoryRef.current = lease.id;
                    setPinnedHistoryId(lease.id);
                    setSelectedLeaseId(lease.id);
                    setShowHistory(false);
                  }}
                  className="flex flex-col gap-1 rounded-md border border-border/70 bg-background/40 px-2.5 py-2 text-left transition-colors hover:border-primary/40 hover:bg-accent/40"
                >
                  <span className="flex items-center justify-between gap-2">
                    <span className="font-mono text-xs font-semibold">Lease #{lease.id}</span>
                    <LeaseStatusBadge status={lease.status} />
                  </span>
                  <span className="flex flex-wrap items-center gap-1.5 text-[11px] text-muted-foreground">
                    <TakeoverStateBadge state={state} />
                    <span className="font-mono">{safeLabel(lease.engine || "unknown", 24)}</span>
                  </span>
                  <span className="text-[11px] text-muted-foreground">
                    {lease.takeover_unavailable_reason
                      ? safeLabel(lease.takeover_unavailable_reason, 140)
                      : `Expires ${fmtLocal(lease.expires_at)}`}
                  </span>
                </button>
              );
            })}
          </div>
        </div>
      )}

      {liveLeases.length > 0 && (
        <div className="flex flex-wrap items-center gap-1.5 rounded-lg border border-border bg-card px-2.5 py-1.5">
          <span className="mr-1 text-[11px] font-medium text-muted-foreground">
            Live sessions ({liveLeases.length})
          </span>
          {orderLeaseViews(liveLeases, nowMs).map((lease) => {
            const state = effectiveTakeoverState(lease, nowMs);
            const active = selectedLeaseId === lease.id && pinnedHistoryId === null;
            return (
              <button
                key={lease.id}
                type="button"
                aria-pressed={active}
                onClick={() => {
                  pinnedHistoryRef.current = null;
                  setPinnedHistoryId(null);
                  setSelectedLeaseId(lease.id);
                  setShowHistory(false);
                }}
                className={cn(
                  "inline-flex max-w-full items-center gap-1.5 rounded-md border px-2 py-1 text-[11px] transition-colors",
                  active
                    ? "border-primary/60 bg-primary/10 text-foreground"
                    : "border-border bg-background/50 text-muted-foreground hover:border-primary/40 hover:text-foreground",
                )}
                title={`Follow ${safeLabel(lease.profile_slot || lease.engine || "browser", 64)} (lease #${lease.id})`}
              >
                <MonitorIcon className="size-3 shrink-0" aria-hidden="true" />
                <span className="max-w-[180px] truncate">
                  {safeLabel(lease.profile_slot || lease.engine || "session", 24)}
                </span>
                <span className="font-mono text-[10px] opacity-70">#{lease.id}</span>
                <span className="hidden text-[10px] opacity-75 sm:inline">{STATE_LABELS[state]}</span>
              </button>
            );
          })}
        </div>
      )}

      {loading && leases.length === 0 ? (
        <div className="flex min-h-[360px] flex-col items-center justify-center gap-2 rounded-lg border border-border bg-card p-10 text-center text-muted-foreground">
          <Spinner className="size-4" />
          <p className="text-sm">Loading browser leases…</p>
        </div>
      ) : leases.length === 0 ? (
        loadError ? null : (
          <div className="flex min-h-[360px] flex-col items-center justify-center gap-2 rounded-lg border border-dashed border-border bg-card p-10 text-center">
            <MonitorIcon className="size-5 text-muted-foreground" />
            <p className="text-sm font-medium">No browser leases for this task</p>
            <p className="max-w-md text-xs text-muted-foreground">
              The live browser console appears here when the agent opens a browser session. A lease is created by the
              agent&apos;s <code className="font-mono">browser_session open</code> action.
            </p>
          </div>
        )
      ) : !selectedLease ? (
        <div className="flex min-h-[360px] flex-col items-center justify-center gap-3 rounded-lg border border-dashed border-border bg-card p-10 text-center">
          <MonitorIcon className="size-5 text-muted-foreground" />
          <p className="text-sm font-medium">No active browser session</p>
          <p className="max-w-md text-xs text-muted-foreground">
            The agent has no live browser lease right now — it may be paused, between browser steps, or the session was
            released. A live view appears automatically when a worker opens a new session.
          </p>
          <div className="flex flex-wrap items-center justify-center gap-2">
            <Button
              type="button"
              size="sm"
              variant="outline"
              onClick={() => void refreshLeases({ manual: true })}
              disabled={refreshing}
            >
              {refreshing ? <Spinner data-icon="inline-start" /> : <RefreshCwIcon data-icon="inline-start" />}
              Refresh leases
            </Button>
            {historyLeases.length > 0 && (
              <Button type="button" size="sm" variant="ghost" onClick={() => setShowHistory(true)}>
                <HistoryIcon data-icon="inline-start" />
                View history ({historyLeases.length})
              </Button>
            )}
          </div>
        </div>
      ) : selectedLease ? (
        <div className={cn("grid grid-cols-1 gap-4", showSidePanel && "lg:grid-cols-12")}>
          {/* Main stage */}
          <div
            className={cn(
              "flex min-w-0 flex-col overflow-hidden rounded-lg border bg-card",
              controlled ? "border-amber-500/50" : "border-border",
              showSidePanel ? "lg:col-span-8 xl:col-span-9" : "w-full",
            )}
          >
            <div className="flex flex-wrap items-center justify-between gap-2 border-b border-border px-3 py-2">
              <div className="flex min-w-0 flex-col gap-0.5">
                <div className="flex flex-wrap items-center gap-2 text-xs font-medium">
                  <span className="inline-flex items-center gap-1.5">
                    <MonitorIcon className="size-4 text-muted-foreground" aria-hidden="true" />
                    {historyInspect ? "Browser session" : "Live browser"}
                  </span>
                  <span className="rounded border border-border bg-muted/50 px-1.5 py-0.5 font-mono text-[10px] text-muted-foreground">
                    {safeLabel(selectedLease.engine || "unknown", 32)}
                  </span>
                  {historyInspect ? (
                    <span className="inline-flex items-center gap-1 rounded-full border border-border bg-muted px-2 py-0.5 text-[11px] text-muted-foreground">
                      <HistoryIcon className="size-3" />
                      History
                    </span>
                  ) : liveStream && !streamPaused ? (
                    <ConnectionBadge live={liveStream} status={wsStatus} fresh={frameFresh} />
                  ) : (
                    <span className="inline-flex items-center gap-1 rounded-full border border-border bg-muted px-2 py-0.5 text-[11px] text-muted-foreground">
                      {liveStream && streamPaused ? "Stream paused" : "Stream closed"}
                    </span>
                  )}
                  {takeoverState === "agent_active" && liveStream && (
                    <span className="rounded border border-border bg-muted/50 px-1.5 py-0.5 font-mono text-[10px] text-muted-foreground">
                      Read-only
                    </span>
                  )}
                </div>
                <p className="font-mono text-[10px] text-muted-foreground">
                  Lease #{selectedLease.id}
                  {typeof selectedLease.intent_id === "number" ? ` · Intent #${selectedLease.intent_id}` : ""}
                  {" · "}Profile {safeLabel(selectedLease.profile_slot || "—", 48)}
                  {" · "}Proxy {safeLabel(selectedLease.proxy_policy || "—", 48)}
                </p>
              </div>
              <div className="flex items-center gap-1">
                {frame && liveStream && !streamPaused && (
                  <span className="hidden font-mono text-[10px] text-muted-foreground sm:inline">
                    frame #{frame.seq} · {frame.width}×{frame.height}
                  </span>
                )}
                {liveStream && (
                  <Button
                    type="button"
                    size="sm"
                    variant="ghost"
                    className="h-7 px-1.5"
                    onClick={() => {
                      setStreamPaused((value) => !value);
                      setStreamError(null);
                    }}
                    title={streamPaused ? "Resume live stream" : "Pause stream (stops frame capture)"}
                    aria-label={streamPaused ? "Resume live stream" : "Pause stream"}
                  >
                    {streamPaused ? <PlayIcon className="size-3.5" /> : <PauseIcon className="size-3.5" />}
                  </Button>
                )}
                {liveStream && !streamPaused && (
                  <Button
                    type="button"
                    size="sm"
                    variant="ghost"
                    className="h-7 gap-1 px-2 font-mono text-[10px]"
                    onClick={() => {
                      setStreamError(null);
                      setReconnectNonce((value) => value + 1);
                    }}
                    title="Reconnect the live stream"
                  >
                    <RotateCcwIcon className="size-3.5" />
                    Reconnect
                  </Button>
                )}
              </div>
            </div>

            {!historyInspect && (
              <form
                noValidate
                className="flex items-center gap-1 border-b border-border bg-muted/30 px-2 py-1.5 sm:gap-1.5 sm:px-3"
                onSubmit={(event) => {
                  event.preventDefault();
                  handleSendNavigate();
                }}
              >
                <Button
                  type="button"
                  size="sm"
                  variant="ghost"
                  className="h-7 w-7 shrink-0 p-0"
                  disabled={!canSend}
                  onClick={() => sendControl({ action: "back" }, "back")}
                  title={canSend ? "Back" : "Take over the browser to navigate history"}
                  aria-label="Back"
                >
                  <ArrowLeftIcon className="size-3.5" />
                </Button>
                <Button
                  type="button"
                  size="sm"
                  variant="ghost"
                  className="h-7 w-7 shrink-0 p-0"
                  disabled={!canSend}
                  onClick={() => sendControl({ action: "forward" }, "forward")}
                  title={canSend ? "Forward" : "Take over the browser to navigate history"}
                  aria-label="Forward"
                >
                  <ArrowRightIcon className="size-3.5" />
                </Button>
                <Button
                  type="button"
                  size="sm"
                  variant="ghost"
                  className="h-7 w-7 shrink-0 p-0"
                  disabled={!canSend}
                  onClick={() => sendControl({ action: "reload" }, "reload")}
                  title={canSend ? "Reload page" : "Take over the browser to reload"}
                  aria-label="Reload"
                >
                  <RotateCwIcon className="size-3.5" />
                </Button>
                <CompassIcon className="size-3.5 shrink-0 text-muted-foreground" aria-hidden="true" />
                <Input
                  id={urlInputId}
                  type="url"
                  value={controlled ? urlInput : (page?.url ?? "")}
                  onChange={(event) => {
                    if (!controlled) return;
                    setUrlInput(event.target.value);
                    if (controlError) setControlError(null);
                  }}
                  placeholder={controlled ? "Open a URL inside task scope (https://…)" : "Waiting for a page URL…"}
                  aria-label="Open URL in the live browser"
                  autoComplete="off"
                  autoCorrect="off"
                  autoCapitalize="off"
                  spellCheck={false}
                  readOnly={!controlled}
                  disabled={controlled && !streamOpen}
                  className="h-7 min-w-0 flex-1 font-mono text-xs"
                />
                <Button
                  type="submit"
                  size="sm"
                  variant="outline"
                  className="h-7 shrink-0 px-2.5"
                  disabled={!canSend || urlInput.trim().length === 0}
                >
                  Go
                </Button>
              </form>
            )}
            {controlled && controlError && (
              <p className="border-b border-border px-3 py-1.5 text-xs text-rose-600 dark:text-rose-400" role="alert">
                {controlError}
              </p>
            )}

            <div
              className={cn(
                "relative flex min-h-[240px] flex-1 items-center justify-center sm:min-h-[320px] lg:min-h-[480px]",
                historyInspect ? "bg-muted/20" : "bg-black/90",
              )}
            >
              {historyInspect ? (
                <div className="flex flex-col items-center gap-3 px-6 py-12 text-center">
                  <HistoryIcon className="size-6 text-muted-foreground" />
                  <p className="text-sm font-medium text-foreground">
                    Lease #{selectedLease.id} is {safeLabel(selectedLease.status, 32)}
                  </p>
                  <p className="max-w-md text-xs text-muted-foreground">
                    {selectedLease.takeover_unavailable_reason
                      ? safeLabel(selectedLease.takeover_unavailable_reason, 180)
                      : "This browser session has ended and is kept in history. It is not a live browser viewport."}
                  </p>
                  <p className="max-w-md text-xs text-muted-foreground">
                    A fresh live view appears automatically when a worker opens a new browser session.
                  </p>
                  <div className="mt-1 flex flex-wrap items-center justify-center gap-2">
                    {liveLeases.length > 0 && (
                      <Button
                        type="button"
                        size="sm"
                        onClick={() => {
                          const next = pickLeaseId(leases, null, null, nowMs);
                          pinnedHistoryRef.current = null;
                          setPinnedHistoryId(null);
                          setSelectedLeaseId(next);
                        }}
                      >
                        <PlayIcon data-icon="inline-start" />
                        Back to live
                      </Button>
                    )}
                    <Button
                      type="button"
                      size="sm"
                      variant="outline"
                      onClick={() => void refreshLeases({ manual: true })}
                      disabled={refreshing}
                    >
                      {refreshing ? <Spinner data-icon="inline-start" /> : <RefreshCwIcon data-icon="inline-start" />}
                      Refresh leases
                    </Button>
                    {historyLeases.length > 0 && (
                      <Button type="button" size="sm" variant="ghost" onClick={() => setShowHistory(true)}>
                        <HistoryIcon data-icon="inline-start" />
                        History ({historyLeases.length})
                      </Button>
                    )}
                  </div>
                </div>
              ) : streamRequested ? (
                frame ? (
                  <div
                    ref={viewportRef}
                    role="application"
                    aria-label={
                      canClick
                        ? "Live browser viewport. Click to interact; type directly with the keyboard and scroll with the mouse wheel."
                        : "Browser viewport (not accepting clicks right now)."
                    }
                    onPointerDown={handleViewportPointerDown}
                    onContextMenu={(event) => {
                      if (controlled) event.preventDefault();
                    }}
                    onAuxClick={(event) => event.preventDefault()}
                    className={cn(
                      "relative block w-full p-0 outline-none focus-within:ring-2 focus-within:ring-primary/70",
                      canClick ? "cursor-crosshair" : "cursor-not-allowed",
                    )}
                  >
                    <textarea
                      ref={inputRef}
                      tabIndex={controlled ? 0 : -1}
                      aria-label="Live browser keyboard input"
                      autoComplete="off"
                      autoCorrect="off"
                      autoCapitalize="off"
                      spellCheck={false}
                      onKeyDown={handleViewportKeyDown}
                      onPaste={handleViewportPaste}
                      onCompositionEnd={handleViewportCompositionEnd}
                      className="sr-only"
                    />
                    {/* Frame data comes only from validated image/* base64 messages (see lib/takeover-ws). */}
                    {/* biome-ignore lint/performance/noImgElement: transient data-URL viewport frames cannot use next/image */}
                    <img
                      ref={viewportImageRef}
                      src={frame.src}
                      width={frame.width}
                      height={frame.height}
                      alt={frameFresh ? "Live browser viewport" : "Last captured browser frame (stale)"}
                      draggable={false}
                      className={cn(
                        "block max-h-[76vh] w-full select-none object-contain",
                        !frameFresh && "opacity-35 grayscale",
                      )}
                    />
                  </div>
                ) : (
                  <div className="flex flex-col items-center gap-2 px-6 py-12 text-center text-xs text-muted-foreground">
                    {wsStatus === "connecting" || wsStatus === "reconnecting" ? (
                      <>
                        <Spinner className="size-4" />
                        <p>
                          {wsStatus === "connecting"
                            ? "Connecting to the live stream…"
                            : "Reconnecting to the live stream…"}
                        </p>
                      </>
                    ) : wsStatus === "open" ? (
                      <>
                        <Spinner className="size-4" />
                        <p>Waiting for the first live frame…</p>
                      </>
                    ) : (
                      <>
                        <WifiOffIcon className="size-4" />
                        <p>The live stream is disconnected.</p>
                        <Button
                          type="button"
                          size="sm"
                          variant="outline"
                          onClick={() => {
                            setStreamError(null);
                            setReconnectNonce((value) => value + 1);
                          }}
                        >
                          <RotateCcwIcon data-icon="inline-start" />
                          Reconnect
                        </Button>
                      </>
                    )}
                  </div>
                )
              ) : liveStream && streamPaused ? (
                <div className="flex flex-col items-center gap-3 px-6 py-12 text-center text-xs text-muted-foreground">
                  <PauseIcon className="size-6 opacity-50" />
                  <p className="text-sm font-medium text-foreground">Stream paused</p>
                  <p>No frames are being requested while paused. Resume to see the agent&apos;s live page.</p>
                  <Button type="button" size="sm" onClick={() => setStreamPaused(false)}>
                    <PlayIcon data-icon="inline-start" />
                    Resume stream
                  </Button>
                </div>
              ) : (
                <div className="flex flex-col items-center gap-2 px-6 py-12 text-center">
                  <WifiOffIcon className="size-5 text-muted-foreground" />
                  {!leaseHasActiveStatus ? (
                    <>
                      <p className="text-sm font-medium text-foreground">
                        Lease #{selectedLease.id} is {safeLabel(selectedLease.status, 32)}
                      </p>
                      <p className="max-w-md text-xs text-muted-foreground">
                        {selectedLease.takeover_unavailable_reason
                          ? safeLabel(selectedLease.takeover_unavailable_reason, 180)
                          : liveUnavailableReason}
                      </p>
                      <p className="max-w-md text-xs text-muted-foreground">
                        Expired leases are kept in history. A fresh live view appears when the agent opens a new browser
                        session.
                      </p>
                    </>
                  ) : (
                    <>
                      <p className="text-sm font-medium text-foreground">Live view unavailable</p>
                      <p className="max-w-md text-xs text-muted-foreground">{liveUnavailableReason}</p>
                    </>
                  )}
                  <div className="mt-1 flex flex-wrap items-center justify-center gap-2">
                    <Button
                      type="button"
                      size="sm"
                      variant="outline"
                      onClick={() => void refreshLeases({ manual: true })}
                      disabled={refreshing}
                    >
                      {refreshing ? <Spinner data-icon="inline-start" /> : <RefreshCwIcon data-icon="inline-start" />}
                      Refresh leases
                    </Button>
                    {historyLeases.length > 0 && (
                      <Button type="button" size="sm" variant="ghost" onClick={() => setShowHistory(true)}>
                        <HistoryIcon data-icon="inline-start" />
                        View history
                      </Button>
                    )}
                  </div>
                </div>
              )}

              {frame && viewportOverlay && streamRequested && (
                <div className="pointer-events-none absolute inset-0 flex items-center justify-center bg-black/45 p-4">
                  <div
                    className={cn(
                      "flex items-center gap-2 rounded-md border bg-background/95 px-3 py-1.5 text-xs font-medium shadow-lg",
                      viewportOverlay.tone === "warn"
                        ? "border-amber-400/50 text-amber-700 dark:text-amber-300"
                        : "border-sky-400/50 text-sky-700 dark:text-sky-300",
                    )}
                  >
                    {viewportOverlay.tone === "info" ? (
                      <Spinner className="size-3.5" />
                    ) : (
                      <WifiOffIcon className="size-3.5" />
                    )}
                    {viewportOverlay.text}
                  </div>
                </div>
              )}
            </div>

            {/* Honest bottom status strip, like the mobile Device stage. */}
            <div className="flex items-center justify-between gap-2 border-t border-border px-3 py-1.5 font-mono text-[10px] text-muted-foreground">
              <span className="min-w-0 truncate" title={page?.url || undefined}>
                {page?.title ? safeLabel(page.title, 200) : frame ? "(untitled page)" : "No page yet"}
              </span>
              <span className="hidden min-w-0 max-w-[45%] truncate md:inline" title={page?.url || undefined}>
                {page?.url ? safeLabel(page.url, 500) : "—"}
              </span>
              <span className="shrink-0">
                {frame ? `${frame.width}×${frame.height}` : "—"} · exp {fmtRemaining(selectedLease.expires_at, nowMs)}
              </span>
            </div>

            {streamError && liveStream && (
              <div className="px-3 pb-3">
                <Alert variant="destructive">
                  <CircleAlertIcon />
                  <AlertTitle>Stream error ({safeLabel(streamError.code, 48)})</AlertTitle>
                  <AlertDescription>{safeLabel(streamError.message, 300)}</AlertDescription>
                </Alert>
              </div>
            )}
            {actionError && (
              <div className="px-3 pb-3">
                <Alert variant="destructive">
                  <CircleAlertIcon />
                  <AlertTitle>Action failed</AlertTitle>
                  <AlertDescription>{actionError}</AlertDescription>
                </Alert>
              </div>
            )}
          </div>

          {/* Collapsible side workbench: Controls / Audit / Session. */}
          {showSidePanel && (
            <aside className="flex min-w-0 flex-col overflow-hidden rounded-lg border border-border bg-card lg:col-span-4 lg:max-h-[calc(100vh-11rem)] xl:col-span-3">
              <div className="flex flex-wrap items-center justify-between gap-2 border-b border-border px-3 py-2">
                <div className="flex items-center gap-1">
                  {sideTabs.map((tab) => (
                    <Button
                      key={tab.id}
                      type="button"
                      size="sm"
                      variant={sideTab === tab.id ? "secondary" : "ghost"}
                      className="h-7 gap-1.5 px-2 text-xs"
                      onClick={() => setSideTab(tab.id)}
                      aria-pressed={sideTab === tab.id}
                    >
                      {tab.icon}
                      {tab.label}
                    </Button>
                  ))}
                </div>
                <span className="font-mono text-[10px] text-muted-foreground">Lease #{selectedLease.id}</span>
              </div>

              <div className="min-h-0 flex-1 overflow-y-auto p-3">
                {sideTab === "controls" && controlled && (
                  <div className="flex flex-col gap-3">
                    <div className="flex flex-wrap items-center justify-between gap-2">
                      <div className="flex items-center gap-2">
                        <Badge variant="secondary">Direct control</Badge>
                        <span className="text-[11px] text-muted-foreground">{controlsHint}</span>
                      </div>
                      <div
                        className="flex items-center gap-2 text-[11px] text-muted-foreground"
                        role="status"
                        aria-live="polite"
                      >
                        {pendingCmd && (
                          <span className="inline-flex items-center gap-1.5">
                            <Spinner className="size-3" />
                            Waiting for acknowledgement ({safeLabel(pendingCmd.action, 32)})…
                          </span>
                        )}
                        {!pendingCmd && lastAck?.ok && (
                          <span className="text-emerald-700 dark:text-emerald-300">
                            Last command acknowledged: {safeLabel(lastAck.action, 32)}
                          </span>
                        )}
                      </div>
                    </div>
                    {controlError && (
                      <p className="text-xs text-rose-600 dark:text-rose-400" role="alert">
                        {controlError}
                      </p>
                    )}
                    {lastAck && !lastAck.ok && (
                      <Alert variant="destructive">
                        <CircleAlertIcon />
                        <AlertTitle>
                          Command refused
                          {safeLabel(lastAck.action, 32) !== "—" ? ` (${safeLabel(lastAck.action, 32)})` : ""}
                          {lastAck.code ? ` · ${safeLabel(lastAck.code, 48)}` : ""}
                        </AlertTitle>
                        <AlertDescription>
                          {safeLabel(lastAck.message || "The browser refused the command.", 300)}
                        </AlertDescription>
                      </Alert>
                    )}
                    <div className="rounded-md border border-border/70 p-3">
                      <div className="flex items-center gap-1.5 text-xs font-medium">
                        <MousePointerClickIcon className="size-3.5" aria-hidden="true" />
                        Work directly in the live viewport
                      </div>
                      <ul className="mt-2 flex flex-col gap-1.5 text-[11px] leading-relaxed text-muted-foreground">
                        <li>
                          <span className="font-medium text-foreground">Click</span> the viewport — left, middle, or
                          right click goes to that point on the page.
                        </li>
                        <li>
                          <span className="font-medium text-foreground">Type</span> directly into the page field you
                          clicked. Enter, Tab, Backspace, Delete, Escape, arrows, Home/End, and PageUp/PageDown are sent
                          too, along with Ctrl/Cmd shortcuts and Shift+Tab.
                        </li>
                        <li>
                          <span className="font-medium text-foreground">Scroll</span> with your mouse wheel over the
                          viewport.
                        </li>
                        <li>
                          <span className="font-medium text-foreground">Paste</span> with Ctrl+V or ⌘V into the focused
                          page field.
                        </li>
                      </ul>
                      <p className="mt-2 text-[11px] text-muted-foreground">
                        The address bar above the viewport opens a URL inside task scope. Click the viewport again to
                        return keyboard focus to the page.
                      </p>
                    </div>
                  </div>
                )}

                {sideTab === "audit" && (
                  <div className="flex flex-col gap-2">
                    <div className="flex flex-wrap items-center justify-between gap-2">
                      <div className="flex flex-wrap items-center gap-2">
                        <HistoryIcon className="size-4 shrink-0 text-muted-foreground" aria-hidden="true" />
                        <h2 className="text-sm font-medium">Audit timeline</h2>
                        {events.length > 0 && (
                          <span className="text-[11px] text-muted-foreground">
                            {events.length} {events.length === 1 ? "event" : "events"} · newest first
                          </span>
                        )}
                        {eventsLoading && <Spinner className="size-3.5 text-muted-foreground" />}
                      </div>
                      <Button
                        type="button"
                        size="sm"
                        variant="ghost"
                        onClick={() => void refreshEvents(selectedLease.id, { silent: events.length > 0 })}
                        disabled={eventsLoading}
                      >
                        <RefreshCwIcon data-icon="inline-start" />
                        Refresh
                      </Button>
                    </div>
                    {eventsError && (
                      <Alert variant="destructive">
                        <CircleAlertIcon />
                        <AlertTitle>Could not load audit events</AlertTitle>
                        <AlertDescription>{eventsError}</AlertDescription>
                      </Alert>
                    )}
                    {events.length === 0 && !eventsLoading && !eventsError && (
                      <p className="py-4 text-center text-xs text-muted-foreground">
                        No takeover events recorded for this lease yet.
                      </p>
                    )}
                    {events.length === 0 && eventsLoading && (
                      <p className="py-4 text-center text-xs text-muted-foreground">Loading audit events…</p>
                    )}
                    <ol className="flex flex-col gap-1.5">
                      {reversedEvents.map((event) => (
                        <AuditEventRow key={event.id} event={event} />
                      ))}
                    </ol>
                  </div>
                )}

                {sideTab === "session" && (
                  <div className="flex flex-col gap-3">
                    <div>
                      <h2 className="text-sm font-medium">Lease #{selectedLease.id}</h2>
                      <p className="mt-1 text-xs text-muted-foreground">
                        {stateSummary(takeoverState, selectedLease, takeover)}
                      </p>
                    </div>
                    <dl className="grid grid-cols-2 gap-x-4 gap-y-2">
                      <InfoCell label="Expires">{fmtLocal(selectedLease.expires_at)}</InfoCell>
                      <InfoCell label="Capabilities">
                        storage state {selectedLease.capabilities?.storage_state === true ? "yes" : "no"} · live control{" "}
                        {selectedLease.capabilities?.live_control === true ? "yes" : "no"}
                      </InfoCell>
                      <InfoCell label="Takeover eligible">
                        {selectedLease.takeover_eligible ? (
                          "Yes"
                        ) : (
                          <span className="text-amber-700 dark:text-amber-300">
                            No — {safeLabel(selectedLease.takeover_unavailable_reason || "not eligible", 140)}
                          </span>
                        )}
                      </InfoCell>
                      <InfoCell label="Latest checkpoint">
                        {selectedLease.latest_checkpoint_seq > 0 ? `#${selectedLease.latest_checkpoint_seq}` : "None"}
                      </InfoCell>
                      {takeover && (
                        <>
                          <InfoCell label="Operator">{safeLabel(takeover.operator || "—", 48)}</InfoCell>
                          <InfoCell label="Controller">{safeLabel(takeover.controller || "—", 48)}</InfoCell>
                          <InfoCell label="Started">{fmtLocal(takeover.started_at)}</InfoCell>
                          <InfoCell label="Last activity">{fmtLocal(takeover.last_activity_at)}</InfoCell>
                          <InfoCell label="Idle deadline">
                            {fmtLocal(takeover.idle_deadline_at)}{" "}
                            <span className="font-mono text-[11px] text-muted-foreground">
                              ({fmtRemaining(takeover.idle_deadline_at, nowMs)})
                            </span>
                          </InfoCell>
                          <InfoCell label="Max deadline">
                            {fmtLocal(takeover.max_deadline_at)}{" "}
                            <span className="font-mono text-[11px] text-muted-foreground">
                              ({fmtRemaining(takeover.max_deadline_at, nowMs)})
                            </span>
                          </InfoCell>
                          <InfoCell label="Checkpoint">
                            <CheckpointBadge status={takeover.checkpoint_status} />
                          </InfoCell>
                          {typeof takeover.checkpoint_seq === "number" && (
                            <InfoCell label="Checkpoint seq">#{takeover.checkpoint_seq}</InfoCell>
                          )}
                          {takeover.ended_at && <InfoCell label="Ended">{fmtLocal(takeover.ended_at)}</InfoCell>}
                          {takeover.end_reason && (
                            <InfoCell label="End reason">{safeLabel(takeover.end_reason, 64)}</InfoCell>
                          )}
                          {takeover.checkpoint_error && (
                            <InfoCell label="Checkpoint error" tone="danger">
                              {safeLabel(takeover.checkpoint_error, 200)}
                            </InfoCell>
                          )}
                        </>
                      )}
                    </dl>
                  </div>
                )}
              </div>
            </aside>
          )}
        </div>
      ) : (
        <div className="flex min-h-[320px] items-center justify-center rounded-lg border border-dashed border-border bg-card p-10 text-xs text-muted-foreground">
          Select a lease to open the live browser console.
        </div>
      )}
    </div>
  );
}
