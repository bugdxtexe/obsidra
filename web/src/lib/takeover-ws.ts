// Browser takeover live channel wire helpers (specs/003-browser-takeover).
//
// The stream is same-origin: the browser attaches the HttpOnly session cookie
// to the WebSocket handshake, so no credential ever rides in the URL. Incoming
// messages are parsed defensively (shape, state names, bounded strings, MIME
// allowlist, base64 alphabet) so a malformed or oversized frame can never be
// rendered or crash the tab. Control text only travels client -> server; these
// helpers never log, store, or echo it.

import type { BrowserTakeoverCheckpointStatus, BrowserTakeoverRowState, BrowserTakeoverView } from "@/lib/types";

export interface TakeoverStreamLocation {
  protocol: string;
  host: string;
}

/** Same-origin WebSocket URL for one lease's takeover stream (ws:// or wss:// by page scheme). */
export function takeoverStreamUrl(
  taskId: string,
  leaseId: number,
  location: TakeoverStreamLocation | undefined = typeof window === "undefined" ? undefined : window.location,
): string {
  if (!location) throw new Error("takeover stream URL requires a browser location");
  const scheme = location.protocol === "https:" ? "wss:" : "ws:";
  return `${scheme}//${location.host}/api/tasks/${encodeURIComponent(taskId)}/browser/leases/${encodeURIComponent(String(leaseId))}/takeover/stream`;
}

export interface TakeoverPageInfo {
  url: string;
  title: string;
}

export interface TakeoverLeaseSummary {
  id: number;
  task_id: number;
  engine: string;
  status: string;
}

/** Client -> server control messages. `id` is added by the caller (unique per command). */
export type TakeoverControlPayload =
  | { action: "click"; x: number; y: number; button?: "left" | "right" | "middle"; modifiers?: number }
  | { action: "type"; text: string }
  | { action: "key"; key: string; modifiers?: number }
  | { action: "scroll"; dx: number; dy: number }
  | { action: "back" }
  | { action: "forward" }
  | { action: "reload" }
  | { action: "navigate"; url: string };

export type TakeoverServerMessage =
  | { type: "state"; takeover: BrowserTakeoverView | null; lease: TakeoverLeaseSummary | null; page?: TakeoverPageInfo }
  | {
      type: "frame";
      seq: number;
      mime: string;
      width: number;
      height: number;
      data: string;
      page?: TakeoverPageInfo;
      captured_at: string;
    }
  | { type: "ack"; id: string; ok: boolean; code?: string; message?: string }
  | { type: "error"; code: string; message: string }
  | { type: "heartbeat"; ts: string };

/** MIME types the live viewport may render; anything else is dropped. */
export const TAKEOVER_FRAME_MIME_TYPES = ["image/jpeg", "image/png", "image/webp"] as const;

// Backend caps one frame at 1500 KiB of image bytes (~2.05M base64 chars).
export const MAX_FRAME_BASE64_CHARS = 2_100_000;

const MAX_STATE_TEXT = 128;
const MAX_SHORT_TEXT = 1024;
const MAX_PAGE_URL = 4096;
const MAX_PAGE_TITLE = 1024;
const MAX_ACK_ID = 128;
const MAX_ACK_MESSAGE = 512;
const MAX_TIMESTAMP = 64;
const MAX_FRAME_DIMENSION = 16384;
const BASE64_RE = /^[A-Za-z0-9+/]+={0,2}$/;

const TAKEOVER_ROW_STATES: readonly BrowserTakeoverRowState[] = [
  "operator_paused",
  "operator_controlled",
  "releasing",
  "interrupted",
  "blocked",
  "released",
];

const CHECKPOINT_STATUSES: readonly BrowserTakeoverCheckpointStatus[] = ["none", "pending", "verified", "failed"];

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function boundedString(value: unknown, max: number): string | null {
  return typeof value === "string" && value.length <= max ? value : null;
}

function nonNegativeInt(value: unknown): number | null {
  return typeof value === "number" && Number.isInteger(value) && value >= 0 ? value : null;
}

function positiveInt(value: unknown): number | null {
  return typeof value === "number" && Number.isInteger(value) && value > 0 ? value : null;
}

function parsePageInfo(value: unknown): TakeoverPageInfo | null {
  if (!isRecord(value)) return null;
  const url = boundedString(value.url, MAX_PAGE_URL);
  const title = boundedString(value.title, MAX_PAGE_TITLE);
  if (url === null || title === null) return null;
  return { url, title };
}

function parseTakeoverView(value: unknown): BrowserTakeoverView | null {
  if (!isRecord(value)) return null;
  const state = boundedString(value.state, 64);
  if (state === null || !(TAKEOVER_ROW_STATES as readonly string[]).includes(state)) return null;
  const id = nonNegativeInt(value.id);
  const leaseId = nonNegativeInt(value.lease_id);
  const taskId = nonNegativeInt(value.task_id);
  const operator = boundedString(value.operator, 256);
  const controller = boundedString(value.controller, 256);
  const startedAt = boundedString(value.started_at, MAX_TIMESTAMP);
  const lastActivityAt = boundedString(value.last_activity_at, MAX_TIMESTAMP);
  const idleDeadlineAt = boundedString(value.idle_deadline_at, MAX_TIMESTAMP);
  const maxDeadlineAt = boundedString(value.max_deadline_at, MAX_TIMESTAMP);
  if (
    id === null ||
    leaseId === null ||
    taskId === null ||
    operator === null ||
    controller === null ||
    startedAt === null ||
    lastActivityAt === null ||
    idleDeadlineAt === null ||
    maxDeadlineAt === null
  ) {
    return null;
  }
  const checkpointRaw = boundedString(value.checkpoint_status, 32);
  let checkpointStatus: BrowserTakeoverCheckpointStatus = "none";
  if (checkpointRaw !== null && (CHECKPOINT_STATUSES as readonly string[]).includes(checkpointRaw)) {
    checkpointStatus = checkpointRaw as BrowserTakeoverCheckpointStatus;
  }
  const view: BrowserTakeoverView = {
    id,
    lease_id: leaseId,
    task_id: taskId,
    operator,
    state: state as BrowserTakeoverRowState,
    controller,
    started_at: startedAt,
    last_activity_at: lastActivityAt,
    idle_deadline_at: idleDeadlineAt,
    max_deadline_at: maxDeadlineAt,
    checkpoint_status: checkpointStatus,
  };
  const endedAt = boundedString(value.ended_at, MAX_TIMESTAMP);
  if (endedAt !== null) view.ended_at = endedAt;
  const endReason = boundedString(value.end_reason, MAX_STATE_TEXT);
  if (endReason !== null) view.end_reason = endReason;
  const checkpointSeq = nonNegativeInt(value.checkpoint_seq);
  if (checkpointSeq !== null) view.checkpoint_seq = checkpointSeq;
  const checkpointError = boundedString(value.checkpoint_error, MAX_SHORT_TEXT);
  if (checkpointError !== null) view.checkpoint_error = checkpointError;
  return view;
}

/** Parse one server text frame; returns null for anything malformed, oversized, or unknown. */
export function parseTakeoverServerMessage(raw: string): TakeoverServerMessage | null {
  if (typeof raw !== "string" || raw.length === 0) return null;
  let parsed: unknown;
  try {
    parsed = JSON.parse(raw);
  } catch {
    return null;
  }
  if (!isRecord(parsed) || typeof parsed.type !== "string") return null;
  // An if-chain rather than a switch: Biome's noUnnecessaryConditions misreads
  // switch cases over a string narrowed from an index signature as unreachable.
  const messageType = parsed.type;

  if (messageType === "state") {
    let takeover: BrowserTakeoverView | null = null;
    if (parsed.takeover !== null && parsed.takeover !== undefined) {
      takeover = parseTakeoverView(parsed.takeover);
      if (takeover === null) return null;
    }
    let lease: TakeoverLeaseSummary | null = null;
    if (parsed.lease !== null && parsed.lease !== undefined) {
      if (!isRecord(parsed.lease)) return null;
      const id = nonNegativeInt(parsed.lease.id);
      const taskId = nonNegativeInt(parsed.lease.task_id);
      const engine = boundedString(parsed.lease.engine, MAX_STATE_TEXT);
      const status = boundedString(parsed.lease.status, 64);
      if (id === null || taskId === null || engine === null || status === null) return null;
      lease = { id, task_id: taskId, engine, status };
    }
    const message: TakeoverServerMessage = { type: "state", takeover, lease };
    const page = parsePageInfo(parsed.page);
    if (page) message.page = page;
    return message;
  }

  if (messageType === "frame") {
    const seq = nonNegativeInt(parsed.seq);
    const width = positiveInt(parsed.width);
    const height = positiveInt(parsed.height);
    const mime = boundedString(parsed.mime, 64);
    const data = boundedString(parsed.data, MAX_FRAME_BASE64_CHARS);
    const capturedAt = boundedString(parsed.captured_at, MAX_TIMESTAMP);
    if (
      seq === null ||
      width === null ||
      height === null ||
      mime === null ||
      data === null ||
      capturedAt === null ||
      width > MAX_FRAME_DIMENSION ||
      height > MAX_FRAME_DIMENSION ||
      !(TAKEOVER_FRAME_MIME_TYPES as readonly string[]).includes(mime) ||
      data.length === 0 ||
      !BASE64_RE.test(data)
    ) {
      return null;
    }
    const message: TakeoverServerMessage = {
      type: "frame",
      seq,
      mime,
      width,
      height,
      data,
      captured_at: capturedAt,
    };
    const page = parsePageInfo(parsed.page);
    if (page) message.page = page;
    return message;
  }

  if (messageType === "ack") {
    const id = boundedString(parsed.id, MAX_ACK_ID);
    if (id === null || typeof parsed.ok !== "boolean") return null;
    const message: TakeoverServerMessage = { type: "ack", id, ok: parsed.ok };
    const code = boundedString(parsed.code, MAX_STATE_TEXT);
    if (code !== null) message.code = code;
    const text = boundedString(parsed.message, MAX_ACK_MESSAGE);
    if (text !== null) message.message = text;
    return message;
  }

  if (messageType === "error") {
    const code = boundedString(parsed.code, MAX_STATE_TEXT);
    const message = boundedString(parsed.message, MAX_ACK_MESSAGE);
    if (code === null || message === null) return null;
    return { type: "error", code, message };
  }

  if (messageType === "heartbeat") {
    const ts = boundedString(parsed.ts, MAX_TIMESTAMP);
    if (ts === null) return null;
    return { type: "heartbeat", ts };
  }

  return null;
}
