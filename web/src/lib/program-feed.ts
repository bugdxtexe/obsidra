// Explicit .ts extension: the node --test harness (native ESM type stripping) cannot
// resolve extensionless value imports; type-only imports elsewhere are erased before resolution.
import { createPoller } from "./poller.ts";
import type { ProgramFeedEvent, ProgramFeedResponse } from "./types";

/** Newest feed id the operator has acknowledged by visiting a page that shows program news. */
export const FEED_SEEN_KEY = "obsidra.programs.feed.seen";
// A second cursor keeps a reload from announcing the same events again while the badge still counts them.
export const FEED_TOASTED_KEY = "obsidra.programs.feed.toasted";
export const FEED_POLL_MS = 15_000;
/** Events asked for per request. The server returns the oldest ones after the cursor, up to 200. */
export const FEED_PAGE = 100;
/** Pages one poll may drain, so a huge backlog cannot keep a tab busy. The next tick continues. */
export const FEED_MAX_PAGES = 10;
export const FEED_MAX_TOASTS = 3;
export const FEED_MAX_IDENTIFIERS = 3;
export const PROGRAMS_HREF = "/function/programs";

// The badge stops counting at 99+, so remembering more ids than this changes nothing visible.
const MAX_TRACKED_UNSEEN = 500;
const IDENTIFIER_CLIP = 48;

const PLATFORM_LABELS: Record<string, string> = {
  hackerone: "HackerOne",
  hackenproof: "HackenProof",
  bugcrowd: "Bugcrowd",
};

export function platformLabel(platform?: string | null): string {
  const key = (platform ?? "").trim().toLowerCase();
  if (!key) return "unknown platform";
  return PLATFORM_LABELS[key] ?? `${key.charAt(0).toUpperCase()}${key.slice(1)}`;
}

/** Pages where the operator already reads program news, so alerts count as seen there. */
export function isFeedSurface(pathname: string): boolean {
  // The static export serves every route with a trailing slash.
  const path = pathname.replace(/\/+$/, "");
  return path === PROGRAMS_HREF || path === "/function/hunt-board";
}

export function programDetailHref(programId: number): string {
  return `${PROGRAMS_HREF}/detail?id=${programId}`;
}

/** A stored cursor, or null when none exists or the value is not a whole number. */
export function parseCursor(raw: string | null | undefined): number | null {
  if (raw === null || raw === undefined) return null;
  const text = raw.trim();
  if (!/^\d+$/.test(text)) return null;
  const value = Number(text);
  return Number.isSafeInteger(value) ? value : null;
}

function wholeNumber(value: unknown): number | null {
  return typeof value === "number" && Number.isSafeInteger(value) && value >= 0 ? value : null;
}

function record(value: unknown): Record<string, unknown> | null {
  return typeof value === "object" && value !== null && !Array.isArray(value)
    ? (value as Record<string, unknown>)
    : null;
}

function listOf(value: unknown): unknown[] {
  return Array.isArray(value) ? value : [];
}

function clean(value: string | null | undefined): string {
  return (value ?? "").trim();
}

function pluralWord(n: number, one: string, many = `${one}s`): string {
  return n === 1 ? one : many;
}

export interface FeedState {
  /** Newest id acknowledged. Null until the first poll anchors the feed. */
  seen: number | null;
  /** Newest id received. The next poll asks for ids above it. */
  newest: number;
  /** Newest id already announced with a toast. */
  toasted: number;
  /** Ids above seen, ascending. Their length is the badge count. */
  unseenIds: readonly number[];
  /** Batches that carried news. Pages refresh their data when it moves. */
  arrivals: number;
}

export function initialFeedState(seen: number | null, toasted: number | null): FeedState {
  if (seen === null) return { seen: null, newest: 0, toasted: 0, unseenIds: [], arrivals: 0 };
  return { seen, newest: seen, toasted: Math.max(seen, toasted ?? 0), unseenIds: [], arrivals: 0 };
}

/**
 * The id to ask the feed after. The first poll asks from 0 and only learns the latest id; the server
 * answers after=0 with no events, so a stored zero (an empty feed at first load) asks from 1.
 */
export function pollAfter(state: FeedState): number {
  return state.seen === null ? 0 : Math.max(state.newest, 1);
}

export function unseenCount(state: FeedState): number {
  return state.unseenIds.length;
}

export interface FeedStep {
  state: FeedState;
  /** Events to announce, oldest first. */
  announce: ProgramFeedEvent[];
}

function anchored(state: FeedState, id: number): FeedState {
  return { ...state, seen: id, newest: id, toasted: id, unseenIds: [] };
}

function feedEvents(value: unknown): ProgramFeedEvent[] {
  // Go sends an empty list as null; keep one event per id and drop rows without a usable id.
  const byId = new Map<number, ProgramFeedEvent>();
  for (const item of listOf(value)) {
    const id = wholeNumber(record(item)?.id);
    if (id !== null) byId.set(id, item as ProgramFeedEvent);
  }
  return [...byId.values()].sort((a, b) => a.id - b.id);
}

// Baseline events anchor a program's history. The server should not send them, and a stray one
// must not turn into an alert.
function isNews(event: ProgramFeedEvent): boolean {
  return record(event.payload)?.baseline !== true;
}

/** Folds one feed response into the state. A response with neither a latest_id nor an event id changes nothing. */
export function applyFeedResponse(state: FeedState, response: ProgramFeedResponse): FeedStep {
  const events = feedEvents(response.events);
  // A missing latest_id must not stall the feed while the events themselves are usable.
  const latest = wholeNumber(response.latest_id) ?? events.at(-1)?.id ?? null;
  if (latest === null) return { state, announce: [] };

  if (state.seen === null) {
    // First ever poll: anchor at the newest id so history never replays as alerts.
    const anchor = Math.max(latest, ...events.map((event) => event.id));
    return { state: anchored(state, anchor), announce: [] };
  }

  const seen = state.seen;
  const incoming = events.filter((event) => event.id > state.newest);
  if (incoming.length === 0) {
    // Ids that went backwards mean the server history was reset; a stale cursor would keep the feed silent for good.
    return { state: latest < state.newest ? anchored(state, latest) : state, announce: [] };
  }

  const news = incoming.filter(isNews);
  const newest = incoming[incoming.length - 1].id;
  const unseenIds = [...state.unseenIds, ...news.filter((event) => event.id > seen).map((event) => event.id)];
  return {
    state: {
      ...state,
      newest,
      toasted: Math.max(state.toasted, newest),
      unseenIds: unseenIds.slice(-MAX_TRACKED_UNSEEN),
      arrivals: news.length > 0 ? state.arrivals + 1 : state.arrivals,
    },
    announce: news.filter((event) => event.id > state.toasted),
  };
}

/** Everything received so far counts as seen. Returns the same object when nothing changes. */
export function markAllSeen(state: FeedState): FeedState {
  if (state.seen === null) return state;
  if (state.seen === state.newest && state.unseenIds.length === 0) return state;
  return { ...state, seen: state.newest, unseenIds: [] };
}

/** Another tab acknowledged further than this one, so its alerts are no longer unseen here. */
export function adoptSeen(state: FeedState, cursor: number | null): FeedState {
  if (state.seen === null || cursor === null || cursor <= state.seen) return state;
  return {
    ...state,
    seen: cursor,
    newest: Math.max(state.newest, cursor),
    toasted: Math.max(state.toasted, cursor),
    unseenIds: state.unseenIds.filter((id) => id > cursor),
  };
}

export type FeedKind = "assets" | "new" | "reopened" | "launched" | "other";

// The feed names (assets, new) and the recorded event kinds behind them (scope_changed, first_seen).
const FEED_KINDS: Record<string, FeedKind> = {
  assets: "assets",
  scope_changed: "assets",
  new: "new",
  first_seen: "new",
  reopened: "reopened",
  launched: "launched",
};

export function feedKind(kind?: string | null): FeedKind {
  return FEED_KINDS[clean(kind).toLowerCase()] ?? "other";
}

function identifierOf(item: unknown): string | null {
  const text = typeof item === "string" ? item : record(item)?.identifier;
  return typeof text === "string" && text.trim() ? text.trim() : null;
}

function clip(text: string): string {
  return text.length > IDENTIFIER_CLIP ? `${text.slice(0, IDENTIFIER_CLIP - 3)}...` : text;
}

function assetList(payload: Record<string, unknown>): unknown[] {
  // Asset events carry a trimmed list; a scope change keeps added and re-added apart.
  return Array.isArray(payload.assets) ? payload.assets : [...listOf(payload.added), ...listOf(payload.readded)];
}

/** Distinct asset identifiers named in the payload, in payload order. */
export function eventIdentifiers(event: ProgramFeedEvent): string[] {
  const payload = record(event.payload);
  if (!payload) return [];
  const found = new Set<string>();
  for (const item of assetList(payload)) {
    const identifier = identifierOf(item);
    if (identifier) found.add(identifier);
  }
  return [...found];
}

/** How many assets the event adds, from the payload counts first and the summary as a last resort. */
export function eventAssetCount(event: ProgramFeedEvent): number | null {
  const payload = record(event.payload);
  if (payload) {
    const direct = wholeNumber(payload.count);
    if (direct !== null) return direct;
    const added = wholeNumber(payload.added_count);
    const readded = wholeNumber(payload.readded_count);
    if (added !== null || readded !== null) return (added ?? 0) + (readded ?? 0);
    const listed = assetList(payload).length;
    if (listed > 0) return listed;
  }
  const summary = clean(event.summary);
  const lead = /^(\d+)\b/.exec(summary) ?? /\b(\d+) added\b/.exec(summary);
  return lead ? Number(lead[1]) : null;
}

/**
 * The server writes a toast-ready summary for every feed event ("3 new assets in Lachain (HackenProof)"),
 * so it is the title as written. The kind-based wording only covers an event that arrives without one.
 */
export function feedToastTitle(event: ProgramFeedEvent): string {
  const summary = clean(event.summary);
  if (summary) return summary;

  const name = clean(event.program_name) || clean(event.program_handle);
  const where = `${name || "a program"} (${platformLabel(event.platform)})`;
  switch (feedKind(event.kind)) {
    case "assets": {
      const count = eventAssetCount(event);
      return count === null ? `New assets in ${where}` : `${count} new ${pluralWord(count, "asset")} in ${where}`;
    }
    case "new":
      return `New program: ${where}`;
    case "reopened":
      return `${where} reopened submissions`;
    case "launched":
      return `${where} started accepting submissions`;
    default:
      return `Update in ${where}`;
  }
}

/** Up to three identifiers, with the remainder counted when the payload says there are more. */
export function feedToastDescription(event: ProgramFeedEvent): string | undefined {
  const identifiers = eventIdentifiers(event);
  if (identifiers.length === 0) return undefined;
  const shown = identifiers.slice(0, FEED_MAX_IDENTIFIERS);
  const total = Math.max(eventAssetCount(event) ?? 0, identifiers.length);
  const rest = total - shown.length;
  const list = shown.map(clip).join(", ");
  return rest > 0 ? `${list} and ${rest} more` : list;
}

export interface FeedToast {
  key: string;
  title: string;
  description?: string;
  /** Where the toast action goes. */
  href: string;
}

export interface FeedToastPlan {
  toasts: FeedToast[];
  /** One summary toast for the alerts beyond the cap. */
  more: FeedToast | null;
}

function feedToast(event: ProgramFeedEvent): FeedToast {
  const programId = wholeNumber(event.program_id);
  return {
    key: `program-feed-${event.id}`,
    title: feedToastTitle(event),
    description: feedToastDescription(event),
    href: programId !== null && programId > 0 ? programDetailHref(programId) : PROGRAMS_HREF,
  };
}

/** Toasts for one poll. The newest alerts get their own toast; the rest fold into a single count. */
export function planFeedToasts(events: readonly ProgramFeedEvent[], max = FEED_MAX_TOASTS): FeedToastPlan {
  const shown = events.slice(Math.max(0, events.length - Math.max(0, max)));
  const hidden = events.length - shown.length;
  return {
    toasts: shown.map(feedToast),
    more:
      hidden > 0
        ? {
            key: "program-feed-more",
            title: `and ${hidden} more program ${pluralWord(hidden, "alert")}`,
            href: PROGRAMS_HREF,
          }
        : null,
  };
}

/** Everything the store touches outside itself, so one poller and the cursor rules can be tested without a browser. */
export interface FeedEnv {
  fetchFeed(after: number, limit: number): Promise<ProgramFeedResponse>;
  read(key: string): string | null;
  write(key: string, value: string): void;
  announce(plan: FeedToastPlan): void;
  // Timer + visibility are consumed by the shared poller (lib/poller.ts): one-shot
  // timeouts chained after each run settles, never a raw interval.
  setTimer(run: () => void, ms: number): unknown;
  clearTimer(handle: unknown): void;
  isVisible(): boolean;
  onVisibilityChange(run: () => void): () => void;
  /** Jitter source in [0, 1) forwarded to the poller. Defaults to Math.random. */
  random?: () => number;
  onStorage(run: (key: string | null) => void): () => void;
}

export interface ProgramFeedStore {
  subscribe(listener: () => void): () => void;
  getUnseen(): number;
  getArrivals(): number;
  markSeen(): void;
}

/**
 * One store serves every component that asks for the feed. While at least one listener is
 * subscribed, the shared poller (lib/poller.ts) polls at FEED_POLL_MS however many listeners
 * there are: chained after each run settles (no overlap), paused while the tab is hidden,
 * aborted when superseded, and backed off exponentially on failure.
 */
export function createProgramFeedStore(env: FeedEnv): ProgramFeedStore {
  const listeners = new Set<() => void>();
  let state: FeedState | null = null;
  let detachStorage: (() => void) | null = null;
  let unseen = 0;
  let arrivals = 0;

  function load(): FeedState {
    if (!state) {
      state = initialFeedState(parseCursor(env.read(FEED_SEEN_KEY)), parseCursor(env.read(FEED_TOASTED_KEY)));
    }
    return state;
  }

  function commit(next: FeedState) {
    const prev = load();
    state = next;
    if (next.seen !== null && next.seen !== prev.seen) env.write(FEED_SEEN_KEY, String(next.seen));
    if (next.toasted !== prev.toasted) env.write(FEED_TOASTED_KEY, String(next.toasted));
    const nextUnseen = unseenCount(next);
    if (nextUnseen === unseen && next.arrivals === arrivals) return;
    unseen = nextUnseen;
    arrivals = next.arrivals;
    for (const listener of listeners) listener();
  }

  async function poll(signal: AbortSignal) {
    if (signal.aborted || !env.isVisible()) return;
    const announce: ProgramFeedEvent[] = [];
    let failure: unknown = null;
    let failed = false;
    try {
      // A backlog arrives in pages, oldest first. Draining it here shows one set of toasts for the
      // poll instead of a fresh set every tick until the operator has caught up.
      for (let page = 0; page < FEED_MAX_PAGES; page++) {
        if (signal.aborted) break;
        const before = load();
        const response = await env.fetchFeed(pollAfter(before), FEED_PAGE);
        // Superseded (tab hidden or last listener left) while the request was out: drop this
        // page uncommitted, so the next poll refetches it from the same cursor.
        if (signal.aborted) break;
        // Read the state again: markSeen or another tab can move it while the request is out.
        const step = applyFeedResponse(load(), response);
        commit(step.state);
        announce.push(...step.announce);
        const fullPage = feedEvents(response.events).length >= FEED_PAGE;
        if (!fullPage || step.state.newest === before.newest) break;
      }
    } catch (caught) {
      // The last committed state stands; the failure is rethrown below so the poller backs off.
      failed = true;
      failure = caught;
    }
    if (announce.length > 0) {
      try {
        env.announce(planFeedToasts(announce));
      } catch {
        // A toast that fails to show must not stop the feed.
      }
    }
    // Let the poller count the failure and delay the retry (exponential backoff). Pages already
    // committed above keep their state and their toasts; the next poll resumes from the cursor.
    if (failed) throw failure;
  }

  const poller = createPoller(
    {
      setTimer: env.setTimer,
      clearTimer: env.clearTimer,
      isVisible: env.isVisible,
      onVisibilityChange: env.onVisibilityChange,
      random: env.random,
    },
    (signal) => poll(signal),
    { intervalMs: FEED_POLL_MS },
  );

  function onStorage(key: string | null) {
    if (key !== FEED_SEEN_KEY) return;
    commit(adoptSeen(load(), parseCursor(env.read(FEED_SEEN_KEY))));
  }

  function start() {
    detachStorage = env.onStorage(onStorage);
    poller.start();
  }

  function stop() {
    poller.stop();
    detachStorage?.();
    detachStorage = null;
  }

  function subscribe(listener: () => void): () => void {
    listeners.add(listener);
    if (listeners.size === 1) start();
    return () => {
      if (!listeners.delete(listener)) return;
      if (listeners.size === 0) stop();
    };
  }

  return {
    subscribe,
    getUnseen: () => unseen,
    getArrivals: () => arrivals,
    markSeen: () => commit(markAllSeen(load())),
  };
}
