import {
  adoptSeen,
  applyFeedResponse,
  createProgramFeedStore,
  eventAssetCount,
  eventIdentifiers,
  FEED_MAX_PAGES,
  FEED_MAX_TOASTS,
  FEED_PAGE,
  FEED_POLL_MS,
  FEED_SEEN_KEY,
  FEED_TOASTED_KEY,
  feedKind,
  feedToastDescription,
  feedToastTitle,
  initialFeedState,
  isFeedSurface,
  markAllSeen,
  parseCursor,
  planFeedToasts,
  platformLabel,
  pollAfter,
  programDetailHref,
  unseenCount,
} from "./program-feed.ts";
import assert from "node:assert/strict";
import test from "node:test";

const flush = () => new Promise((resolve) => setImmediate(resolve));

function event(id, overrides = {}) {
  return {
    id,
    kind: "assets",
    summary: "1 new asset in Lachain (HackenProof)",
    occurred_at: "2026-11-19T10:00:00Z",
    program_id: 7,
    program_handle: "lachain",
    program_name: "Lachain",
    platform: "hackenproof",
    payload: { added_count: 1, added: [{ identifier: "api.lachain.network" }] },
    ...overrides,
  };
}

function ids(events) {
  return events.map((entry) => entry.id);
}

test("the poll cadence and toast cap match the product rules", () => {
  assert.equal(FEED_POLL_MS, 15000);
  assert.equal(FEED_MAX_TOASTS, 3);
  assert.equal(FEED_SEEN_KEY, "obsidra.programs.feed.seen");
});

test("cursors parse only whole non-negative numbers", () => {
  assert.equal(parseCursor(null), null);
  assert.equal(parseCursor(undefined), null);
  assert.equal(parseCursor(""), null);
  assert.equal(parseCursor("abc"), null);
  assert.equal(parseCursor("-3"), null);
  assert.equal(parseCursor("1.5"), null);
  assert.equal(parseCursor("99999999999999999999999"), null);
  assert.equal(parseCursor("0"), 0);
  assert.equal(parseCursor(" 41 "), 41);
  assert.equal(parseCursor("007"), 7);
});

test("the first poll anchors at the latest id and never announces history", () => {
  const state = initialFeedState(null, null);
  assert.equal(pollAfter(state), 0);
  const step = applyFeedResponse(state, { events: [event(40), event(41)], latest_id: 41 });
  assert.deepEqual(step.announce, []);
  assert.equal(step.state.seen, 41);
  assert.equal(step.state.newest, 41);
  assert.equal(step.state.toasted, 41);
  assert.equal(unseenCount(step.state), 0);
  assert.equal(pollAfter(step.state), 41);
});

test("an empty feed still anchors, and a stored zero is a real cursor", () => {
  const step = applyFeedResponse(initialFeedState(null, null), { events: null, latest_id: 0 });
  assert.equal(step.state.seen, 0);
  assert.equal(initialFeedState(0, null).seen, 0);
});

test("a zero cursor never asks the server after 0, which answers with no events", () => {
  assert.equal(pollAfter(initialFeedState(null, null)), 0);
  assert.equal(pollAfter(initialFeedState(0, null)), 1);
  assert.equal(pollAfter(initialFeedState(7, null)), 7);
});

test("later polls ask after the newest id and announce events oldest first", () => {
  const first = applyFeedResponse(initialFeedState(41, null), { events: [event(43), event(42)], latest_id: 43 });
  assert.deepEqual(ids(first.announce), [42, 43]);
  assert.equal(first.state.newest, 43);
  assert.equal(unseenCount(first.state), 2);
  assert.equal(first.state.arrivals, 1);
  assert.equal(pollAfter(first.state), 43);

  const second = applyFeedResponse(first.state, { events: [event(44)], latest_id: 44 });
  assert.deepEqual(ids(second.announce), [44]);
  assert.equal(unseenCount(second.state), 3);
  assert.equal(second.state.arrivals, 2);
});

test("events already received are ignored and an idle poll returns the same state", () => {
  const start = initialFeedState(41, null);
  const idle = applyFeedResponse(start, { events: [], latest_id: 41 });
  assert.equal(idle.state, start);
  const replay = applyFeedResponse(start, { events: [event(40), event(41)], latest_id: 41 });
  assert.equal(replay.state, start);
  assert.deepEqual(replay.announce, []);
});

test("duplicate ids inside one response count once", () => {
  const step = applyFeedResponse(initialFeedState(10, null), { events: [event(11), event(11)], latest_id: 11 });
  assert.equal(unseenCount(step.state), 1);
  assert.equal(step.announce.length, 1);
});

test("a reload counts old alerts as unseen but announces only the ones never announced", () => {
  const state = initialFeedState(10, 12);
  assert.equal(state.newest, 10);
  const step = applyFeedResponse(state, { events: [event(11), event(12), event(13)], latest_id: 13 });
  assert.equal(unseenCount(step.state), 3);
  assert.deepEqual(ids(step.announce), [13]);
  assert.equal(step.state.toasted, 13);
});

test("a toasted cursor below the seen cursor cannot announce what was seen", () => {
  assert.equal(initialFeedState(20, 5).toasted, 20);
});

test("marking seen clears the badge and keeps the cursor moving forward", () => {
  const received = applyFeedResponse(initialFeedState(10, null), {
    events: [event(11), event(12)],
    latest_id: 12,
  }).state;
  const seen = markAllSeen(received);
  assert.equal(seen.seen, 12);
  assert.equal(unseenCount(seen), 0);
  assert.equal(markAllSeen(seen), seen);
  const later = applyFeedResponse(seen, { events: [event(13)], latest_id: 13 });
  assert.equal(unseenCount(later.state), 1);
});

test("marking seen before the feed is anchored changes nothing", () => {
  const state = initialFeedState(null, null);
  assert.equal(markAllSeen(state), state);
});

test("another tab acknowledging further clears alerts here, and a lower cursor is ignored", () => {
  const received = applyFeedResponse(initialFeedState(10, null), {
    events: [event(11), event(12), event(13)],
    latest_id: 13,
  }).state;
  const adopted = adoptSeen(received, 12);
  assert.equal(adopted.seen, 12);
  assert.equal(unseenCount(adopted), 1);
  assert.equal(adoptSeen(received, 5), received);
  assert.equal(adoptSeen(received, null), received);
  assert.equal(adoptSeen(initialFeedState(null, null), 9).seen, null);
});

test("ids that go backwards re-anchor instead of silencing the feed", () => {
  const state = initialFeedState(100, 100);
  const step = applyFeedResponse(state, { events: [], latest_id: 5 });
  assert.equal(step.state.seen, 5);
  assert.equal(step.state.newest, 5);
  assert.equal(step.state.toasted, 5);
  assert.deepEqual(step.announce, []);
  const next = applyFeedResponse(step.state, { events: [event(6)], latest_id: 6 });
  assert.deepEqual(ids(next.announce), [6]);
});

test("a response with no usable id at all changes nothing", () => {
  const state = initialFeedState(10, null);
  assert.equal(applyFeedResponse(state, { events: [], latest_id: Number.NaN }).state, state);
  assert.equal(applyFeedResponse(state, { events: null }).state, state);
  assert.equal(applyFeedResponse(initialFeedState(null, null), { events: [], latest_id: "x" }).state.seen, null);
});

test("a missing latest id does not stall events that are usable", () => {
  const later = applyFeedResponse(initialFeedState(10, null), { events: [event(11)], latest_id: Number.NaN });
  assert.equal(later.state.newest, 11);
  assert.equal(unseenCount(later.state), 1);
  const first = applyFeedResponse(initialFeedState(null, null), { events: [event(40), event(41)] });
  assert.equal(first.state.seen, 41);
  assert.deepEqual(first.announce, []);
});

test("baseline events move the cursor but are never news", () => {
  const baseline = event(11, { kind: "new", payload: { handle: "x", name: "X", baseline: true } });
  const step = applyFeedResponse(initialFeedState(10, null), { events: [baseline], latest_id: 11 });
  assert.equal(step.state.newest, 11);
  assert.equal(unseenCount(step.state), 0);
  assert.equal(step.state.arrivals, 0);
  assert.deepEqual(step.announce, []);
});

test("the unseen list is bounded", () => {
  const events = Array.from({ length: 700 }, (_, index) => event(index + 11));
  const step = applyFeedResponse(initialFeedState(10, null), { events, latest_id: 710 });
  assert.equal(unseenCount(step.state), 500);
  assert.equal(step.state.unseenIds.at(-1), 710);
});

test("the platform label matches how the platform writes its name", () => {
  assert.equal(platformLabel("hackerone"), "HackerOne");
  assert.equal(platformLabel(" HackenProof "), "HackenProof");
  assert.equal(platformLabel("bugcrowd"), "Bugcrowd");
  assert.equal(platformLabel(""), "unknown platform");
  assert.equal(platformLabel(null), "unknown platform");
});

test("event kinds accept both the feed names and the recorded ones", () => {
  assert.equal(feedKind("assets"), "assets");
  assert.equal(feedKind("scope_changed"), "assets");
  assert.equal(feedKind("new"), "new");
  assert.equal(feedKind("first_seen"), "new");
  assert.equal(feedKind("reopened"), "reopened");
  assert.equal(feedKind("launched"), "launched");
  assert.equal(feedKind("policy_changed"), "other");
  assert.equal(feedKind(undefined), "other");
});

test("an event with no summary reads as a count, a program and a platform", () => {
  const bare = (overrides) => event(1, { summary: "", ...overrides });
  assert.equal(feedToastTitle(bare({ payload: { added_count: 3 } })), "3 new assets in Lachain (HackenProof)");
  assert.equal(feedToastTitle(bare({ payload: { added_count: 1 } })), "1 new asset in Lachain (HackenProof)");
  assert.equal(
    feedToastTitle(bare({ payload: { added_count: 3, readded_count: 1 } })),
    "4 new assets in Lachain (HackenProof)",
  );
  assert.equal(
    feedToastTitle(bare({ payload: { count: 12, assets: [{ identifier: "a" }] } })),
    "12 new assets in Lachain (HackenProof)",
  );
  assert.equal(
    feedToastTitle(
      bare({
        platform: "hackerone",
        program_name: "Acme",
        payload: { assets: [{ identifier: "a" }, { identifier: "b" }] },
      }),
    ),
    "2 new assets in Acme (HackerOne)",
  );
});

test("the count falls back to the summary when the payload has none", () => {
  assert.equal(eventAssetCount(event(1, { payload: null, summary: "5 new assets" })), 5);
  assert.equal(eventAssetCount(event(1, { payload: null, summary: "Scope: 2 added, 1 removed" })), 2);
  assert.equal(eventAssetCount(event(1, { payload: null, summary: "Scope changed" })), null);
  assert.equal(feedToastTitle(event(1, { payload: null, summary: "" })), "New assets in Lachain (HackenProof)");
});

test("the server summary is the toast title exactly as written", () => {
  assert.equal(
    feedToastTitle(event(1, { summary: "3 new assets in Lachain (HackenProof)" })),
    "3 new assets in Lachain (HackenProof)",
  );
  assert.equal(
    feedToastTitle(
      event(2, { kind: "new", summary: "New program: Acme (HackerOne)", program_name: "Acme", platform: "hackerone" }),
    ),
    "New program: Acme (HackerOne)",
  );
  assert.equal(
    feedToastTitle(
      event(3, { kind: "reopened", summary: "Acme reopened (HackerOne)", program_name: "Acme", platform: "hackerone" }),
    ),
    "Acme reopened (HackerOne)",
  );
  assert.equal(feedToastTitle(event(4, { summary: "  padded title  " })), "padded title");
  assert.equal(feedToastTitle(event(5, { summary: "Lachain: scope changed" })), "Lachain: scope changed");
});

test("program announcements read plainly for each kind", () => {
  const base = { platform: "hackerone", program_name: "Acme", program_handle: "acme", summary: "" };
  assert.equal(feedToastTitle(event(1, { ...base, kind: "new", payload: null })), "New program: Acme (HackerOne)");
  assert.equal(
    feedToastTitle(event(1, { ...base, kind: "first_seen", payload: null })),
    "New program: Acme (HackerOne)",
  );
  assert.equal(
    feedToastTitle(event(1, { ...base, kind: "reopened", payload: null })),
    "Acme (HackerOne) reopened submissions",
  );
  assert.equal(
    feedToastTitle(event(1, { ...base, kind: "launched", payload: null })),
    "Acme (HackerOne) started accepting submissions",
  );
});

test("an unknown kind keeps the server summary, and a missing name falls back to the handle", () => {
  const base = { platform: "hackerone", program_name: "Acme", kind: "bounty_changed", payload: null };
  assert.equal(feedToastTitle(event(1, { ...base, summary: "Bounty table changed" })), "Bounty table changed");
  assert.equal(feedToastTitle(event(1, { ...base, summary: "" })), "Update in Acme (HackerOne)");
  assert.equal(
    feedToastTitle(
      event(1, {
        kind: "new",
        program_name: "",
        program_handle: "acme-handle",
        platform: "hackerone",
        summary: "",
        payload: null,
      }),
    ),
    "New program: acme-handle (HackerOne)",
  );
  assert.equal(
    feedToastTitle(
      event(1, {
        kind: "new",
        program_name: "",
        program_handle: "",
        platform: "hackerone",
        summary: "",
        payload: null,
      }),
    ),
    "New program: a program (HackerOne)",
  );
});

test("identifiers come from the trimmed asset list or from added and re-added", () => {
  assert.deepEqual(
    eventIdentifiers(
      event(1, { payload: { assets: [{ identifier: "a.example.com" }, "b.example.com", { nope: 1 }, null] } }),
    ),
    ["a.example.com", "b.example.com"],
  );
  assert.deepEqual(
    eventIdentifiers(
      event(1, { payload: { added: [{ identifier: "a" }], readded: [{ identifier: "b" }, { identifier: "a" }] } }),
    ),
    ["a", "b"],
  );
  assert.deepEqual(eventIdentifiers(event(1, { payload: null })), []);
  assert.deepEqual(eventIdentifiers(event(1, { payload: { added: "not a list" } })), []);
});

test("the description shows at most three identifiers and counts the rest", () => {
  const five = ["a", "b", "c", "d", "e"].map((name) => ({ identifier: `${name}.example.com` }));
  assert.equal(
    feedToastDescription(event(1, { payload: { assets: five } })),
    "a.example.com, b.example.com, c.example.com and 2 more",
  );
  assert.equal(
    feedToastDescription(event(1, { payload: { count: 12, assets: five } })),
    "a.example.com, b.example.com, c.example.com and 9 more",
  );
  assert.equal(
    feedToastDescription(
      event(1, { payload: { added: [{ identifier: "a.example.com" }, { identifier: "b.example.com" }] } }),
    ),
    "a.example.com, b.example.com",
  );
});

test("a long identifier is clipped and a payload without assets has no description", () => {
  const long = `${"h".repeat(60)}.example.com`;
  const description = feedToastDescription(event(1, { payload: { assets: [{ identifier: long }] } }));
  assert.equal(description.length, 48);
  assert.ok(description.endsWith("..."));
  assert.equal(feedToastDescription(event(1, { kind: "reopened", payload: { from: "paused" } })), undefined);
  assert.equal(feedToastDescription(event(1, { payload: null })), undefined);
});

test("up to three alerts get their own toast with a route to the program", () => {
  const plan = planFeedToasts([event(1), event(2, { program_id: 9 })]);
  assert.equal(plan.toasts.length, 2);
  assert.equal(plan.more, null);
  assert.equal(plan.toasts[0].href, "/function/programs/detail?id=7");
  assert.equal(plan.toasts[1].href, "/function/programs/detail?id=9");
  assert.equal(plan.toasts[0].key, "program-feed-1");
  assert.equal(plan.toasts[0].description, "api.lachain.network");
  assert.equal(programDetailHref(7), "/function/programs/detail?id=7");
});

test("more than three alerts keep the newest three and fold the rest into one count", () => {
  const events = Array.from({ length: 7 }, (_, index) => event(index + 1));
  const plan = planFeedToasts(events);
  assert.deepEqual(
    plan.toasts.map((toast) => toast.key),
    ["program-feed-5", "program-feed-6", "program-feed-7"],
  );
  assert.equal(plan.more.title, "and 4 more program alerts");
  assert.equal(plan.more.href, "/function/programs");
  assert.equal(planFeedToasts(events.slice(0, 4)).more.title, "and 1 more program alert");
  assert.deepEqual(planFeedToasts([]), { toasts: [], more: null });
});

test("an alert without a usable program id routes to the list", () => {
  const plan = planFeedToasts([event(1, { program_id: 0 })]);
  assert.equal(plan.toasts[0].href, "/function/programs");
});

test("program news counts as seen on the programs list and the hunt board only", () => {
  assert.equal(isFeedSurface("/function/programs"), true);
  assert.equal(isFeedSurface("/function/programs/"), true);
  assert.equal(isFeedSurface("/function/hunt-board"), true);
  assert.equal(isFeedSurface("/function/hunt-board/"), true);
  assert.equal(isFeedSurface("/function/programs/detail"), false);
  assert.equal(isFeedSurface("/function/tasks"), false);
  assert.equal(isFeedSurface("/"), false);
});

function fakeEnv({ visible = true, storage = {} } = {}) {
  const data = new Map(Object.entries(storage));
  const timers = new Map();
  const visibility = new Set();
  const storageListeners = new Set();
  const queue = [];
  let timerId = 0;
  const env = {
    visible,
    after: [],
    limits: [],
    delays: [],
    announced: [],
    // Neutral jitter (+/-20% -> x1.0) so backoff delays are exact, per poller.test.mjs.
    random: () => 0.5,
    fetchFeed: async (after, limit) => {
      env.after.push(after);
      env.limits.push(limit);
      if (queue.length === 0) return { events: [], latest_id: 0 };
      const next = queue.shift();
      if (next instanceof Error) throw next;
      return next;
    },
    read: (key) => (data.has(key) ? data.get(key) : null),
    write: (key, value) => {
      data.set(key, value);
    },
    announce: (plan) => {
      env.announced.push(plan);
    },
    isVisible: () => env.visible,
    setTimer: (run, ms) => {
      timerId += 1;
      env.delays.push(ms);
      timers.set(timerId, run);
      return timerId;
    },
    clearTimer: (handle) => {
      timers.delete(handle);
    },
    onVisibilityChange: (run) => {
      visibility.add(run);
      return () => visibility.delete(run);
    },
    onStorage: (run) => {
      storageListeners.add(run);
      return () => storageListeners.delete(run);
    },
    respond: (...responses) => queue.push(...responses),
    timers,
    // One-shot timeout semantics, as in poller.test.mjs: firing consumes the timer, and the
    // poller chains the next one only after the run settles.
    tick: () => {
      for (const [id, run] of [...timers.entries()]) {
        timers.delete(id);
        run();
      }
    },
    setVisible: (value) => {
      env.visible = value;
      for (const run of [...visibility]) run();
    },
    storageEvent: (key) => {
      for (const run of [...storageListeners]) run(key);
    },
    stored: (key) => data.get(key),
    store: (key, value) => data.set(key, value),
    listenerCounts: () => ({ visibility: visibility.size, storage: storageListeners.size }),
  };
  return env;
}

test("one interval serves every subscriber and stops with the last one", async () => {
  const env = fakeEnv();
  env.respond({ events: [], latest_id: 5 });
  const store = createProgramFeedStore(env);
  const offs = [store.subscribe(() => undefined), store.subscribe(() => undefined), store.subscribe(() => undefined)];
  await flush();
  assert.equal(env.timers.size, 1);
  assert.deepEqual(env.after, [0]);
  offs[0]();
  offs[1]();
  assert.equal(env.timers.size, 1);
  offs[2]();
  assert.equal(env.timers.size, 0);
  assert.deepEqual(env.listenerCounts(), { visibility: 0, storage: 0 });

  env.respond({ events: [], latest_id: 5 });
  const again = store.subscribe(() => undefined);
  await flush();
  assert.equal(env.timers.size, 1);
  again();
});

test("the first ever load asks from zero, stores the latest id and shows nothing", async () => {
  const env = fakeEnv();
  env.respond({ events: [event(40), event(41)], latest_id: 41 });
  const store = createProgramFeedStore(env);
  const notified = [];
  const off = store.subscribe(() => notified.push(store.getUnseen()));
  await flush();
  assert.deepEqual(env.after, [0]);
  assert.equal(env.stored(FEED_SEEN_KEY), "41");
  assert.equal(env.stored(FEED_TOASTED_KEY), "41");
  assert.deepEqual(env.announced, []);
  assert.equal(store.getUnseen(), 0);
  assert.deepEqual(notified, []);
  off();
});

test("later polls pass the newest id, announce arrivals and count them until they are seen", async () => {
  const env = fakeEnv({ storage: { [FEED_SEEN_KEY]: "41" } });
  env.respond({ events: [event(42)], latest_id: 42 });
  const store = createProgramFeedStore(env);
  const notified = [];
  const off = store.subscribe(() => notified.push(store.getUnseen()));
  await flush();
  assert.deepEqual(env.after, [41]);
  assert.equal(env.announced.length, 1);
  assert.equal(env.announced[0].toasts[0].title, "1 new asset in Lachain (HackenProof)");
  assert.equal(store.getUnseen(), 1);

  env.respond({ events: [event(43), event(44)], latest_id: 44 });
  env.tick();
  await flush();
  assert.deepEqual(env.after, [41, 42]);
  assert.equal(store.getUnseen(), 3);
  assert.equal(store.getArrivals(), 2);
  assert.deepEqual(notified, [1, 3]);

  store.markSeen();
  assert.equal(store.getUnseen(), 0);
  assert.equal(env.stored(FEED_SEEN_KEY), "44");
  assert.deepEqual(notified, [1, 3, 0]);
  store.markSeen();
  assert.deepEqual(notified, [1, 3, 0]);
  off();
});

function page(from, count) {
  return Array.from({ length: count }, (_, index) => event(from + index));
}

test("a backlog drains page by page inside one poll and shows one set of toasts", async () => {
  const env = fakeEnv({ storage: { [FEED_SEEN_KEY]: "10" } });
  assert.equal(FEED_PAGE, 100);
  env.respond({ events: page(11, FEED_PAGE), latest_id: 140 }, { events: page(11 + FEED_PAGE, 30), latest_id: 140 });
  const store = createProgramFeedStore(env);
  const off = store.subscribe(() => undefined);
  await flush();
  assert.deepEqual(env.after, [10, 110], "the second request continues from the last id of the first page");
  assert.deepEqual(env.limits, [FEED_PAGE, FEED_PAGE]);
  assert.equal(env.announced.length, 1, "one poll, one set of toasts");
  assert.deepEqual(
    env.announced[0].toasts.map((toast) => toast.key),
    ["program-feed-138", "program-feed-139", "program-feed-140"],
  );
  assert.equal(env.announced[0].more.title, "and 127 more program alerts");
  assert.equal(store.getUnseen(), 130);
  off();
});

test("a drain stops after the page cap and the next tick carries on", async () => {
  const env = fakeEnv({ storage: { [FEED_SEEN_KEY]: "0" } });
  for (let index = 0; index < FEED_MAX_PAGES + 1; index++) {
    env.respond({ events: page(1 + index * FEED_PAGE, FEED_PAGE), latest_id: 5000 });
  }
  const store = createProgramFeedStore(env);
  const off = store.subscribe(() => undefined);
  await flush();
  assert.equal(env.after.length, FEED_MAX_PAGES);
  assert.equal(env.announced.length, 1);
  env.tick();
  await flush();
  assert.equal(env.after[FEED_MAX_PAGES], FEED_MAX_PAGES * FEED_PAGE, "the next tick picks up where the drain stopped");
  assert.equal(env.after.length, FEED_MAX_PAGES + 2, "and the full page it finds is followed by one more request");
  off();
});

test("a full page that makes no progress never loops", async () => {
  const env = fakeEnv({ storage: { [FEED_SEEN_KEY]: "500" } });
  env.respond({ events: page(1, FEED_PAGE), latest_id: 500 });
  const store = createProgramFeedStore(env);
  const off = store.subscribe(() => undefined);
  await flush();
  assert.equal(env.after.length, 1);
  assert.equal(env.announced.length, 0);
  off();
});

test("a failure part way through a drain still announces what arrived", async () => {
  const env = fakeEnv({ storage: { [FEED_SEEN_KEY]: "10" } });
  env.respond({ events: page(11, FEED_PAGE), latest_id: 300 }, new Error("network down"));
  const store = createProgramFeedStore(env);
  const off = store.subscribe(() => undefined);
  await flush();
  assert.equal(env.after.length, 2);
  assert.equal(env.announced.length, 1);
  assert.equal(env.announced[0].more.title, "and 97 more program alerts");
  assert.equal(store.getUnseen(), FEED_PAGE);

  env.respond({ events: page(111, 5), latest_id: 115 });
  env.tick();
  await flush();
  assert.deepEqual(env.after.slice(2), [110], "the retry continues from the last event received");
  assert.equal(store.getUnseen(), FEED_PAGE + 5);
  off();
});

test("a toast that throws does not stop the feed", async () => {
  const env = fakeEnv({ storage: { [FEED_SEEN_KEY]: "10" } });
  env.announce = () => {
    throw new Error("toaster unavailable");
  };
  env.respond({ events: [event(11)], latest_id: 11 });
  const store = createProgramFeedStore(env);
  const off = store.subscribe(() => undefined);
  await flush();
  assert.equal(store.getUnseen(), 1);
  env.respond({ events: [event(12)], latest_id: 12 });
  env.tick();
  await flush();
  assert.equal(store.getUnseen(), 2);
  off();
});

test("an empty feed at first load still sees the events that arrive later", async () => {
  const env = fakeEnv();
  env.respond({ events: [], latest_id: 0 });
  const store = createProgramFeedStore(env);
  const off = store.subscribe(() => undefined);
  await flush();
  assert.equal(env.stored(FEED_SEEN_KEY), "0");

  env.respond({ events: [event(5)], latest_id: 5 });
  env.tick();
  await flush();
  assert.deepEqual(env.after, [0, 1]);
  assert.equal(store.getUnseen(), 1);
  assert.equal(env.announced.length, 1);
  off();
});

test("a busy poll shows three toasts and one count for the rest", async () => {
  const env = fakeEnv({ storage: { [FEED_SEEN_KEY]: "10" } });
  env.respond({ events: Array.from({ length: 7 }, (_, index) => event(index + 11)), latest_id: 17 });
  const store = createProgramFeedStore(env);
  const off = store.subscribe(() => undefined);
  await flush();
  const plan = env.announced[0];
  assert.equal(plan.toasts.length, 3);
  assert.equal(plan.more.title, "and 4 more program alerts");
  assert.equal(store.getUnseen(), 7);
  off();
});

test("a reload counts old alerts again but does not announce them twice", async () => {
  const env = fakeEnv({ storage: { [FEED_SEEN_KEY]: "10", [FEED_TOASTED_KEY]: "12" } });
  env.respond({ events: [event(11), event(12), event(13)], latest_id: 13 });
  const store = createProgramFeedStore(env);
  const off = store.subscribe(() => undefined);
  await flush();
  assert.deepEqual(env.after, [10]);
  assert.equal(store.getUnseen(), 3);
  assert.equal(env.announced.length, 1);
  assert.deepEqual(
    env.announced[0].toasts.map((toast) => toast.key),
    ["program-feed-13"],
  );
  assert.equal(env.stored(FEED_TOASTED_KEY), "13");
  assert.equal(env.stored(FEED_SEEN_KEY), "10");
  off();
});

test("polling waits while the tab is hidden and resumes with an immediate poll", async () => {
  const env = fakeEnv({ visible: false, storage: { [FEED_SEEN_KEY]: "10" } });
  const store = createProgramFeedStore(env);
  const off = store.subscribe(() => undefined);
  await flush();
  assert.deepEqual(env.after, []);
  assert.equal(env.timers.size, 0);

  env.respond({ events: [], latest_id: 10 });
  env.setVisible(true);
  await flush();
  assert.deepEqual(env.after, [10]);
  assert.equal(env.timers.size, 1);

  env.setVisible(false);
  assert.equal(env.timers.size, 0);
  env.setVisible(true);
  await flush();
  assert.deepEqual(env.after, [10, 10]);
  assert.equal(env.timers.size, 1);
  off();
});

test("a visibility event while the tab is already visible never starts a second interval", async () => {
  const env = fakeEnv({ storage: { [FEED_SEEN_KEY]: "10" } });
  const store = createProgramFeedStore(env);
  const off = store.subscribe(() => undefined);
  await flush();
  env.setVisible(true);
  env.setVisible(true);
  await flush();
  assert.equal(env.timers.size, 1);
  off();
  assert.equal(env.timers.size, 0);
});

test("a tick that lands after the tab hid does not poll", async () => {
  const env = fakeEnv({ storage: { [FEED_SEEN_KEY]: "10" } });
  const store = createProgramFeedStore(env);
  const off = store.subscribe(() => undefined);
  await flush();
  assert.deepEqual(env.after, [10]);
  env.visible = false;
  env.tick();
  await flush();
  assert.deepEqual(env.after, [10]);
  off();
});

test("a failed request keeps the last state and the next tick retries from the same cursor", async () => {
  const env = fakeEnv({ storage: { [FEED_SEEN_KEY]: "5" } });
  env.respond(new Error("network down"));
  const store = createProgramFeedStore(env);
  const off = store.subscribe(() => undefined);
  await flush();
  assert.equal(store.getUnseen(), 0);
  assert.deepEqual(env.announced, []);

  env.respond({ events: [event(6)], latest_id: 6 });
  env.tick();
  await flush();
  assert.deepEqual(env.after, [5, 5]);
  assert.equal(store.getUnseen(), 1);
  off();
});

test("a failed poll backs off exponentially through the shared poller and success resets the cadence", async () => {
  const env = fakeEnv({ storage: { [FEED_SEEN_KEY]: "5" } });
  env.respond(new Error("network down"), new Error("still down"), { events: [event(6)], latest_id: 6 });
  const store = createProgramFeedStore(env);
  const off = store.subscribe(() => undefined);
  await flush();
  assert.deepEqual(env.after, [5]);
  assert.equal(store.getUnseen(), 0);
  assert.deepEqual(env.announced, []);
  assert.equal(env.delays.at(-1), FEED_POLL_MS * 2, "first failure doubles the 15s cadence");

  env.tick();
  await flush();
  assert.deepEqual(env.after, [5, 5], "the retry asks from the same anchored cursor");
  assert.equal(env.delays.at(-1), FEED_POLL_MS * 4, "second consecutive failure doubles again (60s cap)");

  env.tick();
  await flush();
  assert.deepEqual(env.after, [5, 5, 5]);
  assert.equal(store.getUnseen(), 1);
  assert.equal(env.announced.length, 1);
  assert.equal(env.delays.at(-1), FEED_POLL_MS, "success resets the backoff to the plain cadence");
  off();
});

test("backoff pauses while the tab is hidden and becoming visible polls at once", async () => {
  const env = fakeEnv({ storage: { [FEED_SEEN_KEY]: "5" } });
  env.respond(new Error("network down"));
  const store = createProgramFeedStore(env);
  const off = store.subscribe(() => undefined);
  await flush();
  assert.deepEqual(env.after, [5]);
  assert.equal(env.delays.at(-1), FEED_POLL_MS * 2, "the failed poll scheduled a backed-off retry");
  assert.equal(env.timers.size, 1);

  env.setVisible(false);
  assert.equal(env.timers.size, 0, "hiding clears the pending retry");
  env.tick();
  await flush();
  assert.deepEqual(env.after, [5], "nothing polls while hidden, backoff or not");

  env.respond({ events: [event(6)], latest_id: 6 });
  env.setVisible(true);
  await flush();
  assert.deepEqual(env.after, [5, 5], "becoming visible polls immediately instead of waiting out the backoff");
  assert.equal(store.getUnseen(), 1);
  assert.equal(env.announced.length, 1);
  assert.equal(env.delays.at(-1), FEED_POLL_MS, "the successful visible poll resets the cadence");
  assert.equal(env.timers.size, 1);
  off();
});

test("a poll superseded by hiding drops its page instead of committing or announcing it", async () => {
  const env = fakeEnv({ storage: { [FEED_SEEN_KEY]: "10" } });
  const originalFetch = env.fetchFeed;
  let release = () => undefined;
  env.fetchFeed = (after) => {
    env.after.push(after);
    return new Promise((resolve) => {
      release = () => resolve({ events: [event(11)], latest_id: 11 });
    });
  };
  const store = createProgramFeedStore(env);
  const off = store.subscribe(() => undefined);
  assert.deepEqual(env.after, [10]);

  env.setVisible(false);
  release();
  await flush();
  assert.equal(store.getUnseen(), 0, "the superseded page never reaches the badge");
  assert.deepEqual(env.announced, [], "the superseded page never announces");
  assert.equal(env.stored(FEED_TOASTED_KEY), undefined, "the superseded page never moves the cursors");

  env.fetchFeed = originalFetch;
  env.respond({ events: [event(11)], latest_id: 11 });
  env.setVisible(true);
  await flush();
  assert.deepEqual(env.after, [10, 10], "the next visible poll refetches from the same cursor");
  assert.equal(store.getUnseen(), 1);
  assert.equal(env.announced.length, 1);
  off();
});

test("malformed responses are swallowed without losing state", async () => {
  const env = fakeEnv({ storage: { [FEED_SEEN_KEY]: "5" } });
  env.respond(null, { latest_id: "nope" }, { events: "nope", latest_id: 5 });
  const store = createProgramFeedStore(env);
  const off = store.subscribe(() => undefined);
  await flush();
  env.tick();
  await flush();
  env.tick();
  await flush();
  assert.deepEqual(env.after, [5, 5, 5]);
  assert.equal(store.getUnseen(), 0);
  off();
});

test("a slow request is never overlapped by the next tick", async () => {
  const env = fakeEnv({ storage: { [FEED_SEEN_KEY]: "5" } });
  let release = () => undefined;
  env.fetchFeed = (after) => {
    env.after.push(after);
    return new Promise((resolve) => {
      release = () => resolve({ events: [], latest_id: 5 });
    });
  };
  const store = createProgramFeedStore(env);
  const off = store.subscribe(() => undefined);
  env.tick();
  env.tick();
  assert.deepEqual(env.after, [5]);
  release();
  await flush();
  env.tick();
  assert.deepEqual(env.after, [5, 5]);
  off();
});

test("another tab acknowledging alerts clears them here", async () => {
  const env = fakeEnv({ storage: { [FEED_SEEN_KEY]: "10" } });
  env.respond({ events: [event(11), event(12)], latest_id: 12 });
  const store = createProgramFeedStore(env);
  const off = store.subscribe(() => undefined);
  await flush();
  assert.equal(store.getUnseen(), 2);
  env.storageEvent("unrelated.key");
  assert.equal(store.getUnseen(), 2);
  env.store(FEED_SEEN_KEY, "12");
  env.storageEvent(FEED_SEEN_KEY);
  assert.equal(store.getUnseen(), 0);
  off();
});

test("marking seen with no subscribers and no feed yet is harmless", () => {
  const env = fakeEnv();
  const store = createProgramFeedStore(env);
  assert.doesNotThrow(() => store.markSeen());
  assert.equal(store.getUnseen(), 0);
  assert.equal(env.stored(FEED_SEEN_KEY), undefined);
});
