import { createPoller, pollDelay } from "./poller.ts";
import assert from "node:assert/strict";
import test from "node:test";

const flush = () => new Promise((resolve) => setImmediate(resolve));

function deferred() {
  let resolve;
  let reject;
  const promise = new Promise((res, rej) => {
    resolve = res;
    reject = rej;
  });
  return { promise, resolve, reject };
}

// setTimeout-shaped fake: records every scheduled delay, fires on demand.
function fakeEnv({ visible = true, random = () => 0.5 } = {}) {
  const timers = new Map();
  const visibility = new Set();
  let timerId = 0;
  const env = {
    visible,
    delays: [],
    setTimer: (run, ms) => {
      timerId += 1;
      env.delays.push(ms);
      timers.set(timerId, run);
      return timerId;
    },
    clearTimer: (handle) => timers.delete(handle),
    isVisible: () => env.visible,
    onVisibilityChange: (run) => {
      visibility.add(run);
      return () => visibility.delete(run);
    },
    random,
    timers,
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
    listenerCount: () => visibility.size,
  };
  return env;
}

test("pollDelay is the interval at rest, doubles per failure, and caps at the max backoff", () => {
  assert.equal(
    pollDelay(1000, 0, 60_000, () => 0.5),
    1000,
  );
  assert.equal(
    pollDelay(1000, 1, 60_000, () => 0.5),
    2000,
  );
  assert.equal(
    pollDelay(1000, 2, 60_000, () => 0.5),
    4000,
  );
  assert.equal(
    pollDelay(1000, 10, 60_000, () => 0.5),
    60_000,
  );
  assert.equal(
    pollDelay(5000, 99, 30_000, () => 0.5),
    30_000,
  );
});

test("pollDelay jitters within +/-20% of the nominal delay", () => {
  assert.equal(
    pollDelay(1000, 0, 60_000, () => 0),
    800,
  );
  const high = pollDelay(1000, 0, 60_000, () => 0.999);
  assert.ok(high > 1190 && high <= 1200, `expected ~1199, got ${high}`);
  const capped = pollDelay(1000, 10, 60_000, () => 0);
  assert.equal(capped, 48_000, "jitter applies after the cap, so a capped delay can sit below the max");
});

test("start polls immediately, then chains the next run only after the previous one settles", async () => {
  const env = fakeEnv();
  const gate = deferred();
  let calls = 0;
  const poller = createPoller(
    env,
    async () => {
      calls += 1;
      if (calls === 1) await gate.promise;
    },
    { intervalMs: 1000 },
  );
  poller.start();
  await flush();
  assert.equal(calls, 1, "immediate first poll");
  assert.equal(env.timers.size, 0, "no timer is pending while a run is in flight (no overlap possible)");
  env.tick();
  await flush();
  assert.equal(calls, 1, "nothing to fire while the first run is still out");
  gate.resolve();
  await flush();
  assert.equal(env.timers.size, 1, "the next run is scheduled only after settle");
  env.tick();
  await flush();
  assert.equal(calls, 2, "second poll runs from the chained timer");
  poller.stop();
});

test("a failure backs off, reports through onError, and success resets the backoff", async () => {
  const env = fakeEnv();
  const errors = [];
  let calls = 0;
  const poller = createPoller(
    env,
    async () => {
      calls += 1;
      if (calls <= 2) throw new Error(`boom ${calls}`);
    },
    { intervalMs: 1000, onError: (error, failures) => errors.push([error.message, failures]) },
  );
  poller.start();
  await flush();
  assert.deepEqual(errors, [["boom 1", 1]]);
  assert.equal(env.delays.at(-1), 2000, "first failure doubles the delay");
  env.tick();
  await flush();
  assert.deepEqual(errors, [
    ["boom 1", 1],
    ["boom 2", 2],
  ]);
  assert.equal(env.delays.at(-1), 4000, "second consecutive failure doubles again");
  env.tick();
  await flush();
  assert.equal(calls, 3);
  assert.equal(env.delays.at(-1), 1000, "success resets to the plain interval");
  assert.equal(poller.failures, 0);
  poller.stop();
});

test("stop aborts the in-flight run, clears the timer, and detaches visibility", async () => {
  const env = fakeEnv();
  const gate = deferred();
  let seenSignal = null;
  let calls = 0;
  const poller = createPoller(
    env,
    async (signal) => {
      calls += 1;
      seenSignal = signal;
      await gate.promise;
    },
    { intervalMs: 1000 },
  );
  poller.start();
  await flush();
  assert.equal(seenSignal.aborted, false);
  poller.stop();
  assert.equal(seenSignal.aborted, true, "stop aborts the in-flight task");
  gate.resolve();
  await flush();
  assert.equal(env.timers.size, 0, "a run settling after stop schedules nothing");
  assert.equal(env.listenerCount(), 0, "visibility subscription is detached");
  env.tick();
  await flush();
  assert.equal(calls, 1, "no poll runs after stop");
});

test("stop then start: a stale run settling late cannot schedule over the new run", async () => {
  const env = fakeEnv();
  const gates = [deferred(), deferred()];
  let calls = 0;
  const poller = createPoller(
    env,
    async () => {
      const gate = gates[calls];
      calls += 1;
      await gate.promise;
    },
    { intervalMs: 1000 },
  );
  poller.start();
  await flush();
  poller.stop();
  poller.start();
  await flush();
  assert.equal(calls, 2, "restart polls immediately again");
  gates[0].resolve();
  await flush();
  assert.equal(env.timers.size, 0, "the stale first run must not schedule a timer");
  gates[1].resolve();
  await flush();
  assert.equal(env.timers.size, 1, "only the current run schedules the next poll");
  poller.stop();
  poller.stop();
  assert.equal(env.timers.size, 0, "double stop is harmless");
});

test("hidden tab pauses polling and aborts in-flight work; becoming visible polls at once", async () => {
  const env = fakeEnv({ visible: false });
  let calls = 0;
  let seenSignal = null;
  const gate = deferred();
  const poller = createPoller(
    env,
    async (signal) => {
      calls += 1;
      seenSignal = signal;
      if (calls === 2) await gate.promise;
    },
    { intervalMs: 1000 },
  );
  poller.start();
  await flush();
  assert.equal(calls, 0, "no poll while hidden");
  env.setVisible(true);
  await flush();
  assert.equal(calls, 1, "visible again polls immediately");
  assert.equal(env.timers.size, 1);
  env.tick();
  await flush();
  assert.equal(calls, 2, "chained timer fires the second poll");
  env.setVisible(false);
  assert.equal(seenSignal.aborted, true, "hiding aborts the in-flight run");
  gate.resolve();
  await flush();
  assert.equal(env.timers.size, 0, "no timer is scheduled while hidden");
  env.setVisible(true);
  await flush();
  assert.equal(calls, 3, "returning to visible polls again");
  poller.stop();
});

test("immediate:false waits for the first timer instead of polling on start", async () => {
  const env = fakeEnv();
  let calls = 0;
  const poller = createPoller(
    env,
    async () => {
      calls += 1;
    },
    { intervalMs: 1000, immediate: false },
  );
  poller.start();
  await flush();
  assert.equal(calls, 0);
  assert.equal(env.timers.size, 1);
  env.tick();
  await flush();
  assert.equal(calls, 1);
  poller.stop();
});

test("pollNow runs an idle poller on demand and is a no-op while a run is in flight", async () => {
  const env = fakeEnv();
  const gate = deferred();
  let calls = 0;
  const poller = createPoller(
    env,
    async () => {
      calls += 1;
      if (calls === 1) await gate.promise;
    },
    { intervalMs: 1000 },
  );
  poller.start();
  await flush();
  const busy = poller.pollNow();
  assert.equal(calls, 1, "pollNow does not overlap an in-flight run");
  gate.resolve();
  await busy;
  await flush();
  const done = poller.pollNow();
  await flush();
  assert.equal(calls, 2, "pollNow runs when idle");
  await done;
  poller.stop();
});

test("an abort rejection from stop is not counted as a failure", async () => {
  const env = fakeEnv();
  const errors = [];
  const poller = createPoller(
    env,
    (signal) =>
      new Promise((_resolve, reject) => {
        signal.addEventListener("abort", () => reject(new Error("AbortError")), { once: true });
      }),
    { intervalMs: 1000, onError: (_error, failures) => errors.push(failures) },
  );
  poller.start();
  await flush();
  poller.stop();
  await flush();
  assert.deepEqual(errors, [], "cancellation is not a failure");
  assert.equal(poller.failures, 0);
});
