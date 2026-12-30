import {
  effectiveTakeoverState,
  isLeaseStreamable,
  leaseCounts,
  orderedLeases,
  selectLeaseId,
} from "./browser-tab-model.ts";
import assert from "node:assert/strict";
import test from "node:test";

const now = Date.parse("2026-12-30T12:00:00Z");

function lease(overrides) {
  return {
    id: 1,
    task_id: 147,
    engine: "obscura-cdp",
    status: "active",
    profile_path: "/profiles/obscura-cdp/default",
    profile_slot: "default",
    artifact_root: "/tmp",
    expires_at: "2026-12-30T13:00:00Z",
    capabilities: { storage_state: true, live_control: true },
    takeover_eligible: true,
    takeover_unavailable_reason: "",
    latest_checkpoint_seq: 0,
    takeover: null,
    ...overrides,
  };
}

test("a released lease without a takeover row is ended, never agent-active", () => {
  const ended = lease({ id: 366, status: "released", expires_at: "2026-12-30T08:29:46Z" });
  assert.equal(isLeaseStreamable(ended, now), false);
  assert.equal(effectiveTakeoverState(ended, now), "released");
  assert.notEqual(effectiveTakeoverState(ended, now), "agent_active");
});

test("an unexpired active lease with no takeover row is agent-active", () => {
  const active = lease({ id: 367 });
  assert.equal(isLeaseStreamable(active, now), true);
  assert.equal(effectiveTakeoverState(active, now), "agent_active");
});

test("expired, failed and timed-out leases are never streamable", () => {
  assert.equal(isLeaseStreamable(lease({ id: 1, expires_at: "2026-12-30T11:59:59Z" }), now), false);
  assert.equal(isLeaseStreamable(lease({ id: 2, status: "expired" }), now), false);
  assert.equal(isLeaseStreamable(lease({ id: 3, status: "failed" }), now), false);
  assert.equal(isLeaseStreamable(lease({ id: 4, status: "blocked" }), now), false);
});

test("no active lease selects nothing instead of falling back to released history", () => {
  const leases = [
    lease({ id: 366, status: "released", expires_at: "2026-12-30T08:29:46Z" }),
    lease({ id: 364, status: "released", expires_at: "2026-12-30T08:12:31Z" }),
  ];
  assert.equal(selectLeaseId(leases, 366, null, now), null);
});

test("a live lease stays selected when it is still live, and a terminal selection moves to a live lease", () => {
  const activeA = lease({ id: 401, profile_slot: "account-a" });
  const activeB = lease({ id: 402, profile_slot: "account-b" });
  const released = lease({ id: 366, status: "released" });
  assert.equal(selectLeaseId([activeA, activeB], 401, null, now), 401);
  assert.equal(selectLeaseId([released, activeA, activeB], 366, null, now), 402);
});

test("pinned history stays selected while it exists, then clears back to live", () => {
  const released = lease({ id: 366, status: "released" });
  const active = lease({ id: 401 });
  assert.equal(selectLeaseId([released, active], null, 366, now), 366);
  assert.equal(selectLeaseId([active], 366, 366, now), 401);
});

test("live leases sort ahead of history and counts separate them", () => {
  const released = lease({ id: 366, status: "released" });
  const activeA = lease({ id: 401 });
  const activeB = lease({ id: 402 });
  assert.deepEqual(
    orderedLeases([released, activeA, activeB], now).map((item) => item.id),
    [402, 401, 366],
  );
  assert.deepEqual(leaseCounts([released, activeA, activeB], now), { live: 2, history: 1 });
});
