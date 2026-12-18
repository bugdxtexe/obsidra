import { computeTaskTiming } from "./task-timing.ts";
import assert from "node:assert/strict";
import test from "node:test";

test("a running task counts its open span and live remaining budget", () => {
  const task = {
    status: "running",
    created_unix: 900,
    active_seconds: 100,
    active_since_unix: 1000,
    timeout_seconds: 900,
    deadline_unix: 2000,
  };
  const first = computeTaskTiming(task, false, 1060);
  assert.equal(first.activeElapsedSec, 160);
  assert.equal(first.remainingSec, 940);
  assert.equal(first.budgetPctUsed, 0);

  const later = computeTaskTiming(task, false, 1160);
  assert.equal(later.activeElapsedSec, 260);
  assert.equal(later.remainingSec, 840);
  assert.equal(later.budgetPctUsed, 7);
});

test("a paused task freezes both elapsed time and remaining budget at paused_unix", () => {
  const task = {
    status: "running",
    created_unix: 900,
    paused_unix: 1250,
    active_seconds: 1150,
    active_since_unix: 0,
    timeout_seconds: 900,
    deadline_unix: 2000,
  };
  const atPause = computeTaskTiming(task, true, 1300);
  assert.equal(atPause.endRefUnix, 1250);
  assert.equal(atPause.activeElapsedSec, 1150);
  assert.equal(atPause.remainingSec, 750);
  assert.equal(atPause.budgetPctUsed, 17);

  // The wall clock moves, but the pause reference does not.
  const muchLater = computeTaskTiming(task, true, 4000);
  assert.deepEqual(muchLater, atPause);
});

test("a terminal task freezes at completed_unix", () => {
  const task = {
    status: "done",
    created_unix: 900,
    completed_unix: 1500,
    active_seconds: 400,
    timeout_seconds: 900,
    deadline_unix: 2000,
  };
  const view = computeTaskTiming(task, false, 5000);
  assert.equal(view.activeElapsedSec, 400);
  assert.equal(view.remainingSec, 500);
  assert.equal(view.budgetPctUsed, 44);
});

test("legacy paused rows with no banked span do not silently resume ticking from created_at", () => {
  const task = {
    status: "running",
    created_unix: 100,
    paused_unix: 0,
    active_seconds: 0,
    active_since_unix: 900,
  };
  const view = computeTaskTiming(task, true, 5000);
  assert.equal(view.activeElapsedSec, 0);
});
