import { appendLogLine, logLineKey, oldestDbCursor, prependLogPage } from "./log-lines.ts";
import assert from "node:assert/strict";
import test from "node:test";

const line = (seq, extra = {}) => ({
  seq,
  ts: "2026-07-26T03:55:00Z",
  level: "info",
  tag: "engine",
  text: `line ${seq}`,
  ...extra,
});

test("appendLogLine appends a new live line at the tail", () => {
  const merged = appendLogLine([line(1), line(2)], line(3));
  assert.deepEqual(
    merged.map((l) => l.seq),
    [1, 2, 3],
  );
});

test("appendLogLine ignores a replayed live line (SSE reconnect replays the ring)", () => {
  const current = [line(1), line(2)];
  assert.equal(appendLogLine(current, line(2)), current, "same identity returns the same array untouched");
});

test("identity prefers db_id over seq when the server persisted the line", () => {
  const current = [line(50, { db_id: 900 })];
  const replay = line(3, { db_id: 900 });
  assert.equal(appendLogLine(current, replay), current, "same db_id is the same line even if seq differs");
  assert.equal(logLineKey(line(50, { db_id: 900 })), "db:900");
  assert.equal(logLineKey(line(50)), "seq:50");
});

test("appendLogLine caps the buffer by dropping the oldest lines", () => {
  const merged = appendLogLine([line(1), line(2), line(3)], line(4), 3);
  assert.deepEqual(
    merged.map((l) => l.seq),
    [2, 3, 4],
  );
});

test("prependLogPage puts an older history page before live lines, keeping server seqs", () => {
  const live = [line(100, { db_id: 500 }), line(101, { db_id: 501 })];
  const page = [line(90, { db_id: 490 }), line(91, { db_id: 491 })];
  const merged = prependLogPage(live, page);
  assert.deepEqual(
    merged.map((l) => l.db_id),
    [490, 491, 500, 501],
  );
  assert.deepEqual(
    merged.map((l) => l.seq),
    [90, 91, 100, 101],
    "server seqs are kept as-is — no synthetic renumbering",
  );
  assert.ok(
    merged.every((l) => l.seq > 0),
    "no negative synthetic seqs",
  );
});

test("prependLogPage sorts the incoming page ascending even if the server returns it reversed", () => {
  const merged = prependLogPage([line(100, { db_id: 500 })], [line(91, { db_id: 491 }), line(90, { db_id: 490 })]);
  assert.deepEqual(
    merged.map((l) => l.db_id),
    [490, 491, 500],
  );
});

test("prependLogPage drops overlap with lines already on screen", () => {
  const live = [line(100, { db_id: 500 })];
  const page = [line(99, { db_id: 499 }), line(100, { db_id: 500 })];
  const merged = prependLogPage(live, page);
  assert.deepEqual(
    merged.map((l) => l.db_id),
    [499, 500],
  );
});

test("prependLogPage caps the merged buffer from the head", () => {
  const merged = prependLogPage([line(3), line(4)], [line(1), line(2)], 3);
  assert.deepEqual(
    merged.map((l) => l.seq),
    [2, 3, 4],
  );
});

test("oldestDbCursor is the before= cursor for the next older page, or 0 when unknown", () => {
  assert.equal(oldestDbCursor([line(3, { db_id: 30 }), line(1, { db_id: 10 }), line(2, { db_id: 20 })]), 10);
  assert.equal(oldestDbCursor([line(1), line(2)]), 0, "ring-only lines carry no db cursor");
  assert.equal(oldestDbCursor([]), 0);
});
