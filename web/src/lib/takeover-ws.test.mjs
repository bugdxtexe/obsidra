import { parseTakeoverServerMessage, takeoverStreamUrl } from "./takeover-ws.ts";
import assert from "node:assert/strict";
import test from "node:test";

test("takeover stream URL is same-origin, encoded, and never embeds credentials", () => {
  assert.equal(
    takeoverStreamUrl("task/1", 7, { protocol: "https:", host: "console.example.test" }),
    "wss://console.example.test/api/tasks/task%2F1/browser/leases/7/takeover/stream",
  );
  assert.equal(
    takeoverStreamUrl("137", 317, { protocol: "http:", host: "127.0.0.1:8787" }),
    "ws://127.0.0.1:8787/api/tasks/137/browser/leases/317/takeover/stream",
  );
  const url = takeoverStreamUrl("137", 317, { protocol: "http:", host: "localhost:5173" });
  assert.equal(new URL(url).search, "");
  assert.equal(new URL(url).searchParams.has("token"), false);
  assert.equal(new URL(url).searchParams.has("ticket"), false);
});

test("takeover frame parser accepts a bounded PNG frame and rejects malformed or oversized frames", () => {
  const good = {
    type: "frame",
    seq: 4,
    mime: "image/png",
    width: 640,
    height: 360,
    data: "iVBORw0KGgo=",
    page: { url: "https://scope.test/login", title: "Sign in" },
    captured_at: "2026-12-27T00:00:00Z",
  };
  const parsed = parseTakeoverServerMessage(JSON.stringify(good));
  assert.equal(parsed?.type, "frame");
  assert.equal(parsed?.mime, "image/png");
  assert.equal(parsed?.page?.url, "https://scope.test/login");
  assert.equal(parseTakeoverServerMessage(JSON.stringify({ ...good, mime: "text/html" })), null);
  assert.equal(parseTakeoverServerMessage(JSON.stringify({ ...good, data: "<script>" })), null);
  assert.equal(parseTakeoverServerMessage(JSON.stringify({ ...good, width: 99999 })), null);
  assert.equal(parseTakeoverServerMessage(JSON.stringify({ ...good, seq: -1 })), null);
  assert.equal(parseTakeoverServerMessage("{not json"), null);
  assert.equal(parseTakeoverServerMessage(JSON.stringify({ type: "unknown" })), null);
});

test("takeover state parser accepts the backend view and rejects unknown states", () => {
  const view = {
    id: 12,
    lease_id: 317,
    task_id: 137,
    operator: "obsidra",
    state: "operator_controlled",
    controller: "obsidra",
    started_at: "2026-12-27T00:00:00Z",
    last_activity_at: "2026-12-27T00:01:00Z",
    idle_deadline_at: "2026-12-27T00:16:00Z",
    max_deadline_at: "2026-12-27T01:00:00Z",
    checkpoint_status: "none",
  };
  const parsed = parseTakeoverServerMessage(
    JSON.stringify({
      type: "state",
      takeover: view,
      lease: { id: 317, task_id: 137, engine: "obscura-cdp", status: "active" },
      page: { url: "https://scope.test/", title: "Fixture" },
    }),
  );
  assert.equal(parsed?.type, "state");
  assert.equal(parsed?.takeover?.state, "operator_controlled");
  assert.equal(parsed?.lease?.id, 317);
  assert.equal(
    parseTakeoverServerMessage(
      JSON.stringify({ type: "state", takeover: { ...view, state: "agent_active" }, lease: null }),
    ),
    null,
  );
});

test("takeover ack and error parser never adds raw input fields", () => {
  const ack = parseTakeoverServerMessage(
    JSON.stringify({ type: "ack", id: "cmd-1", ok: false, code: "out_of_scope", message: "outside scope" }),
  );
  assert.deepEqual(ack, { type: "ack", id: "cmd-1", ok: false, code: "out_of_scope", message: "outside scope" });
  assert.equal(parseTakeoverServerMessage(JSON.stringify({ type: "ack", id: "cmd-1", ok: "yes" })), null);
  const err = parseTakeoverServerMessage(
    JSON.stringify({ type: "error", code: "frame_unavailable", message: "live frame is unavailable" }),
  );
  assert.equal(err?.type, "error");
  assert.equal(parseTakeoverServerMessage(JSON.stringify({ type: "heartbeat", ts: 42 })), null);
});
