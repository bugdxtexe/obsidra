import { approvalCoversIntent, pendingIntentId, resolvePendingId } from "./approval-id.ts";
import assert from "node:assert/strict";
import test from "node:test";

function warner() {
  const messages = [];
  return { messages, warn: (message) => messages.push(message) };
}

test("structured metadata pending_id wins over a contradicting summary", () => {
  const { messages, warn } = warner();
  const id = resolvePendingId({ metadata: { pending_id: 42 }, summary: "Tool Bash requests approval (#99)" }, { warn });
  assert.equal(id, 42);
  assert.deepEqual(messages, [], "no regex fallback, no warning");
});

test("detail JSON pending_id is used when metadata has none", () => {
  assert.equal(resolvePendingId({ detail: { pending_id: 7 }, summary: "Tool Bash requests approval (#99)" }), 7);
  assert.equal(resolvePendingId({ detail: '{"pending_id": 8}', summary: "Tool Bash requests approval (#99)" }), 8);
  assert.equal(
    resolvePendingId({ detail: '{"pendingId": "12"}', summary: null }),
    12,
    "camelCase and numeric strings parse",
  );
  assert.equal(resolvePendingId({ metadata: { intercept: { pending_id: 5 } } }), 5, "nested intercept record works");
});

test("metadata beats detail when both carry an id", () => {
  assert.equal(resolvePendingId({ metadata: { pending_id: 1 }, detail: { pending_id: 2 } }), 1);
});

test("an invalid structured id falls through to the summary regex with a loud warning", () => {
  const { messages, warn } = warner();
  const id = resolvePendingId({ metadata: { pending_id: -3 }, summary: "Tool Bash requests approval (#42)" }, { warn });
  assert.equal(id, 42, "the regex rescues the card, but the bad structured value is reported");
  assert.equal(messages.length, 2, "one warning for the invalid structured field, one for the regex fallback");
  assert.match(messages[0], /pending_id/);
  assert.match(messages[1], /regex|unstructured/);
});

test("summary regex is a fallback only, and warns once per distinct summary", () => {
  const { messages, warn } = warner();
  const summary = "Tool Bash requests approval (#42)";
  assert.equal(resolvePendingId({ summary }, { warn }), 42);
  assert.equal(resolvePendingId({ summary }, { warn }), 42);
  assert.equal(messages.length, 1, "repeated renders of the same card warn once");
  assert.equal(resolvePendingId({ summary: "Tool Rm requests approval (#43)" }, { warn }), 43);
  assert.equal(messages.length, 2, "a new summary warns again");
});

test("no structured id and no summary match resolves to null without warning", () => {
  const { messages, warn } = warner();
  assert.equal(resolvePendingId({ summary: "Tool Bash is running" }, { warn }), null);
  assert.equal(resolvePendingId({}, { warn }), null);
  assert.deepEqual(messages, [], "absence of an id is not a warning condition");
});

test("a present-but-invalid structured id warns even when nothing rescues it", () => {
  const { messages, warn } = warner();
  assert.equal(resolvePendingId({ metadata: { pending_id: 1.5 } }, { warn }), null, "fractional ids are not usable");
  assert.equal(messages.length, 1);
  assert.match(messages[0], /pending_id/);
});

test("pendingIntentId prefers structured intent fields over the agent_name suffix", () => {
  const { messages, warn } = warner();
  assert.equal(pendingIntentId({ intent_id: "42", agent_name: "work#1 · #99" }, { warn }), "42");
  assert.equal(pendingIntentId({ intent_id: 42, agent_name: "work#1 · #99" }, { warn }), "42");
  assert.equal(pendingIntentId({ session_key: "intent:7", agent_name: "work#1 · #99" }, { warn }), "7");
  assert.equal(pendingIntentId({ conv_agent_key: "intent:8", agent_name: "work#1 · #99" }, { warn }), "8");
  assert.deepEqual(messages, [], "structured hits never touch the regex");
});

test("pendingIntentId falls back to the agent_name suffix with a warning", () => {
  const { messages, warn } = warner();
  assert.equal(pendingIntentId({ agent_name: "work#2 · #17" }, { warn }), "17");
  assert.equal(messages.length, 1);
  assert.equal(pendingIntentId({ agent_name: "mainagent" }, { warn }), null);
  assert.equal(pendingIntentId({ agent_name: "planner" }, { warn }), null);
});

test("approvalCoversIntent matches structured-first, regex last", () => {
  const { warn } = warner();
  const row = { intent_id: "42", agent_name: "work#1 · #99" };
  assert.equal(approvalCoversIntent(row, "42", { warn }), true);
  assert.equal(approvalCoversIntent(row, "99", { warn }), false, "structured id overrides a contradicting agent_name");
  assert.equal(approvalCoversIntent({ agent_name: "work#1 · #99" }, "99", { warn }), true);
  assert.equal(approvalCoversIntent({}, "99", { warn }), false);
});
