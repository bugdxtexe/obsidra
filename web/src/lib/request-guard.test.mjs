import { createRequestGuard } from "./request-guard.ts";
import assert from "node:assert/strict";
import test from "node:test";

test("tokens increase monotonically per key and stay independent across keys", () => {
  const guard = createRequestGuard();
  const a1 = guard.next("intent:1");
  const a2 = guard.next("intent:1");
  const b1 = guard.next("intent:2");
  assert.ok(a2 > a1, "same key advances");
  assert.equal(guard.current("intent:1"), a2);
  assert.equal(guard.current("intent:2"), b1, "keys do not share a counter");
  assert.ok(guard.isCurrent("intent:1", a2));
  assert.ok(!guard.isCurrent("intent:1", a1), "a superseded token is stale");
  assert.ok(!guard.isCurrent("intent:2", a2), "a token from another key never matches");
});

test("an unseen key starts at a current zero token", () => {
  const guard = createRequestGuard();
  assert.equal(guard.current("never-seen"), 0);
  assert.ok(guard.isCurrent("never-seen", 0));
  assert.equal(guard.next("never-seen"), 1);
});

test("invalidate(key) supersedes in-flight work for that key only", () => {
  const guard = createRequestGuard();
  const token = guard.next("earlier:plan");
  const other = guard.next("intents");
  guard.invalidate("earlier:plan");
  assert.ok(!guard.isCurrent("earlier:plan", token), "invalidated work is stale");
  assert.ok(guard.isCurrent("intents", other), "other keys keep their token");
  const fresh = guard.next("earlier:plan");
  assert.ok(guard.isCurrent("earlier:plan", fresh), "the key can be re-armed after invalidation");
});

test("invalidate() with no key supersedes everything (task switch)", () => {
  const guard = createRequestGuard();
  const a = guard.next("intents");
  const b = guard.next("older-intents");
  guard.invalidate();
  assert.ok(!guard.isCurrent("intents", a));
  assert.ok(!guard.isCurrent("older-intents", b));
});

test("invalidating an unknown key is harmless and still supersedes its next token check", () => {
  const guard = createRequestGuard();
  guard.invalidate("ghost");
  assert.ok(!guard.isCurrent("ghost", 0));
  assert.ok(guard.isCurrent("ghost", guard.next("ghost")));
});
