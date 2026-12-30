import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { test } from "node:test";

const source = readFileSync(
  new URL("../app/(main)/function/tasks/detail/_tabs/device-tab.tsx", import.meta.url),
  "utf8",
);

// The session JWT lives in memory + the HttpOnly cookie (lib/auth.ts). A stale
// legacy localStorage JWT sent as Authorization takes precedence over the
// valid cookie on the server, making only the stream fetches return 401.
test("device stream fetches use the HttpOnly session, not legacy localStorage JWT", () => {
  assert.doesNotMatch(source, /localStorage\.getItem\(["']obsidra_token["']\)/);
  assert.doesNotMatch(source, /headers:\s*authHeaders\(\)/);
  assert.match(source, /credentials:\s*["']include["']/);
});
