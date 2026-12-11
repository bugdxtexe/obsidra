import { auth, decodeBase64Url } from "./auth.ts";
import assert from "node:assert/strict";
import { describe, it } from "node:test";

// JWT payload segments are base64url WITHOUT padding. Their length mod 4 can
// be 0, 2 or 3 (1 is invalid); atob needs the padding restored first or it
// throws and getCurrentUser silently returns null for some users.
function segmentForMod(mod) {
  for (let n = 1; n < 64; n += 1) {
    const sub = "u".repeat(n);
    const segment = Buffer.from(JSON.stringify({ sub }), "utf8").toString("base64url");
    if (segment.length % 4 === mod) return { sub, segment };
  }
  throw new Error(`no payload with segment length mod 4 = ${mod}`);
}

describe("decodeBase64Url", () => {
  for (const mod of [0, 2, 3]) {
    it(`decodes a segment whose length mod 4 is ${mod}`, () => {
      const { sub, segment } = segmentForMod(mod);
      assert.equal(segment.includes("="), false);
      assert.deepEqual(JSON.parse(decodeBase64Url(segment)), { sub });
    });
  }

  it("rejects a segment whose length mod 4 is 1", () => {
    assert.throws(() => decodeBase64Url("A"));
  });

  it("getCurrentUser parses tokens for every padding class", () => {
    const store = new Map([["obsidra_token", null]]);
    globalThis.localStorage = {
      getItem: (key) => store.get(key) ?? null,
      setItem: (key, value) => store.set(key, value),
      removeItem: (key) => store.set(key, null),
    };
    globalThis.window = globalThis;
    try {
      for (const mod of [0, 2, 3]) {
        const { sub, segment } = segmentForMod(mod);
        store.set("obsidra_token", `hdr.${segment}.sig`);
        assert.equal(auth.getCurrentUser()?.username, sub, `mod ${mod}`);
      }
      store.set("obsidra_token", "not-a-jwt");
      assert.equal(auth.getCurrentUser(), null);
    } finally {
      delete globalThis.window;
      delete globalThis.localStorage;
    }
  });
});
