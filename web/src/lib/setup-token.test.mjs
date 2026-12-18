import { buildInitPasswordRequest, SETUP_TOKEN_HEADER, setupTokenHeaders } from "./setup-token.ts";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import test from "node:test";

// PLAT-07: proxied/Docker first-run setup must be able to send the one-time
// header the server already requires; the direct-loopback path stays tokenless.
test("setup token headers are trimmed and omitted when empty", () => {
  assert.equal(SETUP_TOKEN_HEADER, "X-Obsidra-Setup-Token");
  assert.deepEqual(setupTokenHeaders(""), {});
  assert.deepEqual(setupTokenHeaders("   "), {});
  assert.deepEqual(setupTokenHeaders("  setup-token-xyz \n"), {
    "X-Obsidra-Setup-Token": "setup-token-xyz",
  });
});

test("init-password request carries only the password body and optional setup header", () => {
  const plain = buildInitPasswordRequest("a sufficiently long password", "");
  assert.equal(plain.path, "/auth/init");
  assert.equal(plain.init.method, "POST");
  assert.deepEqual(JSON.parse(plain.init.body), { password: "a sufficiently long password" });
  assert.deepEqual(plain.init.headers, {});

  const proxied = buildInitPasswordRequest("a sufficiently long password", "  setup-token-xyz  ");
  assert.equal(proxied.init.method, "POST");
  assert.deepEqual(JSON.parse(proxied.init.body), { password: "a sufficiently long password" });
  assert.deepEqual(proxied.init.headers, { "X-Obsidra-Setup-Token": "setup-token-xyz" });
  assert.equal(proxied.init.body.includes("setup-token-xyz"), false);
});

test("setup page accepts and submits an optional setup token", () => {
  const page = readFileSync(new URL("../app/(auth)/setup/page.tsx", import.meta.url), "utf8");
  assert.match(page, /const \[setupToken, setSetupToken\] = useState\(""\)/);
  assert.match(page, /id="setup-token"/);
  assert.match(page, /api\.initPassword\(password, setupToken\)/);
});

test("api.initPassword sends the optional setup header through the HTTP client", () => {
  const api = readFileSync(new URL("./api.ts", import.meta.url), "utf8");
  assert.match(api, /initPassword: \(password: string, setupToken = ""\) => \{/);
  assert.match(api, /const request = buildInitPasswordRequest\(password, setupToken\)/);
  assert.match(api, /http<\{ token: string \}>\(request\.path, request\.init\)/);
});
