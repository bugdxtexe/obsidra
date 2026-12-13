import lib from "../../extension/lib.js";

const {
  stripTokenBody,
  stripTokenParams,
  validateBaseUrl,
  withoutIdentityHeaders,
  headersToList,
  contentTypeOf,
  isSkippableMime,
  truncateBody,
  sanitizeExchange,
  MAX_BODY_CHARS,
  MAX_TRACKED_REQUESTS,
  CAPTURE_BATCH_SIZE,
} = lib;

import assert from "node:assert/strict";
import test from "node:test";

// The extension lib is a plain script shared between the DevTools panel page
// and this test (UMD export at the bottom of extension/lib.js).

test("https bases are allowed anywhere; http only on localhost", () => {
  assert.deepEqual(validateBaseUrl("https://obsidra.example.com"), { ok: true, base: "https://obsidra.example.com" });
  assert.deepEqual(validateBaseUrl("https://obsidra.example.com:8443/"), {
    ok: true,
    base: "https://obsidra.example.com:8443",
  });
  assert.equal(validateBaseUrl("http://localhost:8787").ok, true);
  assert.equal(validateBaseUrl("http://127.0.0.1:8787").ok, true);
  assert.equal(validateBaseUrl("http://[::1]:8787").ok, true);
  assert.equal(validateBaseUrl("http://myhost.localhost:8787").ok, true);
});

test("non-https, non-localhost bases are blocked with a reason", () => {
  for (const bad of [
    "http://obsidra.example.com",
    "http://192.168.1.10:8787",
    "ftp://example.com",
    "example.com",
    "",
    "  ",
  ]) {
    const result = validateBaseUrl(bad);
    assert.equal(result.ok, false, `${JSON.stringify(bad)} must be blocked`);
    assert.ok(result.reason.length > 0, "a reason is shown to the operator");
  }
  assert.match(validateBaseUrl("http://obsidra.example.com").reason, /https/i);
});

test("stripTokenParams removes token/access_token query params (any case), keeps the rest", () => {
  assert.equal(
    stripTokenParams("https://h.example/api/x?token=sekret&a=1&ACCESS_TOKEN=abc&b=2"),
    "https://h.example/api/x?a=1&b=2",
  );
  assert.equal(stripTokenParams("https://h.example/api/x?a=1"), "https://h.example/api/x?a=1");
  assert.equal(stripTokenParams("https://h.example/api/x?token=only"), "https://h.example/api/x");
  assert.equal(stripTokenParams("https://h.example/api/x?Token=q#frag"), "https://h.example/api/x#frag");
  assert.equal(stripTokenParams("not a url"), "not a url", "unparseable input passes through untouched");
});

test("stripTokenBody removes token fields from JSON bodies at any depth", () => {
  assert.equal(stripTokenBody('{"user":"u","token":"sekret"}'), '{"user":"u"}');
  assert.equal(
    stripTokenBody('{"auth":{"access_token":"sekret","keep":1},"list":[{"Token":"x","v":2}]}'),
    '{"auth":{"keep":1},"list":[{"v":2}]}',
  );
  assert.equal(stripTokenBody('[{"access_token":"x"},1]'), "[{},1]");
});

test("stripTokenBody removes token fields from form bodies and leaves other bodies alone", () => {
  assert.equal(stripTokenBody("a=1&token=sekret&b=2", "application/x-www-form-urlencoded"), "a=1&b=2");
  assert.equal(stripTokenBody("plain text token=sekret stays"), "plain text token=sekret stays");
  assert.equal(stripTokenBody(""), "");
  assert.equal(stripTokenBody(undefined), "");
});

// --- Continuous capture (background.js via lib.js) -------------------------
// sanitizeExchange is the gate every debugger-captured exchange passes
// before background.js queues it for POST /api/traffic/import. These tests
// pin the panel's privacy posture there: identity headers dropped and
// token params stripped by default, opt-in only.

test("capture constants match the documented caps", () => {
  assert.equal(MAX_BODY_CHARS, 256 * 1024);
  assert.equal(MAX_TRACKED_REQUESTS, 500);
  assert.equal(CAPTURE_BATCH_SIZE, 10);
});

test("withoutIdentityHeaders drops identity headers (any case), keeps shape and casing", () => {
  assert.deepEqual(
    withoutIdentityHeaders({ Cookie: "a=1", "X-Custom": "v", AUTHORIZATION: "Bearer x", "Set-Cookie": "s" }),
    { "X-Custom": "v" },
  );
  assert.deepEqual(
    withoutIdentityHeaders([
      { name: "x-api-key", value: "k" },
      { name: "Accept", value: "application/json" },
    ]),
    [{ name: "Accept", value: "application/json" }],
  );
  assert.deepEqual(withoutIdentityHeaders({}), {});
  assert.deepEqual(withoutIdentityHeaders(undefined), {});
});

test("headersToList accepts CDP dicts and {name,value} records", () => {
  assert.deepEqual(headersToList({ Accept: "a", "content-type": "b" }), [
    { name: "Accept", value: "a" },
    { name: "content-type", value: "b" },
  ]);
  assert.deepEqual(headersToList([{ name: "A", value: 1 }, null, { value: "noname" }]), [{ name: "A", value: "1" }]);
  assert.deepEqual(headersToList(undefined), []);
  assert.equal(contentTypeOf({ "Content-Type": "application/json; charset=utf-8" }), "application/json; charset=utf-8");
  assert.equal(contentTypeOf([{ name: "content-type", value: "text/html" }]), "text/html");
  assert.equal(contentTypeOf({}), "");
});

test("isSkippableMime covers binary prefixes and tolerates parameters/case", () => {
  for (const mime of ["image/png", "IMAGE/JPEG", "font/woff2", "audio/mpeg", "video/mp4", "application/octet-stream"]) {
    assert.equal(isSkippableMime(mime), true, mime);
  }
  assert.equal(isSkippableMime("application/octet-stream; charset=binary"), true);
  for (const mime of ["application/json", "text/html; charset=utf-8", "", undefined]) {
    assert.equal(isSkippableMime(mime), false, String(mime));
  }
});

test("truncateBody leaves short bodies alone and marks long ones", () => {
  assert.equal(truncateBody("short"), "short");
  assert.equal(truncateBody("x".repeat(10), 10), "x".repeat(10));
  const cut = truncateBody("x".repeat(20), 10);
  assert.ok(cut.startsWith("x".repeat(10)));
  assert.match(cut, /\[truncated by extension\]/);
  assert.equal(truncateBody(undefined), "");
});

const rawExchange = () => ({
  method: "POST",
  url: "https://target.example/api/orders?token=sekret&page=1",
  headers: {
    "Content-Type": "application/json",
    Cookie: "session=live",
    Authorization: "Bearer live",
    "X-Custom": "keep",
    ":authority": "target.example",
  },
  body: '{"item":1,"access_token":"sekret"}',
  status: 201,
  responseHeaders: { "Content-Type": "application/json", "Set-Cookie": "s=1", "X-Req": "r1" },
  responseBody: '{"id":7,"token":"resp-sekret"}',
});

test("sanitizeExchange maps to the import shape, dropping identity headers and token params by default", () => {
  const { exchange, reason } = sanitizeExchange(rawExchange());
  assert.equal(reason, "");
  assert.equal(exchange.url, "https://target.example/api/orders?page=1");
  assert.equal(exchange.method, "POST");
  assert.deepEqual(exchange.headers, [
    { name: "Content-Type", value: "application/json" },
    { name: "X-Custom", value: "keep" },
  ]);
  assert.equal(exchange.body, '{"item":1}');
  assert.equal(exchange.status, 201);
  assert.deepEqual(exchange.response_headers, [
    { name: "Content-Type", value: "application/json" },
    { name: "X-Req", value: "r1" },
  ]);
  // Continuous capture strips the response body too (unattended login leak).
  assert.equal(exchange.response_body, '{"id":7}');
});

test("sanitizeExchange include opt-ins keep identity headers and token params (both sides)", () => {
  const { exchange } = sanitizeExchange(rawExchange(), { includeIdentity: true, includeTokenParams: true });
  assert.ok(exchange.headers.some((h) => h.name === "Cookie" && h.value === "session=live"));
  assert.ok(exchange.response_headers.some((h) => h.name === "Set-Cookie"));
  assert.match(exchange.url, /token=sekret/);
  assert.match(exchange.body, /access_token/);
  assert.match(exchange.response_body, /"token":"resp-sekret"/);
});

test("sanitizeExchange rejects what the server would reject outright", () => {
  for (const [mutate, pattern] of [
    [(ex) => (ex.url = "chrome://extensions"), /scheme/],
    [(ex) => (ex.url = "wss://target.example/socket"), /scheme/],
    [(ex) => (ex.url = "https://user:pw@target.example/api"), /credentials/],
    [(ex) => (ex.url = "not a url"), /invalid url/],
    [(ex) => (ex.method = "PO ST"), /method/],
    [(ex) => (ex.method = ""), /method/],
  ]) {
    const raw = rawExchange();
    mutate(raw);
    const { exchange, reason } = sanitizeExchange(raw);
    assert.equal(exchange, null);
    assert.match(reason, pattern);
  }
});

test("sanitizeExchange omits the response unless status is a real HTTP status", () => {
  for (const status of [0, 99, 600, undefined]) {
    const raw = rawExchange();
    raw.status = status;
    const { exchange } = sanitizeExchange(raw);
    assert.equal(exchange.status, undefined, String(status));
    assert.equal("response_headers" in exchange, false);
    assert.equal("response_body" in exchange, false);
  }
});

test("sanitizeExchange empties binary response bodies, drops server-poison headers, truncates after stripping", () => {
  const raw = rawExchange();
  raw.responseHeaders = { "Content-Type": "image/png", "X-Bad\r\nName": "v", "X-Ctrl": "a\x01b" };
  raw.responseBody = "PNGDATA";
  raw.headers["X-Ctrl"] = "a\x01b";
  const { exchange } = sanitizeExchange(raw);
  assert.equal(exchange.response_body, "");
  assert.ok(exchange.response_headers.some((h) => h.name === "Content-Type"));
  assert.ok(!exchange.headers.some((h) => h.name === "X-Ctrl"));
  assert.ok(!exchange.response_headers.some((h) => h.name === "X-Ctrl" || h.name.includes("\r")));

  // A token field beyond the cap must not survive truncation: stripping
  // runs on the full body first, then the cap applies.
  const big = rawExchange();
  big.body = `{"pad":"${"x".repeat(300 * 1024)}","token":"sekret"}`;
  const bigOut = sanitizeExchange(big).exchange;
  assert.ok(!bigOut.body.includes("sekret"));
  assert.match(bigOut.body, /truncated by extension/);
});
