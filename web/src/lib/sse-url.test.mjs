import { sseBase, sseUrl } from "./sse-url.ts";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import test from "node:test";

const devEnv = { NODE_ENV: "development" };
const devLocation = { protocol: "http:", hostname: "localhost" };

// AUD-SSE-01: EventSource URLs never carry the long-lived JWT or a cached
// single-use ticket. Authentication comes from the HttpOnly session cookie;
// the EventSource call sites opt into cross-origin cookie delivery.
test("SSE URLs never embed token or ticket credentials", () => {
  const dev = sseUrl("/api/logs/stream?since=0", devEnv, devLocation);
  assert.equal(dev, "http://localhost:8787/api/logs/stream?since=0");
  assert.equal(new URL(dev).searchParams.has("token"), false);
  assert.equal(new URL(dev).searchParams.has("ticket"), false);

  const separateOrigin = sseUrl(
    "/api/exploration/activity/stream?task=t1&since=4",
    { ...devEnv, NEXT_PUBLIC_SSE_BASE: "https://sse.example.test/" },
    devLocation,
  );
  assert.equal(separateOrigin, "https://sse.example.test/api/exploration/activity/stream?task=t1&since=4");
  assert.equal(new URL(separateOrigin).searchParams.has("token"), false);
  assert.equal(new URL(separateOrigin).searchParams.has("ticket"), false);
});

test("SSE base defaults to same-origin in production and direct backend in dev", () => {
  assert.equal(sseBase({ NODE_ENV: "production" }, devLocation), "");
  assert.equal(sseUrl("/api/logs/stream?since=0", { NODE_ENV: "production" }, devLocation), "/api/logs/stream?since=0");
  assert.equal(sseBase(devEnv, devLocation), "http://localhost:8787");
  assert.equal(sseBase(devEnv, { protocol: "https:", hostname: "127.0.0.1" }), "https://127.0.0.1:8787");
});

test("NEXT_PUBLIC_SSE_BASE overrides dev and empty string forces same-origin", () => {
  const env = { NODE_ENV: "development", NEXT_PUBLIC_SSE_BASE: "https://api.example.test" };
  assert.equal(sseUrl("/api/logs/stream", env, devLocation), "https://api.example.test/api/logs/stream");
  assert.equal(
    sseUrl("/api/logs/stream", { NODE_ENV: "development", NEXT_PUBLIC_SSE_BASE: "" }, devLocation),
    "/api/logs/stream",
  );
  assert.equal(sseUrl("api/logs/stream", env, devLocation), "https://api.example.test/api/logs/stream");
});

test("every browser EventSource creation opts into cookie credentials", () => {
  const files = [
    "../app/(main)/system/logs/page.tsx",
    "../app/(main)/function/tasks/detail/_tabs/sessions-tab.tsx",
    "../hooks/use-side-questions.ts",
  ];
  for (const file of files) {
    const source = readFileSync(new URL(file, import.meta.url), "utf8");
    const calls = source.match(/new\s+EventSource\([\s\S]*?\);/g) ?? [];
    assert.ok(calls.length > 0, `${file} must create an EventSource`);
    for (const call of calls) {
      assert.match(call, /withCredentials:\s*true/, `${file} must pass { withCredentials: true }`);
    }
  }
});

test("SSE URL builder reads build-time env directly so Next can inline it", () => {
  // Next replaces direct process.env.NEXT_PUBLIC_* references at build time;
  // a parameter-only read would leave NEXT_PUBLIC_SSE_BASE undefined in the
  // browser bundle. Tests still inject a fake env for determinism.
  const source = readFileSync(new URL("./sse-url.ts", import.meta.url), "utf8");
  assert.match(source, /process\.env\.NEXT_PUBLIC_SSE_BASE/);
  assert.match(source, /process\.env\.NODE_ENV/);
});
