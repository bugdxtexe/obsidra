import assert from "node:assert/strict";
import { readdirSync, readFileSync, statSync } from "node:fs";
import { join, relative } from "node:path";
import { describe, it } from "node:test";

const SRC = new URL("../", import.meta.url).pathname;

/**
 * FE-6 guard: fetch-driven polling must run on the shared usePolling engine
 * (hooks/use-polling.ts over lib/poller.ts) — chained scheduling after each
 * run settles, abort/sequence guards, hidden-tab pause, failure backoff.
 * A raw setInterval in a component or hook overlaps slow requests, fires
 * while hidden, and hammers a down backend at full cadence.
 *
 * The only tolerated raw intervals are intentional LOCAL ticks that never
 * fetch (clock/duration displays, animation, frame stats). Each tolerated
 * site must carry an "Intentional local" comment within 4 lines above it so
 * the exemption stays a deliberate, reviewable choice. Adding a fetch poll
 * here instead of usePolling fails this test.
 */
const ALLOWED_LOCAL = new Map([
  // relative to web/src -> expected number of tolerated sites
  ["app/(main)/function/tasks/detail/_tabs/broadcast-tab.tsx", 1], // 30s relative-time refresh
  ["app/(main)/function/tasks/detail/_tabs/device-tab.tsx", 1], // device FPS meter (local frame times)
  ["app/(main)/function/tasks/detail/page.tsx", 1], // 1s elapsed-clock ticker
  ["app/(main)/function/tasks/page.tsx", 1], // 1s elapsed-clock ticker
  ["app/(main)/function/programs/page.tsx", 1], // 10s relative-label refresh
  ["app/(main)/_components/live-clock.tsx", 1], // clock display
  ["app/(auth)/_components/auth-shell.tsx", 1], // tagline typewriter animation
]);

function walk(dir) {
  const out = [];
  for (const entry of readdirSync(dir)) {
    const path = join(dir, entry);
    if (statSync(path).isDirectory()) out.push(...walk(path));
    else out.push(path);
  }
  return out;
}

const sourceFiles = walk(SRC)
  .filter((path) => /\.(ts|tsx)$/.test(path) && !path.includes(".test."))
  .map((path) => ({ path, rel: relative(SRC, path) }));

function intervalSites(file) {
  const lines = readFileSync(file, "utf8").split("\n");
  const sites = [];
  lines.forEach((line, index) => {
    if (/setInterval\(/.test(line)) {
      const above = lines.slice(Math.max(0, index - 4), index).join("\n");
      sites.push({ line: index + 1, commented: /intentional/i.test(above), text: line.trim() });
    }
  });
  return sites;
}

describe("no raw setInterval fetch polling (FE-6)", () => {
  it("keeps fetch-driven polling on usePolling, with only commented local ticks remaining", () => {
    const offenders = [];
    for (const { path, rel } of sourceFiles) {
      const sites = intervalSites(path);
      if (sites.length === 0) continue;
      const expected = ALLOWED_LOCAL.get(rel) ?? 0;
      if (sites.length !== expected) {
        offenders.push(
          `${rel}: ${sites.length} setInterval site(s), manifest allows ${expected} — migrate fetch polls to usePolling`,
        );
        continue;
      }
      for (const site of sites) {
        if (!site.commented)
          offenders.push(`${rel}:${site.line} tolerated local tick lacks an "Intentional local" comment: ${site.text}`);
      }
    }
    assert.deepEqual(offenders, [], `raw setInterval violations:\n${offenders.join("\n")}`);
  });
});
