import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import test from "node:test";

// AUD-CI-01/02: keep the workflow gates durable without requiring a live
// GitHub Actions run. These assertions document the contract: CI runs the
// complete Go test suite against Postgres, the web job runs lint and the
// static export, and every release job is transitively gated on the reusable
// CI workflow.
const ci = readFileSync(new URL("../../../.github/workflows/ci.yml", import.meta.url), "utf8");
const release = readFileSync(new URL("../../../.github/workflows/release.yml", import.meta.url), "utf8");

function stripComments(text) {
  return text
    .split("\n")
    .filter((line) => !/^\s*#/.test(line))
    .join("\n");
}

function jobsSection(text) {
  const lines = stripComments(text).split("\n");
  const start = lines.findIndex((line) => line === "jobs:");
  assert.notEqual(start, -1, "workflow must have a top-level jobs section");
  return lines.slice(start + 1);
}

function jobBlock(text, id) {
  const lines = jobsSection(text);
  const start = lines.findIndex((line) => new RegExp(`^  ${id}:\\s*$`).test(line));
  assert.notEqual(start, -1, `workflow job ${id} must exist`);
  let end = lines.length;
  for (let i = start + 1; i < lines.length; i += 1) {
    if (/^ {2}[A-Za-z0-9_-]+:\s*$/.test(lines[i])) {
      end = i;
      break;
    }
  }
  return lines.slice(start, end).join("\n");
}

function needsOf(block) {
  const match = block.match(/^\s+needs:\s*(.+)$/m);
  if (!match) return [];
  const raw = match[1].trim().replace(/^\[|\]$/g, "");
  return raw
    .split(",")
    .map((value) => value.trim().replace(/^["']|["']$/g, ""))
    .filter(Boolean);
}

test("CI runs the complete Go test suite with Postgres, not a hand-picked subset", () => {
  assert.match(stripComments(ci), /^\s*workflow_call:\s*$/m, "ci.yml must be callable as a reusable workflow");
  const pg = jobBlock(ci, "pg");
  assert.match(pg, /\bgo test\s+\.\/\.\.\./, "pg job must run go test ./...");
  assert.match(pg, /OBSIDRA_PG_DSN:/, "pg job must provide the Postgres DSN");
  assert.doesNotMatch(
    pg.replace(/^\s*#.*$/gm, ""),
    /\bgo test\s+\.\/db\/\s+\.\/server\/\s+\.\/agent\/\s+\.\/guard\/\s+\.\/intercept\//,
    "the old five-package subset must be replaced by the full suite",
  );
});

test("CI web job gates lint and static export as well as node tests", () => {
  const web = jobBlock(ci, "web");
  assert.match(web, /node --test/);
  assert.match(web, /npm run check/);
  assert.match(web, /npm run build:static/);
});

test("release reuses CI and every publishing job is transitively gated on it", () => {
  const ciJob = jobBlock(release, "ci");
  assert.match(ciJob, /uses:\s*\.\/\.github\/workflows\/ci\.yml/);
  const jobs = jobsSection(release)
    .filter((line) => /^ {2}[A-Za-z0-9_-]+:\s*$/.test(line))
    .map((line) => line.trim().replace(":", ""));
  assert.ok(jobs.includes("binaries") && jobs.includes("docker") && jobs.includes("release"));
  const needs = Object.fromEntries(jobs.map((id) => [id, needsOf(jobBlock(release, id))]));
  const reachesCI = (id, seen = new Set()) => {
    if (seen.has(id)) return false;
    seen.add(id);
    for (const dep of needs[id] ?? []) {
      if (dep === "ci" || reachesCI(dep, seen)) return true;
    }
    return false;
  };
  for (const id of jobs) {
    if (id === "ci") continue;
    assert.ok(reachesCI(id), `release job ${id} must depend (directly or transitively) on the ci job`);
  }
});
