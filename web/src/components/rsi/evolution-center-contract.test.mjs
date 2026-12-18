import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import test from "node:test";

const page = readFileSync(new URL("../../app/(main)/system/evolution/page.tsx", import.meta.url), "utf8");
const api = readFileSync(new URL("../../lib/api.ts", import.meta.url), "utf8");

// AUD-WEB-01: the capability history/trend feed must use the registered
// GET /api/rsi/capability route, not an unregistered /capability/snapshots alias.
test("Evolution Center capability snapshots call the registered capability route", () => {
  const match = api.match(/capabilitySnapshots:\s*\(\)\s*=>\s*get<[\s\S]*?>\(\s*"([^"]+)"\s*\)/);
  assert.ok(match, "api.rsiOps.capabilitySnapshots must be a literal get() route");
  assert.equal(match[1], "/rsi/capability?limit=10");
  assert.doesNotMatch(api, /\/rsi\/capability\/snapshots/);
});

// AUD-WEB-02/03/04: keep the page wired to the tested pure mapping/action
// helpers instead of re-implementing field and feedback logic in JSX.
test("Evolution Center uses the tested model for KPI, panel, and action behavior", () => {
  const importMatch = page.match(
    /import\s*\{([\s\S]*?)\}\s*from\s*"@\/components\/rsi\/evolution-center-model(?:\.mjs)?";/,
  );
  assert.ok(importMatch, "page must import the pure evolution-center model");
  assert.match(importMatch[1], /\bkpiState\b/);
  assert.match(importMatch[1], /\brunOperatorAction\b/);
  assert.doesNotMatch(page, /function\s+kpiKind\b/);
  for (const name of [
    "mapStrategyTarget",
    "mapRollback",
    "mapTargetLearning",
    "mapLegislationProposal",
    "mapMetricDefinition",
    "mapSkillEffectiveness",
    "mapMemoryProposal",
    "proposalActionDoneMessage",
  ]) {
    assert.match(importMatch[1], new RegExp(`\\b${name}\\b`), `${name} must be imported`);
    assert.match(page, new RegExp(`\\b${name}\\(`), `${name} must be called by the page`);
  }
});
