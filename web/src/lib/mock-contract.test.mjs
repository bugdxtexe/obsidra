import { isMockLenient, mockFallback, unhandledMock } from "./mock/mode.ts";
import assert from "node:assert/strict";
import { register } from "node:module";
import test from "node:test";

// The mock handler uses extensionless bundler imports; register the resolve
// hook that retries them with ".ts" so the real handler can run under node.
register(new URL("./mock-loader.mjs", import.meta.url).href, import.meta.url);
const { mockHandle } = await import("./mock/handler.ts");

async function withLenient(value, fn) {
  const previous = process.env.NEXT_PUBLIC_MOCK_LENIENT;
  if (value === undefined) delete process.env.NEXT_PUBLIC_MOCK_LENIENT;
  else process.env.NEXT_PUBLIC_MOCK_LENIENT = value;
  try {
    return await fn();
  } finally {
    if (previous === undefined) delete process.env.NEXT_PUBLIC_MOCK_LENIENT;
    else process.env.NEXT_PUBLIC_MOCK_LENIENT = previous;
  }
}

test("mock leniency is opt-in only, via NEXT_PUBLIC_MOCK_LENIENT=1 (or MOCK_LENIENT=1)", () => {
  assert.equal(isMockLenient({}), false);
  assert.equal(isMockLenient({ NEXT_PUBLIC_MOCK_LENIENT: "1" }), true);
  assert.equal(isMockLenient({ MOCK_LENIENT: "1" }), true);
  assert.equal(isMockLenient({ NEXT_PUBLIC_MOCK_LENIENT: "0" }), false);
  assert.equal(isMockLenient({ NEXT_PUBLIC_MOCK_LENIENT: "true" }), false);
});

test("the lenient fallback keeps the historic shapes: writes ok, collections [], items {}", () => {
  assert.deepEqual(mockFallback("POST", "/nope"), { ok: true });
  assert.deepEqual(mockFallback("DELETE", "/nope/1"), { ok: true });
  assert.deepEqual(mockFallback("GET", "/things"), []);
  assert.deepEqual(mockFallback("GET", "/things/1"), {});
});

test("strict mode throws loudly on an unhandled route; lenient mode falls back", async () => {
  await withLenient(undefined, async () => {
    await assert.rejects(
      () => mockHandle("GET", "/definitely-not-a-mock-route"),
      /unhandled.*GET \/definitely-not-a-mock-route/i,
    );
    await assert.rejects(() => mockHandle("POST", "/definitely-not-a-mock-route"), /unhandled.*POST/i);
  });
  await withLenient("1", async () => {
    assert.deepEqual(await mockHandle("POST", "/definitely-not-a-mock-route"), { ok: true });
    assert.deepEqual(await mockHandle("GET", "/definitely-not-a-mock-routes"), []);
  });
});

test("unhandledMock throws in strict mode and returns the fallback when lenient", () => {
  assert.throws(() => unhandledMock("PUT", "/nope", { lenient: false }), /PUT \/nope/);
  assert.deepEqual(unhandledMock("PUT", "/nope", { lenient: true }), { ok: true });
});

// Contract: every api.* method the UI calls in normal flows must have an
// explicit mock handler. Curated by hand from lib/api.ts (method name -> the
// HTTP method + concrete path it issues, /api prefix stripped as http() does).
// When you add an api method used by a page, add a row here; a missing handler
// now fails loudly instead of silently returning a fake success.
//
// Body is the JSON string http() would send, or null for bodyless calls.
const CONTRACT = [
  ["health", "GET", "/health"],
  ["authStatus", "GET", "/auth/status"],
  ["login", "POST", "/auth/login", '{"username":"demo","password":"demo"}'],
  ["initPassword", "POST", "/auth/init", '{"password":"demo password"}'],
  ["tasks", "GET", "/tasks"],
  ["task", "GET", "/tasks/t-vpn-edge"],
  ["taskCategories", "GET", "/task-categories"],
  ["taskTemplates", "GET", "/task-templates"],
  ["createTask", "POST", "/tasks", '{"description":"demo task"}'],
  ["stats", "GET", "/stats"],
  ["findings", "GET", "/exploration/findings"],
  ["settings", "GET", "/settings"],
  ["setSettings", "PUT", "/settings", "{}"],
  ["agents", "GET", "/agents"],
  ["skills", "GET", "/skills"],
  ["tools", "GET", "/tools"],
  ["llmProfiles", "GET", "/llm/profiles"],
  ["mcpServers", "GET", "/mcp"],
  ["assetCounts", "GET", "/assets/counts"],
  ["usageStats", "GET", "/tokens/usage?days=365"],
  ["tokenStats", "GET", "/exploration/tokens"],
  ["conversationTokens", "GET", "/tokens/conversations"],
  ["interceptPending", "GET", "/intercept/pending"],
  ["interceptHistory", "GET", "/intercept/history"],
  ["interceptTask", "GET", "/intercept/task/t-vpn-edge"],
  ["activity", "GET", "/exploration/activity?task=t-vpn-edge&limit=30"],
  ["activityHistory", "GET", "/exploration/activity/history?task=t-vpn-edge&session=main%3A0&limit=200"],
  ["activityDetail", "GET", "/exploration/activity/1?task=t-vpn-edge"],
  ["mainSessions", "GET", "/exploration/main-sessions?task=t-vpn-edge"],
  ["intentsPage", "GET", "/exploration/intents?task=t-vpn-edge&limit=300&before=0&page=1"],
  ["taskLLMResolution", "GET", "/tasks/t-vpn-edge/llm/resolution"],
  ["chatStatus", "GET", "/tasks/t-vpn-edge/chat/status"],
  ["traffic", "GET", "/traffic?page=0&size=50"],
  ["logsHistory", "GET", "/logs/history?limit=200"],
  ["conversations", "GET", "/conversations"],
  ["companies", "GET", "/companies"],
  ["taskArchives", "GET", "/task-archives?page=1&size=20"],
  ["taskIntentAssets", "GET", "/tasks/t-vpn-edge/intent-assets"],
];

// AUD-WEB-05: Evolution Center / operating-cadence API routes. Each entry is
// one concrete call of the corresponding api.rsiOps method.
const RSI_CONTRACT = [
  ["rsiDashboard", "GET", "/rsi/dashboard", null],
  ["rsiSchedules", "GET", "/rsi/schedules", null],
  ["rsiCreateSchedule", "POST", "/rsi/schedules", '{"name":"demo","cadence":"daily"}'],
  ["rsiUpdateSchedule", "PUT", "/rsi/schedules/1", '{"name":"demo updated","enabled":true}'],
  ["rsiRunSchedule", "POST", "/rsi/schedules/1/run", "{}"],
  ["rsiDeleteSchedule", "DELETE", "/rsi/schedules/1", null],
  ["rsiAlertRules", "GET", "/rsi/alert-rules", null],
  ["rsiCreateAlertRule", "POST", "/rsi/alert-rules", '{"name":"demo","kind":"rollback"}'],
  ["rsiUpdateAlertRule", "PUT", "/rsi/alert-rules/1", '{"name":"demo updated","enabled":true}'],
  ["rsiDeleteAlertRule", "DELETE", "/rsi/alert-rules/1", null],
  ["rsiAlerts", "GET", "/rsi/alerts?status=firing", null],
  ["rsiRetryAlert", "POST", "/rsi/alerts/1/retry", "{}"],
  ["rsiResolveAlert", "POST", "/rsi/alerts/1/resolve", '{"reason":"demo"}'],
  ["rsiMetricDefinitions", "GET", "/rsi/metrics/definitions", null],
  ["rsiAudit", "GET", "/rsi/audit?limit=10", null],
  ["rsiAutomation", "GET", "/rsi/automation", null],
  ["rsiSetPaused", "POST", "/rsi/automation/pause", '{"paused":true,"reason":"demo"}'],
  ["rsiManualSnapshot", "POST", "/rsi/capability/snapshot", '{"days":1,"generated_by":"demo"}'],
  ["rsiSetCriticMode", "PUT", "/rsi/critic/mode", '{"mode":"shadow","reason":"demo"}'],
  ["rsiClassifyRisk", "POST", "/rsi/findings/1/risk-tier", '{"risk_tier":"R2","reason":"demo"}'],
  ["rsiChallengeFinding", "POST", "/rsi/findings/1/challenge", '{"reason":"demo","evidence":"demo"}'],
  ["rsiRecordCounterevidence", "POST", "/rsi/findings/1/counterevidence", '{"reason":"demo","evidence":"demo"}'],
  ["rsiRollbackTarget", "POST", "/rsi/targets/tool-guidance/rollback", '{"reason":"demo"}'],
  ["rsiPromoteCandidate", "POST", "/rsi/candidates/1/transition", '{"to":"promoted","note":"demo"}'],
  ["rsiMemoryProposals", "GET", "/rsi/memory/proposals?status=pending", null],
  ["rsiMemoryProposalAction", "POST", "/rsi/memory/proposals/1/approve", '{"reason":"demo"}'],
  ["rsiCandidates", "GET", "/rsi/candidates", null],
  ["rsiEvaluations", "GET", "/rsi/evaluations?limit=10", null],
  ["rsiTargets", "GET", "/rsi/targets", null],
  ["rsiRollbacks", "GET", "/rsi/rollbacks?limit=10", null],
  ["rsiBlindspots", "GET", "/rsi/blindspots?limit=10", null],
  ["rsiLessons", "GET", "/rsi/lessons?limit=10", null],
  ["rsiSkillEffectiveness", "GET", "/rsi/skills/effectiveness?limit=10", null],
  ["rsiRiskTiers", "GET", "/rsi/risk-tiers", null],
  ["rsiCapabilitySnapshots", "GET", "/rsi/capability?limit=10", null],
  ["rsiKbEntries", "GET", "/rsi/kb?limit=10", null],
  ["rsiLegislation", "GET", "/rsi/legislation?limit=10", null],
  ["rsiLearnings", "GET", "/rsi/learnings?limit=10", null],
  ["rsiCandidateEvidence", "GET", "/rsi/candidates/1/evidence", null],
];

test("Evolution Center mock routes render complete panels and keep rejection errors", async () => {
  await withLenient(undefined, async () => {
    const dashboard = await mockHandle("GET", "/rsi/dashboard", null);
    assert.ok(Array.isArray(dashboard.kpis) && dashboard.kpis.length > 0);
    assert.ok(
      dashboard.kpis.some(
        (kpi) => kpi.metric_key === "cost_per_verified_finding" && kpi.status === "partial" && kpi.value === null,
      ),
      "demo dashboard should exercise the partial/null KPI state",
    );
    assert.ok(Array.isArray(dashboard.snapshots) && dashboard.snapshots.length > 0);

    const capability = await mockHandle("GET", "/rsi/capability?limit=10", null);
    assert.ok(capability.snapshots.length > 0);
    assert.ok(capability.snapshots[0].metrics.findings_by_risk_tier !== undefined);

    const targets = await mockHandle("GET", "/rsi/targets", null);
    assert.ok(targets.targets.some((target) => target.active_version_id !== null));
    const learnings = await mockHandle("GET", "/rsi/learnings?limit=10", null);
    assert.ok(learnings.learnings.some((learning) => typeof learning.line === "string" && learning.line.length > 0));
    const legislation = await mockHandle("GET", "/rsi/legislation?limit=10", null);
    assert.ok(legislation.proposals.some((proposal) => typeof proposal.description === "string"));
    const skills = await mockHandle("GET", "/rsi/skills/effectiveness?limit=10", null);
    assert.ok(skills.skills.some((skill) => typeof skill.score === "number"));
    const metrics = await mockHandle("GET", "/rsi/metrics/definitions", null);
    assert.ok(metrics.metric_definitions.some((metric) => metric.window_rule));

    const proposals = await mockHandle("GET", "/rsi/memory/proposals?status=pending", null);
    assert.ok(proposals.proposals.some((proposal) => JSON.parse(proposal.payload).summary));
    const rejectable = proposals.proposals.at(-1);
    await assert.rejects(
      () => mockHandle("POST", `/rsi/memory/proposals/${rejectable.id}/reject`, '{"reason":"   "}'),
      /reason is required to reject a proposal/,
    );
  });
});

test("every curated api route has an explicit mock handler (no silent fallback)", async () => {
  const missing = [];
  await withLenient(undefined, async () => {
    for (const [apiName, method, path, body] of [...CONTRACT, ...RSI_CONTRACT]) {
      try {
        await mockHandle(method, path, body ?? null);
      } catch (error) {
        missing.push(`api.${apiName} (${method} ${path}): ${error.message}`);
      }
    }
  });
  assert.deepEqual(missing, [], "add a mock handler in lib/mock/handler.ts for each missing route");
});

const TAKEOVER_CONTRACT = [
  ["listBrowserLeases", "GET", "/tasks/t-browser-list/browser/leases", null],
  ["getBrowserTakeover", "GET", "/tasks/t-browser-status/browser/leases/317/takeover", null],
  ["listBrowserTakeoverEvents", "GET", "/tasks/t-browser-events/browser/leases/317/takeover/events?limit=50", null],
  ["startBrowserTakeover", "POST", "/tasks/t-browser-start/browser/leases/317/takeover", "{}"],
  ["pauseBrowserTakeover", "POST", "/tasks/t-browser-pause/browser/leases/317/pause", "{}"],
  ["releaseBrowserTakeover", "POST", "/tasks/t-browser-release/browser/leases/317/release", '{"resume_agent":true}'],
  ["resumeBrowserTakeover", "POST", "/tasks/t-browser-resume/browser/leases/317/resume", "{}"],
  ["recoverBrowserTakeover", "POST", "/tasks/t-browser-recover/browser/leases/317/recover", '{"action":"release"}'],
];

test("every curated browser takeover api route has an explicit mock handler", async () => {
  const missing = [];
  await withLenient(undefined, async () => {
    for (const [apiName, method, path, body] of TAKEOVER_CONTRACT) {
      // Actions that require a live handoff are set up through the same mock
      // routes so the contract exercises realistic state rather than a fake
      // success on a missing takeover.
      if (apiName === "releaseBrowserTakeover" || apiName === "resumeBrowserTakeover") {
        await mockHandle("POST", path.replace(/\/(release|resume)$/, "/takeover"), "{}");
      }
      try {
        await mockHandle(method, path, body ?? null);
      } catch (error) {
        missing.push(`api.${apiName} (${method} ${path}): ${error.message}`);
      }
    }
  });
  assert.deepEqual(missing, [], "add a mock handler in lib/mock/handler.ts for each missing takeover route");
});

test("browser takeover mock flows mirror pause, control, checkpoint release, resume, and recovery", async () => {
  await withLenient(undefined, async () => {
    const task = "t-browser-flow";
    const base = `/tasks/${task}/browser/leases/317`;
    const initial = await mockHandle("GET", `/tasks/${task}/browser/leases`, null);
    assert.equal(initial.leases.length, 1);
    assert.equal(initial.leases[0].takeover, null);
    assert.equal(initial.leases[0].takeover_eligible, true);
    assert.deepEqual(initial.leases[0].capabilities, { storage_state: true, live_control: true });

    const paused = await mockHandle("POST", `${base}/pause`, "{}");
    assert.equal(paused.takeover.state, "operator_paused");
    assert.equal(paused.lease.takeover_eligible, true);
    const controlled = await mockHandle("POST", `${base}/takeover`, "{}");
    assert.equal(controlled.takeover.state, "operator_controlled");
    assert.equal(controlled.takeover.controller, "obsidra");

    const releaseOnly = await mockHandle("POST", `${base}/release`, '{"resume_agent":false}');
    assert.equal(releaseOnly.takeover.state, "operator_paused");
    assert.equal(releaseOnly.agent_active, false);
    assert.equal(releaseOnly.checkpoint_status, "verified");
    assert.ok(releaseOnly.checkpoint_seq > 4);

    const resumed = await mockHandle("POST", `${base}/resume`, "{}");
    assert.equal(resumed.takeover.state, "released");
    assert.equal(resumed.agent_active, true);
    const after = await mockHandle("GET", `/tasks/${task}/browser/leases`, null);
    assert.equal(after.leases[0].takeover, null);

    const events = await mockHandle("GET", `${base}/takeover/events?limit=50`, null);
    assert.ok(events.events.some((event) => event.event === "checkpoint_verified"));
    assert.ok(events.events.some((event) => event.event === "operator_paused"));
    assert.ok(events.events.every((event) => !("metadata" in event)));

    const recover = await mockHandle(
      "POST",
      "/tasks/t-browser-recover-flow/browser/leases/317/recover",
      '{"action":"release"}',
    );
    assert.equal(recover.takeover.state, "operator_paused");
    assert.equal(recover.agent_active, false);
  });
});
