import {
  actionDescriptors,
  formatNumber,
  kpiState,
  mapDashboard,
  PERIODS,
  selectPeriod,
} from "./evolution-center-model.mjs";
import assert from "node:assert/strict";
import test from "node:test";

test("period selection returns RFC3339 windows for 24h/7d/30d", () => {
  const now = new Date("2026-12-17T12:00:00.000Z");
  const p24 = selectPeriod("24h", now);
  assert.equal(p24.to, "2026-12-17T12:00:00.000Z");
  assert.equal(p24.from, "2026-12-16T12:00:00.000Z");
  const p7 = selectPeriod("7d", now);
  assert.equal(p7.from, "2026-12-10T12:00:00.000Z");
  const p30 = selectPeriod("30d", now);
  assert.equal(p30.from, "2026-11-17T12:00:00.000Z");
  // Unknown period falls back to 24h rather than inventing a window.
  assert.equal(selectPeriod("bogus", now).id, "24h");
  assert.equal(PERIODS.length, 3);
});

test("KPI states cover ok, partial, insufficient, empty, error, legacy", () => {
  assert.deepEqual(kpiState({ metric_key: "a", status: "ok", value: 12.5, reason: "" }), {
    kind: "ok",
    label: "OK",
    detail: "",
    value: 12.5,
    display: "12.5",
  });
  const partial = kpiState({ status: "partial", value: 0, reason: "no cost rows" });
  assert.equal(partial.kind, "partial");
  assert.equal(partial.display, "0");
  assert.match(partial.detail, /no cost rows/);
  const partialNull = kpiState({ status: "partial", value: null, reason: "no cost ledger rows" });
  assert.equal(partialNull.kind, "partial");
  assert.equal(partialNull.display, "—");
  assert.match(partialNull.detail, /no cost ledger/);
  const ins = kpiState({ status: "insufficient_data", value: null, reason: "no samples" });
  assert.equal(ins.kind, "insufficient");
  assert.equal(ins.value, null);
  assert.match(ins.detail, /no samples/);
  assert.equal(kpiState({ status: "ok", value: null }).kind, "empty");
  assert.equal(kpiState({ status: "ok", value: "not-a-number" }).kind, "error");
  assert.equal(kpiState(undefined).kind, "legacy");
  assert.equal(kpiState({ status: "ok", value: 1 }, "boom").kind, "error");
  assert.equal(formatNumber(12.5), "12.5");
  assert.equal(formatNumber(10), "10");
  assert.equal(formatNumber(null), "—");
});

test("dashboard mapping preserves honest empty/error/partial states", () => {
  const err = mapDashboard(null, "network down");
  assert.equal(err.state, "error");
  assert.equal(err.automation.paused, false);
  assert.equal(err.kpis.length, 0);

  const empty = mapDashboard(null);
  assert.equal(empty.state, "empty");
  assert.deepEqual(empty.snapshots, []);
  assert.deepEqual(empty.schedules, []);

  const raw = {
    automation: { paused: true, pause_read_error: "", dreamer_mode: "on", critic_mode: "on" },
    kpis: [
      { metric_key: "cost_per_verified_finding", status: "ok", value: 10 },
      { metric_key: "benchmark_lift", status: "partial", value: 0.2, reason: "missing delta" },
      { metric_key: "calibration_brier", status: "insufficient_data", value: null, reason: "no outcomes" },
    ],
    snapshots: [{ id: 1, trigger: "schedule", window_key: "2026-12-17" }],
    schedules: [{ id: 2, name: "daily", enabled: true }],
    alert_rules: [{ id: 3, name: "rollback" }],
    firing_alerts: [{ id: 4, dedupe_key: "rollback:1" }],
    recent_audit: [{ id: 5, action: "schedule.run" }],
    counts: { schedules: 1, firing_alerts: 1 },
    metric_definitions: [{ metric_key: "cost_per_verified_finding", version: 1 }],
    risk_tiers: { tiers: [{ id: "R0" }], counts: { unclassified: 2 } },
  };
  const mapped = mapDashboard(raw);
  assert.equal(mapped.state, "ready");
  assert.equal(mapped.automation.paused, true);
  assert.equal(mapped.automation.dreamerMode, "on");
  assert.equal(mapped.kpis[0].state.kind, "ok");
  assert.equal(mapped.kpis[1].state.kind, "partial");
  assert.equal(mapped.kpis[2].state.kind, "insufficient");
  assert.equal(mapped.snapshots[0].trigger, "schedule");
  assert.equal(mapped.counts.firing_alerts, 1);
  assert.equal(mapped.riskTiers.counts.unclassified, 2);
  const actions = actionDescriptors(mapped);
  assert.equal(actions.find((a) => a.id === "pause").label, "Resume automation");
  assert.equal(actions.find((a) => a.id === "retry-alert").enabled, true);
});

// T130: console mapping/action descriptors only carry allowlisted dashboard fields;
// a sentinel placed in environment/unused payload fields never appears in mapped
// console output.
test("console mapping does not echo an environment sentinel", () => {
  const sentinel = "SENTINEL_CONSOLE_SECRET_9b2e";
  process.env.OBSIDRA_RSI_TEST_SENTINEL = sentinel;
  const mapped = mapDashboard({
    generated_at: "2026-12-17T00:00:00Z",
    automation: { paused: false, dreamer_mode: "off", critic_mode: "shadow" },
    kpis: [{ metric_key: "cost_per_verified_finding", status: "ok", value: 1.25 }],
    snapshots: [{ id: 1, window_key: "2026-12-17", metrics: { findings_created: 2 } }],
    counts: { snapshots: 1 },
  });
  const actions = actionDescriptors(mapped);
  const serialized = JSON.stringify({ mapped, actions });
  assert.equal(serialized.includes(sentinel), false);
  delete process.env.OBSIDRA_RSI_TEST_SENTINEL;
});
