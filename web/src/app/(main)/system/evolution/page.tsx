"use client";

import * as React from "react";

import { PageHeader } from "@/components/page-header";
import { Button } from "@/components/ui/button";
import { api } from "@/lib/api";

type MetricState = "ok" | "partial" | "insufficient" | "empty" | "error" | "legacy";

interface KpiView {
  metric_key: string;
  display_name?: string;
  status?: string;
  value?: number | null;
  reason?: string;
  state?: MetricState;
}

interface DashboardView {
  generated_at?: string;
  automation?: { paused?: boolean; pause_read_error?: string; dreamer_mode?: string; critic_mode?: string };
  kpis?: KpiView[];
  snapshots?: Record<string, unknown>[];
  schedules?: Record<string, unknown>[];
  alert_rules?: Record<string, unknown>[];
  firing_alerts?: Record<string, unknown>[];
  recent_audit?: Record<string, unknown>[];
  counts?: Record<string, number>;
}

function kpiKind(kpi: KpiView | null | undefined): MetricState {
  if (!kpi) return "legacy";
  if (kpi.status === "insufficient_data") return "insufficient";
  if (kpi.value === null || kpi.value === undefined) return "empty";
  if (kpi.status === "partial") return "partial";
  if (Number.isNaN(Number(kpi.value))) return "error";
  return "ok";
}

function kpiLabel(kind: MetricState): string {
  switch (kind) {
    case "ok":
      return "OK";
    case "partial":
      return "Partial";
    case "insufficient":
      return "Insufficient data";
    case "empty":
      return "No value";
    case "error":
      return "Invalid value";
    default:
      return "Legacy / missing";
  }
}

function text(value: unknown, fallback = ""): string {
  if (typeof value === "string") return value;
  if (value === null || value === undefined) return fallback;
  return String(value);
}

function integer(value: unknown, fallback = 0): number {
  const n = Number(value);
  return Number.isFinite(n) ? Math.trunc(n) : fallback;
}

function ruleConfigObject(value: unknown): Record<string, unknown> {
  if (value && typeof value === "object" && !Array.isArray(value)) return value as Record<string, unknown>;
  if (typeof value === "string" && value.trim()) {
    try {
      const parsed = JSON.parse(value) as unknown;
      if (parsed && typeof parsed === "object" && !Array.isArray(parsed)) return parsed as Record<string, unknown>;
    } catch {
      // corrupt config falls back to empty object; server validates what is sent.
    }
  }
  return {};
}

const inputClass = "rounded border px-2 py-1 text-xs";
const FORM_GRID = "grid gap-2 md:grid-cols-2";

export default function EvolutionCenterPage() {
  const [data, setData] = React.useState<DashboardView | null>(null);
  const [error, setError] = React.useState("");
  const [busy, setBusy] = React.useState(false);
  const [message, setMessage] = React.useState("");
  const [proposals, setProposals] = React.useState<Record<string, unknown>[]>([]);

  // Operator action forms (T122).
  const [criticMode, setCriticMode] = React.useState("shadow");
  const [criticReason, setCriticReason] = React.useState("operator mode change");
  const [riskFinding, setRiskFinding] = React.useState("");
  const [riskTier, setRiskTier] = React.useState("R2");
  const [riskReason, setRiskReason] = React.useState("operator classification");
  const [challengeFinding, setChallengeFinding] = React.useState("");
  const [challengeReason, setChallengeReason] = React.useState("operator challenge");
  const [challengeEvidence, setChallengeEvidence] = React.useState("");
  const [promoteCandidate, setPromoteCandidate] = React.useState("");
  const [promoteEvaluation, setPromoteEvaluation] = React.useState("");
  const [promoteNote, setPromoteNote] = React.useState("operator promotion");
  const [rollbackTarget, setRollbackTarget] = React.useState("");
  const [rollbackReason, setRollbackReason] = React.useState("operator rollback");
  const [proposalReason, setProposalReason] = React.useState("operator decision");

  // Schedule / alert rule creation forms.
  const [schedName, setSchedName] = React.useState("");
  const [schedCadence, setSchedCadence] = React.useState("daily");
  const [schedAt, setSchedAt] = React.useState("00:00");
  const [schedTZ, setSchedTZ] = React.useState("UTC");
  const [schedEnabled, setSchedEnabled] = React.useState(false);
  const [ruleName, setRuleName] = React.useState("");
  const [ruleKind, setRuleKind] = React.useState("rollback");
  const [ruleSeverity, setRuleSeverity] = React.useState("warning");
  const [ruleCooldown, setRuleCooldown] = React.useState("3600");
  const [ruleMetric, setRuleMetric] = React.useState("");
  const [ruleMaxDrop, setRuleMaxDrop] = React.useState("0.2");
  const [ruleEnabled, setRuleEnabled] = React.useState(false);

  const load = React.useCallback(async () => {
    setError("");
    try {
      const raw = (await api.rsiOps.dashboard()) as unknown as DashboardView;
      setData(raw);
    } catch (e) {
      setError(e instanceof Error ? e.message : "Failed to load Evolution Center");
      setData(null);
    }
  }, []);

  React.useEffect(() => {
    void load();
  }, [load]);

  React.useEffect(() => {
    const mode = data?.automation?.critic_mode;
    if (mode) setCriticMode(mode);
  }, [data]);

  const paused = data?.automation?.paused === true;

  const run = async (fn: () => Promise<unknown>, okMessage: string) => {
    setBusy(true);
    try {
      await fn();
      setMessage(okMessage);
      await load();
    } catch (e) {
      setMessage(e instanceof Error ? e.message : "Action failed");
    } finally {
      setBusy(false);
    }
  };

  const togglePause = () =>
    run(
      () => api.rsiOps.setPaused(!paused, paused ? "operator resumed automation" : "operator paused automation"),
      paused ? "Automation resumed" : "Automation paused",
    );

  const takeSnapshot = () => run(() => api.rsiOps.manualSnapshot(1, "operator"), "Manual snapshot created");
  const retryAlert = (id: number) => run(() => api.rsiOps.retryAlert(id), `Alert ${id} delivery retry queued`);
  const resolveAlert = (id: number) =>
    run(() => api.rsiOps.resolveAlert(id, "resolved from console"), `Alert ${id} resolved`);

  const loadProposals = async () => {
    try {
      const res = await api.rsiOps.memoryProposals("pending");
      setProposals(res.proposals || []);
      setMessage(`Loaded ${res.proposals?.length || 0} pending memory proposal(s)`);
    } catch (e) {
      setMessage(e instanceof Error ? e.message : "Load memory proposals failed");
    }
  };

  const applyCriticMode = () =>
    run(() => api.rsiOps.setCriticMode(criticMode, criticReason), `Critic mode set to ${criticMode}`);

  const classifyRisk = () => {
    const id = integer(riskFinding);
    if (id <= 0) {
      setMessage("Finding id must be a positive integer");
      return;
    }
    void run(() => api.rsiOps.classifyRisk(id, riskTier, riskReason), `Finding ${id} classified as ${riskTier}`);
  };

  const submitChallenge = () => {
    const id = integer(challengeFinding);
    if (id <= 0) {
      setMessage("Finding id must be a positive integer");
      return;
    }
    void run(
      () => api.rsiOps.challengeFinding(id, challengeReason, challengeEvidence),
      `Challenge submitted for finding ${id}`,
    );
  };

  const promote = () => {
    const id = integer(promoteCandidate);
    const evalID = integer(promoteEvaluation);
    if (id <= 0 || evalID <= 0) {
      setMessage("Candidate id and evaluation id must be positive integers");
      return;
    }
    void run(
      () =>
        api.rsiOps.promoteCandidate(id, {
          to: "promoted",
          decided_by: "operator",
          evaluation_id: evalID,
          note: promoteNote,
        }),
      `Candidate ${id} promoted (evaluation ${evalID})`,
    );
  };

  const rollback = () => {
    const target = rollbackTarget.trim();
    if (!target) {
      setMessage("Rollback target is required");
      return;
    }
    void run(() => api.rsiOps.rollbackTarget(target, rollbackReason), `Rollback requested for ${target}`);
  };

  const actOnProposal = (id: number, action: "approve" | "reject" | "withdraw") =>
    run(() => api.rsiOps.memoryProposalAction(id, action, proposalReason), `Proposal ${id} ${action}d`).then(() =>
      loadProposals(),
    );

  const createSchedule = () => {
    const name = schedName.trim();
    if (!name) {
      setMessage("Schedule name is required");
      return;
    }
    void run(
      () =>
        api.rsiOps.createSchedule({
          name,
          kind: "capability_snapshot",
          cadence: schedCadence,
          at_time: schedAt,
          day_of_week: 1,
          timezone: schedTZ.trim() || "UTC",
          window_days: 1,
          enabled: schedEnabled,
        }),
      `Schedule "${name}" created`,
    );
  };

  const toggleSchedule = (row: Record<string, unknown>, enabled: boolean) =>
    run(
      () =>
        api.rsiOps.updateSchedule(integer(row.id), {
          name: text(row.name),
          kind: text(row.kind, "capability_snapshot"),
          cadence: text(row.cadence, "daily"),
          at_time: text(row.at_time, "00:00"),
          day_of_week: integer(row.day_of_week, 1),
          timezone: text(row.timezone, "UTC"),
          window_days: integer(row.window_days, 1),
          enabled,
        }),
      `Schedule ${text(row.name)} ${enabled ? "enabled" : "disabled"}`,
    );

  const runSchedule = (row: Record<string, unknown>) =>
    run(() => api.rsiOps.runSchedule(integer(row.id)), `Schedule ${text(row.name)} ran`);
  const deleteSchedule = (row: Record<string, unknown>) =>
    run(() => api.rsiOps.deleteSchedule(integer(row.id)), `Schedule ${text(row.name)} deleted`);

  const createRule = () => {
    const name = ruleName.trim();
    if (!name) {
      setMessage("Alert rule name is required");
      return;
    }
    const config: Record<string, unknown> = {};
    if (ruleMetric.trim()) {
      config.metric = ruleMetric.trim();
      config.max_drop = Number(ruleMaxDrop) || 0.2;
    }
    void run(
      () =>
        api.rsiOps.createAlertRule({
          name,
          kind: ruleKind,
          severity: ruleSeverity,
          config,
          cooldown_seconds: integer(ruleCooldown, 3600),
          channel_ids: [],
          enabled: ruleEnabled,
        }),
      `Alert rule "${name}" created`,
    );
  };

  const toggleRule = (row: Record<string, unknown>, enabled: boolean) =>
    run(
      () =>
        api.rsiOps.updateAlertRule(integer(row.id), {
          name: text(row.name),
          kind: text(row.kind, "rollback"),
          severity: text(row.severity, "warning"),
          config: ruleConfigObject(row.config),
          cooldown_seconds: integer(row.cooldown_seconds, 3600),
          channel_ids: Array.isArray(row.channel_ids) ? row.channel_ids : [],
          enabled,
        }),
      `Alert rule ${text(row.name)} ${enabled ? "enabled" : "disabled"}`,
    );

  const deleteRule = (row: Record<string, unknown>) =>
    run(() => api.rsiOps.deleteAlertRule(integer(row.id)), `Alert rule ${text(row.name)} deleted`);

  return (
    <div className="flex h-full flex-col gap-4 p-4">
      <PageHeader
        title="Evolution Center"
        description="RSI capability, evaluation, memory and operating cadence. Advisory data only; operator controls are audited."
      />
      <div className="flex flex-wrap items-center gap-2">
        <Button variant="outline" onClick={() => void load()} disabled={busy}>
          Refresh
        </Button>
        <Button variant={paused ? "default" : "outline"} onClick={() => void togglePause()} disabled={busy}>
          {paused ? "Resume automation" : "Pause automation"}
        </Button>
        <Button variant="outline" onClick={() => void takeSnapshot()} disabled={busy}>
          Take manual snapshot
        </Button>
        <span className="text-muted-foreground text-xs">
          Dreamer: {data?.automation?.dreamer_mode || "off"} · Critic: {data?.automation?.critic_mode || "shadow"}
          {paused ? " · Automation paused" : ""}
        </span>
      </div>
      {message && <div className="rounded border p-2 text-sm">{message}</div>}
      {error && (
        <div className="rounded border border-red-500/40 p-3 text-sm text-red-500">
          {error} —{" "}
          <button type="button" className="underline" onClick={() => void load()}>
            retry
          </button>
        </div>
      )}
      {!data && !error && <div className="text-muted-foreground text-sm">Loading Evolution Center…</div>}
      {data && (
        <>
          {data.automation?.pause_read_error && (
            <div className="rounded border border-amber-500/40 p-2 text-xs text-amber-600">
              {data.automation.pause_read_error}
            </div>
          )}
          <section>
            <h2 className="mb-2 text-sm font-semibold">KPIs</h2>
            <div className="grid gap-3 md:grid-cols-3 lg:grid-cols-5">
              {(data.kpis || []).map((kpi) => {
                const kind = kpiKind(kpi);
                return (
                  <div key={kpi.metric_key} className="rounded border p-3">
                    <div className="text-muted-foreground text-xs">{kpi.display_name || kpi.metric_key}</div>
                    <div className="mt-1 text-lg font-semibold">
                      {(kind === "ok" || kind === "partial") && kpi.value !== null && kpi.value !== undefined
                        ? String(kpi.value)
                        : "—"}
                    </div>
                    <div className="text-xs">{kpiLabel(kind)}</div>
                    {kpi.reason && <div className="text-muted-foreground mt-1 text-xs">{kpi.reason}</div>}
                  </div>
                );
              })}
              {(data.kpis || []).length === 0 && (
                <div className="text-muted-foreground text-sm">No KPI definitions returned (legacy/empty).</div>
              )}
            </div>
          </section>

          <section className="rounded border p-3">
            <h2 className="mb-2 text-sm font-semibold">Operator actions</h2>
            <div className={FORM_GRID}>
              <div className="rounded border p-2">
                <h3 className="mb-1 text-xs font-semibold">Critic mode</h3>
                <div className="flex flex-wrap items-center gap-2">
                  <select
                    aria-label="Critic mode"
                    className={inputClass}
                    value={criticMode}
                    onChange={(e) => setCriticMode(e.target.value)}
                  >
                    <option value="off">off</option>
                    <option value="shadow">shadow</option>
                    <option value="on">on</option>
                  </select>
                  <input
                    aria-label="Critic mode reason"
                    className={inputClass}
                    value={criticReason}
                    onChange={(e) => setCriticReason(e.target.value)}
                    placeholder="reason"
                  />
                  <Button
                    variant="outline"
                    className="h-7 px-2 text-xs"
                    disabled={busy}
                    onClick={() => applyCriticMode()}
                  >
                    Set mode
                  </Button>
                </div>
              </div>
              <div className="rounded border p-2">
                <h3 className="mb-1 text-xs font-semibold">Risk tier classification</h3>
                <div className="flex flex-wrap items-center gap-2">
                  <input
                    aria-label="Finding id"
                    className={`${inputClass} w-20`}
                    value={riskFinding}
                    onChange={(e) => setRiskFinding(e.target.value)}
                    placeholder="finding id"
                  />
                  <select
                    aria-label="Risk tier"
                    className={inputClass}
                    value={riskTier}
                    onChange={(e) => setRiskTier(e.target.value)}
                  >
                    {["R0", "R1", "R2", "R3", "R4"].map((tier) => (
                      <option key={tier} value={tier}>
                        {tier}
                      </option>
                    ))}
                  </select>
                  <input
                    aria-label="Risk tier reason"
                    className={inputClass}
                    value={riskReason}
                    onChange={(e) => setRiskReason(e.target.value)}
                    placeholder="reason"
                  />
                  <Button variant="outline" className="h-7 px-2 text-xs" disabled={busy} onClick={() => classifyRisk()}>
                    Classify
                  </Button>
                </div>
              </div>
              <div className="rounded border p-2">
                <h3 className="mb-1 text-xs font-semibold">Critic challenge</h3>
                <div className="flex flex-wrap items-center gap-2">
                  <input
                    aria-label="Challenge finding id"
                    className={`${inputClass} w-20`}
                    value={challengeFinding}
                    onChange={(e) => setChallengeFinding(e.target.value)}
                    placeholder="finding id"
                  />
                  <input
                    aria-label="Challenge reason"
                    className={inputClass}
                    value={challengeReason}
                    onChange={(e) => setChallengeReason(e.target.value)}
                    placeholder="reason"
                  />
                  <input
                    aria-label="Challenge evidence"
                    className={inputClass}
                    value={challengeEvidence}
                    onChange={(e) => setChallengeEvidence(e.target.value)}
                    placeholder="evidence (untrusted text)"
                  />
                  <Button
                    variant="outline"
                    className="h-7 px-2 text-xs"
                    disabled={busy}
                    onClick={() => submitChallenge()}
                  >
                    Challenge
                  </Button>
                </div>
              </div>
              <div className="rounded border p-2">
                <h3 className="mb-1 text-xs font-semibold">Promote candidate</h3>
                <div className="flex flex-wrap items-center gap-2">
                  <input
                    aria-label="Candidate id"
                    className={`${inputClass} w-20`}
                    value={promoteCandidate}
                    onChange={(e) => setPromoteCandidate(e.target.value)}
                    placeholder="candidate id"
                  />
                  <input
                    aria-label="Evaluation id"
                    className={`${inputClass} w-20`}
                    value={promoteEvaluation}
                    onChange={(e) => setPromoteEvaluation(e.target.value)}
                    placeholder="eval id"
                  />
                  <input
                    aria-label="Promotion note"
                    className={inputClass}
                    value={promoteNote}
                    onChange={(e) => setPromoteNote(e.target.value)}
                    placeholder="note"
                  />
                  <Button variant="outline" className="h-7 px-2 text-xs" disabled={busy} onClick={() => promote()}>
                    Promote
                  </Button>
                </div>
              </div>
              <div className="rounded border p-2">
                <h3 className="mb-1 text-xs font-semibold">Rollback target</h3>
                <div className="flex flex-wrap items-center gap-2">
                  <input
                    aria-label="Rollback target"
                    className={inputClass}
                    value={rollbackTarget}
                    onChange={(e) => setRollbackTarget(e.target.value)}
                    placeholder="target (e.g. tool-guidance)"
                  />
                  <input
                    aria-label="Rollback reason"
                    className={inputClass}
                    value={rollbackReason}
                    onChange={(e) => setRollbackReason(e.target.value)}
                    placeholder="reason"
                  />
                  <Button variant="outline" className="h-7 px-2 text-xs" disabled={busy} onClick={() => rollback()}>
                    Rollback
                  </Button>
                </div>
              </div>
              <div className="rounded border p-2">
                <h3 className="mb-1 text-xs font-semibold">Memory proposals (pending)</h3>
                <div className="flex flex-wrap items-center gap-2">
                  <input
                    aria-label="Proposal decision reason"
                    className={inputClass}
                    value={proposalReason}
                    onChange={(e) => setProposalReason(e.target.value)}
                    placeholder="decision reason"
                  />
                  <Button
                    variant="outline"
                    className="h-7 px-2 text-xs"
                    disabled={busy}
                    onClick={() => void loadProposals()}
                  >
                    Load pending
                  </Button>
                </div>
                {proposals.map((pr) => {
                  const id = integer(pr.id);
                  return (
                    <div key={id} className="flex items-center justify-between border-b py-1 text-xs last:border-b-0">
                      <span>
                        #{id} · {text(pr.kind)} · {text(pr.summary || pr.claim_text || pr.target)}
                      </span>
                      <span className="flex gap-1">
                        <Button
                          variant="outline"
                          className="h-6 px-2 text-xs"
                          disabled={busy}
                          onClick={() => void actOnProposal(id, "approve")}
                        >
                          Approve
                        </Button>
                        <Button
                          variant="outline"
                          className="h-6 px-2 text-xs"
                          disabled={busy}
                          onClick={() => void actOnProposal(id, "reject")}
                        >
                          Reject
                        </Button>
                        <Button
                          variant="outline"
                          className="h-6 px-2 text-xs"
                          disabled={busy}
                          onClick={() => void actOnProposal(id, "withdraw")}
                        >
                          Withdraw
                        </Button>
                      </span>
                    </div>
                  );
                })}
              </div>
            </div>
          </section>

          <section className="rounded border p-3">
            <h2 className="mb-2 text-sm font-semibold">Schedules ({data.schedules?.length || 0})</h2>
            <div className="mb-2 flex flex-wrap items-center gap-2">
              <input
                aria-label="Schedule name"
                className={inputClass}
                value={schedName}
                onChange={(e) => setSchedName(e.target.value)}
                placeholder="schedule name"
              />
              <select
                aria-label="Schedule cadence"
                className={inputClass}
                value={schedCadence}
                onChange={(e) => setSchedCadence(e.target.value)}
              >
                <option value="daily">daily</option>
                <option value="weekly">weekly</option>
              </select>
              <input
                aria-label="Schedule at time"
                className={`${inputClass} w-20`}
                value={schedAt}
                onChange={(e) => setSchedAt(e.target.value)}
                placeholder="HH:MM"
              />
              <input
                aria-label="Schedule timezone"
                className={`${inputClass} w-28`}
                value={schedTZ}
                onChange={(e) => setSchedTZ(e.target.value)}
                placeholder="UTC"
              />
              <label className="flex items-center gap-1 text-xs">
                <input type="checkbox" checked={schedEnabled} onChange={(e) => setSchedEnabled(e.target.checked)} />
                enabled
              </label>
              <Button variant="outline" className="h-7 px-2 text-xs" disabled={busy} onClick={() => createSchedule()}>
                Create schedule
              </Button>
            </div>
            {(data.schedules || []).map((s, i) => {
              const id = integer(s.id);
              return (
                <div
                  key={id || i}
                  className="flex flex-wrap items-center justify-between gap-2 border-b py-1 text-xs last:border-b-0"
                >
                  <span>
                    #{id} · {text(s.name)} · {text(s.cadence)} {text(s.at_time)} {text(s.timezone)} ·{" "}
                    {s.enabled ? "enabled" : "disabled"}
                    {text(s.last_error) ? ` · error: ${text(s.last_error)}` : ""}
                  </span>
                  <span className="flex gap-1">
                    <Button
                      variant="outline"
                      className="h-6 px-2 text-xs"
                      disabled={busy}
                      onClick={() => void runSchedule(s)}
                    >
                      Run now
                    </Button>
                    <Button
                      variant="outline"
                      className="h-6 px-2 text-xs"
                      disabled={busy}
                      onClick={() => void toggleSchedule(s, !(s.enabled === true))}
                    >
                      {s.enabled ? "Disable" : "Enable"}
                    </Button>
                    <Button
                      variant="outline"
                      className="h-6 px-2 text-xs"
                      disabled={busy}
                      onClick={() => void deleteSchedule(s)}
                    >
                      Delete
                    </Button>
                  </span>
                </div>
              );
            })}
            {(data.schedules || []).length === 0 && (
              <div className="text-muted-foreground text-xs">No schedules configured.</div>
            )}
          </section>

          <section className="rounded border p-3">
            <h2 className="mb-2 text-sm font-semibold">Alert rules ({data.alert_rules?.length || 0})</h2>
            <div className="mb-2 flex flex-wrap items-center gap-2">
              <input
                aria-label="Alert rule name"
                className={inputClass}
                value={ruleName}
                onChange={(e) => setRuleName(e.target.value)}
                placeholder="rule name"
              />
              <select
                aria-label="Alert rule kind"
                className={inputClass}
                value={ruleKind}
                onChange={(e) => setRuleKind(e.target.value)}
              >
                {[
                  "rollback",
                  "evaluation_regressed",
                  "budget_exhausted",
                  "schedule_failed",
                  "task_failed",
                  "capability_drop",
                ].map((kind) => (
                  <option key={kind} value={kind}>
                    {kind}
                  </option>
                ))}
              </select>
              <select
                aria-label="Alert rule severity"
                className={inputClass}
                value={ruleSeverity}
                onChange={(e) => setRuleSeverity(e.target.value)}
              >
                <option value="info">info</option>
                <option value="warning">warning</option>
                <option value="critical">critical</option>
              </select>
              <input
                aria-label="Alert rule cooldown"
                className={`${inputClass} w-20`}
                value={ruleCooldown}
                onChange={(e) => setRuleCooldown(e.target.value)}
                placeholder="cooldown"
              />
              <input
                aria-label="Alert rule metric"
                className={inputClass}
                value={ruleMetric}
                onChange={(e) => setRuleMetric(e.target.value)}
                placeholder="capability_drop metric (optional)"
              />
              <input
                aria-label="Alert rule max drop"
                className={`${inputClass} w-20`}
                value={ruleMaxDrop}
                onChange={(e) => setRuleMaxDrop(e.target.value)}
                placeholder="max drop"
              />
              <label className="flex items-center gap-1 text-xs">
                <input type="checkbox" checked={ruleEnabled} onChange={(e) => setRuleEnabled(e.target.checked)} />
                enabled
              </label>
              <Button variant="outline" className="h-7 px-2 text-xs" disabled={busy} onClick={() => createRule()}>
                Create alert rule
              </Button>
            </div>
            {(data.alert_rules || []).map((r, i) => {
              const id = integer(r.id);
              return (
                <div
                  key={id || i}
                  className="flex flex-wrap items-center justify-between gap-2 border-b py-1 text-xs last:border-b-0"
                >
                  <span>
                    #{id} · {text(r.name)} · {text(r.kind)} · {text(r.severity, "warning")} · cooldown{" "}
                    {integer(r.cooldown_seconds)}s · {r.enabled ? "enabled" : "disabled"}
                  </span>
                  <span className="flex gap-1">
                    <Button
                      variant="outline"
                      className="h-6 px-2 text-xs"
                      disabled={busy}
                      onClick={() => void toggleRule(r, !(r.enabled === true))}
                    >
                      {r.enabled ? "Disable" : "Enable"}
                    </Button>
                    <Button
                      variant="outline"
                      className="h-6 px-2 text-xs"
                      disabled={busy}
                      onClick={() => void deleteRule(r)}
                    >
                      Delete
                    </Button>
                  </span>
                </div>
              );
            })}
            {(data.alert_rules || []).length === 0 && (
              <div className="text-muted-foreground text-xs">No alert rules configured.</div>
            )}
          </section>

          <section className="grid gap-4 md:grid-cols-2">
            <div className="rounded border p-3">
              <h2 className="mb-2 text-sm font-semibold">Capability snapshots ({data.snapshots?.length || 0})</h2>
              {(data.snapshots || []).slice(0, 5).map((s, i) => (
                <div key={String(s.id ?? i)} className="border-b py-1 text-xs last:border-b-0">
                  #{String(s.id ?? "?")} · {String(s.trigger || "manual")} · {String(s.window_key || "—")} ·{" "}
                  {String(s.generated_by || "")}
                </div>
              ))}
              {(data.snapshots || []).length === 0 && (
                <div className="text-muted-foreground text-xs">No snapshots yet.</div>
              )}
            </div>
            <div className="rounded border p-3">
              <h2 className="mb-2 text-sm font-semibold">Firing alerts ({data.firing_alerts?.length || 0})</h2>
              {(data.firing_alerts || []).map((a, i) => {
                const id = integer(a.id);
                return (
                  <div
                    key={id || i}
                    className="flex items-center justify-between border-b py-1 text-xs last:border-b-0"
                  >
                    <span>
                      {String(a.severity || "warning")} · {String(a.dedupe_key || "")}
                    </span>
                    <span className="flex gap-1">
                      <Button
                        variant="outline"
                        className="h-6 px-2 text-xs"
                        disabled={busy}
                        onClick={() => void retryAlert(id)}
                      >
                        Retry
                      </Button>
                      <Button
                        variant="outline"
                        className="h-6 px-2 text-xs"
                        disabled={busy}
                        onClick={() => void resolveAlert(id)}
                      >
                        Resolve
                      </Button>
                    </span>
                  </div>
                );
              })}
              {(data.firing_alerts || []).length === 0 && (
                <div className="text-muted-foreground text-xs">No firing alerts.</div>
              )}
            </div>
            <div className="rounded border p-3 md:col-span-2">
              <h2 className="mb-2 text-sm font-semibold">Recent audit</h2>
              {(data.recent_audit || []).slice(0, 8).map((a, i) => (
                <div key={String(a.id ?? i)} className="border-b py-1 text-xs last:border-b-0">
                  {String(a.action || "")} · {String(a.object_kind || "")}/{String(a.object_id || "")} ·{" "}
                  {String(a.actor || "")}
                </div>
              ))}
              {(data.recent_audit || []).length === 0 && (
                <div className="text-muted-foreground text-xs">No audit rows yet.</div>
              )}
            </div>
          </section>
        </>
      )}
    </div>
  );
}
