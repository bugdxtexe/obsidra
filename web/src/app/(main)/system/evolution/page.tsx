"use client";

import * as React from "react";

import { PageHeader } from "@/components/page-header";
import EvolutionCapabilityTrend from "@/components/rsi/evolution-capability-trend";
import {
  kpiState,
  mapLegislationProposal,
  mapMemoryProposal,
  mapMetricDefinition,
  mapRollback,
  mapSkillEffectiveness,
  mapStrategyTarget,
  mapTargetLearning,
  proposalActionDoneMessage,
  runOperatorAction,
} from "@/components/rsi/evolution-center-model";
import { Button } from "@/components/ui/button";
import { api } from "@/lib/api";

interface KpiView {
  metric_key: string;
  display_name?: string;
  status?: string;
  value?: number | null;
  reason?: string;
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

interface PanelData {
  candidates: Record<string, unknown>[];
  evaluations: Record<string, unknown>[];
  targets: Record<string, unknown>[];
  rollbacks: Record<string, unknown>[];
  blindspots: Record<string, unknown>[];
  lessons: Record<string, unknown>[];
  skills: Record<string, unknown>[];
  riskCounts: Record<string, number>;
  riskAdvisory: boolean;
  snapshots: Record<string, unknown>[];
  kbEntries: Record<string, unknown>[];
  legislation: Record<string, unknown>[];
  learnings: Record<string, unknown>[];
  metricDefs: Record<string, unknown>[];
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
  const [panelNote, setPanelNote] = React.useState("");
  const [panels, setPanels] = React.useState<PanelData>({
    candidates: [],
    evaluations: [],
    targets: [],
    rollbacks: [],
    blindspots: [],
    lessons: [],
    skills: [],
    riskCounts: {},
    riskAdvisory: true,
    snapshots: [],
    kbEntries: [],
    legislation: [],
    learnings: [],
    metricDefs: [],
  });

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
  const [candidateEvidence, setCandidateEvidence] = React.useState<{
    id: number;
    data: Record<string, unknown>;
  } | null>(null);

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

  const loadPanels = React.useCallback(async () => {
    const failures: string[] = [];
    const safe = async <T,>(name: string, p: Promise<T>, fallback: T): Promise<T> => {
      try {
        return await p;
      } catch {
        failures.push(name);
        return fallback;
      }
    };
    const [c, e, t, r, b, l, sk, rt, snaps, kb, leg, lrn, defs] = await Promise.all([
      safe("candidates", api.rsiOps.candidates(), { candidates: [] }),
      safe("evaluations", api.rsiOps.evaluations(), { evaluations: [] }),
      safe("targets", api.rsiOps.targets(), { targets: [] }),
      safe("rollbacks", api.rsiOps.rollbacks(), { rollbacks: [] }),
      safe("blindspots", api.rsiOps.blindspots(), { blindspots: [] }),
      safe("lessons", api.rsiOps.lessons(), { lessons: [] }),
      safe("skill effectiveness", api.rsiOps.skillEffectiveness(), { skills: [] }),
      safe("risk tiers", api.rsiOps.riskTiers(), { tiers: [], counts: {}, advisory_only: true }),
      safe("capability snapshots", api.rsiOps.capabilitySnapshots(), { snapshots: [] }),
      safe("kb", api.rsiOps.kbEntries(), { entries: [] }),
      safe("legislation", api.rsiOps.legislation(), { proposals: [] }),
      safe("learnings", api.rsiOps.learnings(), { learnings: [] }),
      safe("metric definitions", api.rsiOps.metricDefinitions(), { metric_definitions: [] }),
    ]);
    setPanels({
      candidates: c.candidates || [],
      evaluations: e.evaluations || [],
      targets: t.targets || [],
      rollbacks: r.rollbacks || [],
      blindspots: b.blindspots || [],
      lessons: l.lessons || [],
      skills: sk.skills || [],
      riskCounts: rt.counts || {},
      riskAdvisory: rt.advisory_only !== false,
      snapshots: snaps.snapshots || [],
      kbEntries: kb.entries || [],
      legislation: leg.proposals || [],
      learnings: lrn.learnings || [],
      metricDefs: defs.metric_definitions || [],
    });
    setPanelNote(failures.length ? `Some panels unavailable: ${failures.join(", ")}` : "");
  }, []);

  const load = React.useCallback(async () => {
    setError("");
    try {
      const raw = (await api.rsiOps.dashboard()) as unknown as DashboardView;
      setData(raw);
      await loadPanels();
    } catch (e) {
      setError(e instanceof Error ? e.message : "Failed to load Evolution Center");
      setData(null);
    }
  }, [loadPanels]);

  React.useEffect(() => {
    void load();
  }, [load]);

  React.useEffect(() => {
    const mode = data?.automation?.critic_mode;
    if (mode) setCriticMode(mode);
  }, [data]);

  const paused = data?.automation?.paused === true;

  const run = async (fn: () => Promise<unknown>, okMessage: string): Promise<boolean> => {
    setBusy(true);
    try {
      return await runOperatorAction({
        action: fn,
        okMessage,
        onMessage: setMessage,
        reload: load,
      });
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

  const loadProposals = async (announce = true) => {
    try {
      const res = await api.rsiOps.memoryProposals("pending");
      setProposals(res.proposals || []);
      if (announce) setMessage(`Loaded ${res.proposals?.length || 0} pending memory proposal(s)`);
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

  const actOnProposal = async (id: number, action: "approve" | "reject" | "withdraw") => {
    const ok = await run(
      () => api.rsiOps.memoryProposalAction(id, action, proposalReason),
      proposalActionDoneMessage(id, action),
    );
    if (ok) await loadProposals(false);
  };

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

  const showCandidateEvidence = async (id: number) => {
    try {
      const res = await api.rsiOps.candidateEvidence(id);
      setCandidateEvidence({ id, data: res as Record<string, unknown> });
    } catch (e) {
      setMessage(e instanceof Error ? e.message : `Failed to load evidence for candidate ${id}`);
    }
  };

  const evidenceView = React.useMemo(() => {
    if (!candidateEvidence) return null;
    const data = candidateEvidence.data as {
      benchmark_evidence?: { verified?: boolean; refs?: Record<string, unknown>[]; errors?: string[] };
      snapshots?: Record<string, unknown>[];
    };
    const be = data.benchmark_evidence || {};
    return {
      id: candidateEvidence.id,
      verified: be.verified === true,
      refs: Array.isArray(be.refs) ? be.refs : [],
      errors: Array.isArray(be.errors) ? be.errors : [],
      snapshots: Array.isArray(data.snapshots) ? data.snapshots : [],
    };
  }, [candidateEvidence]);

  const trendPoints = React.useMemo(
    () =>
      [...panels.snapshots].reverse().map((s) => {
        const m = (s.metrics && typeof s.metrics === "object" ? s.metrics : {}) as Record<string, unknown>;
        return {
          label: (text(s.window_key) || text(s.window_end) || `#${integer(s.id)}`).slice(0, 16),
          findings: integer(m.findings_created),
          tasks: integer(m.tasks_created),
          lessons: integer(m.lessons_created),
        };
      }),
    [panels.snapshots],
  );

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
                const state = kpiState(kpi);
                return (
                  <div key={kpi.metric_key} className="rounded border p-3">
                    <div className="text-muted-foreground text-xs">{kpi.display_name || kpi.metric_key}</div>
                    <div className="mt-1 text-lg font-semibold">{state.display ?? "—"}</div>
                    <div className="text-xs">{state.label}</div>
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
                {proposals.map((pr, i) => {
                  const proposal = mapMemoryProposal(pr);
                  const id = integer(proposal.id);
                  return (
                    <div
                      key={id || i}
                      className="flex items-center justify-between border-b py-1 text-xs last:border-b-0"
                    >
                      <span>
                        #{id} · {proposal.kind} · {proposal.summary || "—"}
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

          <section className="grid gap-4 md:grid-cols-2">
            <div className="rounded border p-3">
              <h2 className="mb-2 text-sm font-semibold">Risk tiers (advisory only)</h2>
              {panels.riskAdvisory && (
                <div className="text-muted-foreground mb-1 text-xs">
                  Advisory projection; never changes scope, egress or proof gates.
                </div>
              )}
              <div className="flex flex-wrap gap-2 text-xs">
                {["R0", "R1", "R2", "R3", "R4", "unclassified"].map((tier) => (
                  <span key={tier} className="rounded border px-2 py-0.5">
                    {tier}: {panels.riskCounts[tier] ?? 0}
                  </span>
                ))}
              </div>
            </div>
            <div className="rounded border p-3">
              <h2 className="mb-2 text-sm font-semibold">Capability trend</h2>
              <EvolutionCapabilityTrend points={trendPoints} />
            </div>
            <div className="rounded border p-3">
              <h2 className="mb-2 text-sm font-semibold">Capability history ({panels.snapshots.length})</h2>
              {panels.snapshots.map((s, i) => {
                const metrics = (s.metrics && typeof s.metrics === "object" ? s.metrics : {}) as Record<
                  string,
                  unknown
                >;
                const risk = (metrics.findings_by_risk_tier || {}) as Record<string, unknown>;
                return (
                  <div key={String(s.id ?? i)} className="border-b py-1 text-xs last:border-b-0">
                    #{integer(s.id)} · {text(s.window_key, "—")} · findings {integer(metrics.findings_created)} · tasks{" "}
                    {integer(metrics.tasks_created)} · risk{" "}
                    {Object.keys(risk).length
                      ? Object.entries(risk)
                          .map(([k, v]) => `${k}:${v}`)
                          .join(" ")
                      : "—"}
                  </div>
                );
              })}
              {panels.snapshots.length === 0 && (
                <div className="text-muted-foreground text-xs">No snapshots yet (empty or unavailable).</div>
              )}
            </div>
            <div className="rounded border p-3">
              <h2 className="mb-2 text-sm font-semibold">Candidate registry ({panels.candidates.length})</h2>
              {panels.candidates.slice(0, 10).map((c, i) => (
                <div
                  key={String(c.id ?? i)}
                  className="flex items-center justify-between gap-2 border-b py-1 text-xs last:border-b-0"
                >
                  <span>
                    #{integer(c.id)} · {text(c.title, "untitled")} · {text(c.status, "proposed")} ·{" "}
                    {text(c.target, "—")}
                  </span>
                  <Button
                    variant="outline"
                    className="h-6 px-2 text-xs"
                    disabled={busy}
                    onClick={() => void showCandidateEvidence(integer(c.id))}
                  >
                    Evidence
                  </Button>
                </div>
              ))}
              {panels.candidates.length === 0 && (
                <div className="text-muted-foreground text-xs">No candidates (empty or unavailable).</div>
              )}
              {evidenceView && (
                <div className="mt-2 rounded border p-2">
                  <div className="mb-1 text-xs font-semibold">
                    Candidate #{evidenceView.id} evidence · {evidenceView.verified ? "verified" : "unverified"} ·{" "}
                    {evidenceView.refs.length} ref(s) · {evidenceView.snapshots.length} snapshot(s)
                  </div>
                  {evidenceView.refs.map((ref, idx) => (
                    <div key={String(ref.run_key ?? idx)} className="border-b py-1 text-xs last:border-b-0">
                      {text(ref.status, "unknown")} · {text(ref.run_key, "—")} · {text(ref.reason, "")}
                    </div>
                  ))}
                  {evidenceView.errors.map((err, idx) => (
                    <div key={`err-${idx}`} className="text-xs text-red-500">
                      {err}
                    </div>
                  ))}
                  {evidenceView.refs.length === 0 && evidenceView.errors.length === 0 && (
                    <div className="text-muted-foreground text-xs">No benchmark references pinned yet.</div>
                  )}
                </div>
              )}
            </div>
            <div className="rounded border p-3">
              <h2 className="mb-2 text-sm font-semibold">Shadow evaluations ({panels.evaluations.length})</h2>
              {panels.evaluations.slice(0, 10).map((e, i) => (
                <div key={String(e.id ?? i)} className="border-b py-1 text-xs last:border-b-0">
                  #{integer(e.id)} · candidate {integer(e.candidate_id)} · {text(e.status, "—")} ·{" "}
                  {text(e.verdict, "—")}
                </div>
              ))}
              {panels.evaluations.length === 0 && (
                <div className="text-muted-foreground text-xs">No evaluations (empty or unavailable).</div>
              )}
            </div>
            <div className="rounded border p-3">
              <h2 className="mb-2 text-sm font-semibold">Strategy targets ({panels.targets.length})</h2>
              {panels.targets.slice(0, 10).map((row, i) => {
                const target = mapStrategyTarget(row);
                return (
                  <div key={String(row.target ?? i)} className="border-b py-1 text-xs last:border-b-0">
                    {target.target} · active {target.activeVersion} · previous {target.previousVersion}
                  </div>
                );
              })}
              {panels.targets.length === 0 && (
                <div className="text-muted-foreground text-xs">No targets (empty or unavailable).</div>
              )}
            </div>
            <div className="rounded border p-3">
              <h2 className="mb-2 text-sm font-semibold">Rollbacks ({panels.rollbacks.length})</h2>
              {panels.rollbacks.slice(0, 10).map((row, i) => {
                const rollback = mapRollback(row);
                return (
                  <div key={String(row.id ?? i)} className="border-b py-1 text-xs last:border-b-0">
                    #{integer(rollback.id)} · {rollback.target} · {rollback.outcome} · {rollback.trigger} ·{" "}
                    {rollback.reason}
                  </div>
                );
              })}
              {panels.rollbacks.length === 0 && (
                <div className="text-muted-foreground text-xs">No rollbacks (empty or unavailable).</div>
              )}
            </div>
            <div className="rounded border p-3">
              <h2 className="mb-2 text-sm font-semibold">Blindspots ({panels.blindspots.length})</h2>
              {panels.blindspots.slice(0, 10).map((b, i) => (
                <div key={String(b.id ?? i)} className="border-b py-1 text-xs last:border-b-0">
                  #{integer(b.id)} · {text(b.category, "gap")} · {text(b.summary || b.signature, "")} ·{" "}
                  {text(b.status, "open")} · x{integer(b.occurrences, 1)}
                </div>
              ))}
              {panels.blindspots.length === 0 && (
                <div className="text-muted-foreground text-xs">No blindspots (empty or unavailable).</div>
              )}
            </div>
            <div className="rounded border p-3">
              <h2 className="mb-2 text-sm font-semibold">Lessons ({panels.lessons.length})</h2>
              {panels.lessons.slice(0, 10).map((l, i) => (
                <div key={String(l.id ?? i)} className="border-b py-1 text-xs last:border-b-0">
                  #{integer(l.id)} · {text(l.kind, "—")} · {text(l.status, "candidate")} · {text(l.cue || l.action, "")}
                </div>
              ))}
              {panels.lessons.length === 0 && (
                <div className="text-muted-foreground text-xs">No lessons (empty or unavailable).</div>
              )}
            </div>
            <div className="rounded border p-3">
              <h2 className="mb-2 text-sm font-semibold">Skill effectiveness ({panels.skills.length})</h2>
              {panels.skills.slice(0, 10).map((row, i) => {
                const skill = mapSkillEffectiveness(row);
                return (
                  <div key={String(row.skill ?? row.slug ?? i)} className="border-b py-1 text-xs last:border-b-0">
                    {skill.label}
                    {skill.selected !== "" ? ` · ${skill.selected}` : ""}
                    {skill.score !== "" ? ` · score ${skill.score}` : ""}
                  </div>
                );
              })}
              {panels.skills.length === 0 && (
                <div className="text-muted-foreground text-xs">No skill data (empty or unavailable).</div>
              )}
            </div>
            <div className="rounded border p-3">
              <h2 className="mb-2 text-sm font-semibold">KB entries ({panels.kbEntries.length})</h2>
              {panels.kbEntries.slice(0, 10).map((e, i) => (
                <div key={String(e.id ?? i)} className="border-b py-1 text-xs last:border-b-0">
                  #{integer(e.id)} · {text(e.title, "untitled")} · {text(e.status, "active")} · {text(e.source, "")}
                </div>
              ))}
              {panels.kbEntries.length === 0 && (
                <div className="text-muted-foreground text-xs">No KB entries (empty or unavailable).</div>
              )}
            </div>
            <div className="rounded border p-3">
              <h2 className="mb-2 text-sm font-semibold">Legislation proposals ({panels.legislation.length})</h2>
              {panels.legislation.slice(0, 10).map((row, i) => {
                const proposal = mapLegislationProposal(row);
                return (
                  <div key={String(row.id ?? i)} className="border-b py-1 text-xs last:border-b-0">
                    #{integer(proposal.id)} · {proposal.title} · {proposal.status}
                    {proposal.kind ? ` · ${proposal.kind}` : ""}
                    {proposal.description ? ` · ${proposal.description}` : ""}
                    {proposal.basis ? ` · basis ${proposal.basis}` : ""}
                  </div>
                );
              })}
              {panels.legislation.length === 0 && (
                <div className="text-muted-foreground text-xs">No legislation proposals (empty or unavailable).</div>
              )}
            </div>
            <div className="rounded border p-3 md:col-span-2">
              <h2 className="mb-2 text-sm font-semibold">Target learnings ({panels.learnings.length})</h2>
              {panels.learnings.slice(0, 10).map((row, i) => {
                const learning = mapTargetLearning(row);
                return (
                  <div key={String(row.id ?? i)} className="border-b py-1 text-xs last:border-b-0">
                    #{integer(learning.id)} · {learning.scope}
                    {learning.host ? ` · ${learning.host}` : ""}
                    {learning.kind ? ` · ${learning.kind}` : ""}
                    {learning.line ? ` · ${learning.line}` : ""} · {learning.status}
                  </div>
                );
              })}
              {panels.learnings.length === 0 && (
                <div className="text-muted-foreground text-xs">No target learnings (empty or unavailable).</div>
              )}
            </div>
            <div className="rounded border p-3 md:col-span-2">
              <h2 className="mb-2 text-sm font-semibold">Metric definitions ({panels.metricDefs.length})</h2>
              {panels.metricDefs.map((row, i) => {
                const metric = mapMetricDefinition(row);
                return (
                  <div key={String(row.metric_key ?? i)} className="border-b py-1 text-xs last:border-b-0">
                    {metric.label} ({metric.metricKey}) · {metric.definition} · {metric.numerator}
                    {metric.denominator ? ` / ${metric.denominator}` : ""} · {metric.windowRule}
                  </div>
                );
              })}
              {panels.metricDefs.length === 0 && (
                <div className="text-muted-foreground text-xs">No metric definitions (empty or unavailable).</div>
              )}
            </div>
          </section>
          {panelNote && <div className="text-muted-foreground text-xs">{panelNote}</div>}
        </>
      )}
    </div>
  );
}
