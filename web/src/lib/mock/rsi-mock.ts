// Synthetic Evolution Center / operating-cadence data for the self-contained
// mock preview (NEXT_PUBLIC_MOCK=1). No backend or live targets are involved.
// Writes mutate this module-local demo state only; nothing is sent over the
// network and none of these rows are real RSI evidence.

interface RsiSnapshot {
  id: number;
  trigger: string;
  window_key: string;
  window_start: string;
  window_end: string;
  generated_by: string;
  metrics: Record<string, unknown>;
}

interface RsiSchedule {
  id: number;
  name: string;
  kind: string;
  cadence: string;
  at_time: string;
  day_of_week: number;
  timezone: string;
  window_days: number;
  enabled: boolean;
  last_error?: string;
}

interface RsiAlertRule {
  id: number;
  name: string;
  kind: string;
  severity: string;
  config: Record<string, unknown>;
  cooldown_seconds: number;
  channel_ids: number[];
  enabled: boolean;
}

interface RsiAlert {
  id: number;
  rule_id: number;
  kind: string;
  severity: string;
  status: string;
  dedupe_key: string;
  delivery_attempts: number;
  notification_status: string;
  notification_error?: string;
  resolution_reason?: string;
  created_at: string;
}

interface RsiProposal {
  id: number;
  kind: string;
  status: string;
  payload: string;
  confidence: string;
  provenance: string;
  created_at: string;
}

interface RsiCandidate {
  id: number;
  title: string;
  target: string;
  hypothesis: string;
  status: string;
}

interface RsiTarget {
  target: string;
  active_version_id: number | null;
  previous_version_id: number | null;
  updated_by: string;
}

interface RsiMetricDefinition {
  metric_key: string;
  display_name: string;
  description: string;
  numerator: string;
  denominator: string;
  window_rule: string;
  version: number;
}

interface RsiRow {
  id: number;
  [key: string]: unknown;
}

const NOW = "2026-12-18T00:00:00Z";
const WINDOW_START = "2026-12-17T00:00:00Z";
const WINDOW_END = NOW;

const metricDefinitions: RsiMetricDefinition[] = [
  {
    metric_key: "cost_per_verified_finding",
    display_name: "Cost per verified finding",
    description: "Consumed cost ledger USD divided by verified findings created in the window.",
    numerator: "sum(consumed cost_usd reservations)",
    denominator: "count(verified findings)",
    window_rule: "created_at window",
    version: 1,
  },
  {
    metric_key: "benchmark_lift",
    display_name: "Benchmark lift (acceptance delta)",
    description: "Mean acceptance-rate delta across completed shadow evaluations.",
    numerator: "sum(delta.acceptance_rate)",
    denominator: "count(completed shadow evaluations)",
    window_rule: "completed_at window",
    version: 1,
  },
  {
    metric_key: "shadow_acceptance_rate",
    display_name: "Shadow acceptance rate",
    description: "Improved completed shadow evaluations divided by all completed shadow evaluations.",
    numerator: "count(verdict = improved)",
    denominator: "count(completed shadow evaluations)",
    window_rule: "completed_at window",
    version: 1,
  },
];

function seedState() {
  return {
    paused: false,
    criticMode: "shadow",
    dreamerMode: "shadow",
    snapshots: [
      {
        id: 2,
        trigger: "manual",
        window_key: "2026-12-18",
        window_start: WINDOW_START,
        window_end: WINDOW_END,
        generated_by: "operator",
        metrics: {
          findings_created: 14,
          tasks_created: 3,
          lessons_created: 2,
          findings_by_risk_tier: { R0: 1, R1: 3, R2: 6, R3: 3, R4: 1 },
        },
      },
      {
        id: 1,
        trigger: "schedule",
        window_key: "2026-12-17",
        window_start: "2026-12-16T00:00:00Z",
        window_end: WINDOW_START,
        generated_by: "scheduler",
        metrics: {
          findings_created: 9,
          tasks_created: 2,
          lessons_created: 1,
          findings_by_risk_tier: { R0: 0, R1: 2, R2: 4, R3: 2, R4: 1 },
        },
      },
    ] as RsiSnapshot[],
    schedules: [
      {
        id: 1,
        name: "daily capability snapshot",
        kind: "capability_snapshot",
        cadence: "daily",
        at_time: "00:00",
        day_of_week: 1,
        timezone: "UTC",
        window_days: 1,
        enabled: true,
      },
      {
        id: 2,
        name: "weekly review snapshot",
        kind: "capability_snapshot",
        cadence: "weekly",
        at_time: "06:00",
        day_of_week: 1,
        timezone: "UTC",
        window_days: 7,
        enabled: false,
      },
    ] as RsiSchedule[],
    alertRules: [
      {
        id: 1,
        name: "rollback warning",
        kind: "rollback",
        severity: "warning",
        config: {},
        cooldown_seconds: 3600,
        channel_ids: [],
        enabled: true,
      },
      {
        id: 2,
        name: "capability drop",
        kind: "capability_drop",
        severity: "critical",
        config: { metric: "findings_created", max_drop: 0.2 },
        cooldown_seconds: 1800,
        channel_ids: [],
        enabled: false,
      },
    ] as RsiAlertRule[],
    alerts: [
      {
        id: 1,
        rule_id: 1,
        kind: "rollback",
        severity: "warning",
        status: "firing",
        dedupe_key: "rollback:demo-1",
        delivery_attempts: 0,
        notification_status: "pending",
        created_at: NOW,
      },
      {
        id: 2,
        rule_id: 2,
        kind: "capability_drop",
        severity: "critical",
        status: "resolved",
        dedupe_key: "capability:demo-2",
        delivery_attempts: 1,
        notification_status: "sent",
        resolution_reason: "synthetic demo resolution",
        created_at: WINDOW_START,
      },
    ] as RsiAlert[],
    proposals: [
      {
        id: 1,
        kind: "fact",
        status: "pending",
        payload: JSON.stringify({
          summary: "Only the staging tenant accepts the legacy replay header.",
          claim_key: "only the staging tenant accepts the legacy replay header",
          confidence: "inferred",
        }),
        confidence: "inferred",
        provenance: "unverified",
        created_at: NOW,
      },
      {
        id: 2,
        kind: "blindspot",
        status: "pending",
        payload: JSON.stringify({
          text: "Cross-account replay evidence is thin for tenant-scoped admin routes.",
          category: "missing_evidence",
          detail: "Synthetic Dreamer advice proposal for the mock preview.",
        }),
        confidence: "inferred",
        provenance: "unverified",
        created_at: NOW,
      },
    ] as RsiProposal[],
    candidates: [
      {
        id: 1,
        title: "Require baseline replay before promotion",
        target: "tool-guidance",
        hypothesis: "A working control exchange prevents unproven cross-tenant claims from promoting.",
        status: "shadow",
      },
      {
        id: 2,
        title: "Prefer verified evidence in triage summaries",
        target: "code-prompt",
        hypothesis: "Operators waste less time on claims that are not linked to proof and baseline exchanges.",
        status: "proposed",
      },
    ] as RsiCandidate[],
    evaluations: [
      { id: 1, candidate_id: 1, status: "completed", verdict: "improved" },
      { id: 2, candidate_id: 2, status: "completed", verdict: "equivalent" },
    ] as RsiRow[],
    targets: [
      { target: "tool-guidance", active_version_id: 7, previous_version_id: null, updated_by: "operator" },
      { target: "code-prompt", active_version_id: 5, previous_version_id: 4, updated_by: "operator" },
    ] as RsiTarget[],
    rollbacks: [
      {
        id: 1,
        target: "tool-guidance",
        outcome: "failed",
        trigger: "automatic",
        reason: "acceptance regression in the synthetic demo evaluation",
      },
    ] as RsiRow[],
    blindspots: [
      {
        id: 1,
        category: "missing_evidence",
        summary: "Replay evidence is absent for the tenant header finding.",
        status: "open",
        occurrences: 2,
      },
    ] as RsiRow[],
    lessons: [
      {
        id: 1,
        kind: "caution",
        status: "candidate",
        cue: "Check the signed tenant header",
        action: "Replay with a second account before acceptance.",
      },
    ] as RsiRow[],
    skills: [
      { id: 1, skill: "web-surface-enumeration", decisions: 12, selected: 8, calls: 7, score: 0.62 },
      { id: 2, skill: "replay-proof", decisions: 3, selected: 0, calls: 0, score: 0 },
    ] as RsiRow[],
    riskCounts: { R0: 1, R1: 3, R2: 6, R3: 3, R4: 1, unclassified: 2 },
    kbEntries: [
      {
        id: 1,
        title: "Verify tenant signatures before trusting scope claims",
        status: "active",
        source: "observed",
      },
    ] as RsiRow[],
    legislation: [
      {
        id: 1,
        title: "Require replay evidence for tenant isolation claims",
        kind: "kb",
        status: "pending",
        description:
          "Before accepting cross-tenant findings, require a second-account replay with a baseline comparison.",
        basis: { evidence: 2, source: "synthetic demo" },
      },
    ] as RsiRow[],
    learnings: [
      {
        id: 1,
        scope_kind: "host",
        host: "api.acme.test",
        kind: "fact",
        line: "Admin endpoints require the x-tenant-signature header.",
        status: "active",
      },
    ] as RsiRow[],
    audit: [
      { id: 3, action: "automation.pause.set", object_kind: "automation", object_id: "global", actor: "operator" },
      { id: 2, action: "snapshot.create", object_kind: "capability_snapshot", object_id: "2", actor: "operator" },
      { id: 1, action: "candidate.transition", object_kind: "candidate", object_id: "1", actor: "operator" },
    ] as RsiRow[],
  };
}

const state = seedState();

function str(value: unknown, fallback = ""): string {
  return typeof value === "string" ? value : fallback;
}

function record(value: unknown): Record<string, unknown> {
  return value && typeof value === "object" && !Array.isArray(value) ? (value as Record<string, unknown>) : {};
}

function nextID(rows: { id: number }[]): number {
  return rows.reduce((maximum, row) => Math.max(maximum, row.id), 0) + 1;
}

function limitParam(query: URLSearchParams, fallback = 10): number {
  const n = Number(query.get("limit"));
  return Number.isInteger(n) && n > 0 ? Math.min(n, 100) : fallback;
}

function findRow<T extends { id: number }>(rows: T[], id: number, label: string): T {
  const row = rows.find((candidate) => candidate.id === id);
  if (!row) throw new Error(`${label} not found`);
  return row;
}

function audit(action: string, objectKind: string, objectID: string | number, actor = "operator"): void {
  state.audit.unshift({ id: nextID(state.audit), action, object_kind: objectKind, object_id: String(objectID), actor });
}

function newSnapshot(days: number, generatedBy: string): RsiSnapshot {
  const id = nextID(state.snapshots);
  const snapshot: RsiSnapshot = {
    id,
    trigger: generatedBy === "scheduler" ? "schedule" : "manual",
    window_key: WINDOW_END.slice(0, 10),
    window_start: WINDOW_START,
    window_end: WINDOW_END,
    generated_by: generatedBy,
    metrics: {
      days,
      findings_created: 2 + id,
      tasks_created: 1,
      lessons_created: days > 1 ? 1 : 0,
      findings_by_risk_tier: { R1: 1, R2: 1 },
    },
  };
  state.snapshots.unshift(snapshot);
  return snapshot;
}

function dashboard() {
  return {
    generated_at: NOW,
    window_start: WINDOW_START,
    window_end: WINDOW_END,
    automation: {
      paused: state.paused,
      pause_read_error: "",
      dreamer_mode: state.dreamerMode,
      critic_mode: state.criticMode,
    },
    kpis: [
      {
        metric_key: "cost_per_verified_finding",
        display_name: "Cost per verified finding",
        status: "partial",
        value: null,
        reason: "verified findings exist but no consumed cost rows in the window",
      },
      {
        metric_key: "benchmark_lift",
        display_name: "Benchmark lift",
        status: "ok",
        value: 0.18,
        reason: "",
      },
      {
        metric_key: "shadow_acceptance_rate",
        display_name: "Shadow acceptance rate",
        status: "ok",
        value: 0.75,
        reason: "",
      },
      {
        metric_key: "calibration_mae",
        display_name: "Calibration residual (MAE)",
        status: "insufficient_data",
        value: null,
        reason: "no settled experiment outcomes",
      },
      {
        metric_key: "lesson_hit_rate",
        display_name: "Lesson hit rate",
        status: "partial",
        value: 0.5,
        reason: "some usage rows lack a recorded disposition",
      },
    ],
    snapshots: state.snapshots.slice(0, 10),
    schedules: state.schedules,
    alert_rules: state.alertRules,
    firing_alerts: state.alerts.filter((alert) => alert.status === "firing"),
    recent_audit: state.audit.slice(0, 8),
    counts: {
      candidates: state.candidates.length,
      evaluations: state.evaluations.length,
      schedules: state.schedules.length,
      alert_rules: state.alertRules.length,
      firing_alerts: state.alerts.filter((alert) => alert.status === "firing").length,
      snapshots: state.snapshots.length,
      memory_proposals: state.proposals.length,
    },
    metric_definitions: metricDefinitions,
    risk_tiers: {
      tiers: Object.keys(state.riskCounts).map((id) => ({ id })),
      counts: state.riskCounts,
      advisory_only: true,
    },
  };
}

export function mockRsiRoute(
  method: string,
  path: string,
  seg: string[],
  query: URLSearchParams,
  body: Record<string, unknown>,
): unknown | undefined {
  if (seg[0] !== "rsi") return undefined;
  const m = method.toUpperCase();
  const idAt = (index: number): number => Number(seg[index]);
  const limit = limitParam(query);

  if (path === "/rsi/dashboard" && m === "GET") return dashboard();
  if (path === "/rsi/capability" && m === "GET") return { snapshots: state.snapshots.slice(0, limit) };
  if (path === "/rsi/capability/snapshot" && m === "POST") {
    const snapshot = newSnapshot(Number(body.days) || 1, str(body.generated_by, "operator"));
    audit("snapshot.create", "capability_snapshot", snapshot.id);
    return { snapshot, metrics: snapshot.metrics };
  }

  if (path === "/rsi/schedules" && m === "GET") return { schedules: state.schedules };
  if (path === "/rsi/schedules" && m === "POST") {
    const schedule: RsiSchedule = {
      id: nextID(state.schedules),
      name: str(body.name, "demo schedule"),
      kind: str(body.kind, "capability_snapshot"),
      cadence: str(body.cadence, "daily"),
      at_time: str(body.at_time, "00:00"),
      day_of_week: Number(body.day_of_week) || 1,
      timezone: str(body.timezone, "UTC"),
      window_days: Number(body.window_days) || 1,
      enabled: body.enabled === true,
    };
    state.schedules.push(schedule);
    audit("schedule.create", "schedule", schedule.id);
    return { schedule };
  }
  if (seg[0] === "rsi" && seg[1] === "schedules" && seg.length === 3) {
    const id = idAt(2);
    if (m === "PUT") {
      const schedule = findRow(state.schedules, id, "schedule");
      if (typeof body.name === "string") schedule.name = body.name;
      if (typeof body.enabled === "boolean") schedule.enabled = body.enabled;
      audit("schedule.update", "schedule", id);
      return { schedule };
    }
    if (m === "DELETE") {
      const index = state.schedules.findIndex((row) => row.id === id);
      if (index >= 0) state.schedules.splice(index, 1);
      audit("schedule.delete", "schedule", id);
      return { ok: true, deleted: index >= 0 ? 1 : 0 };
    }
  }
  if (seg[1] === "schedules" && seg.length === 4 && seg[3] === "run" && m === "POST") {
    const schedule = findRow(state.schedules, idAt(2), "schedule");
    schedule.last_error = "";
    const snapshot = newSnapshot(schedule.window_days, "scheduler");
    audit("schedule.run", "schedule", schedule.id);
    return { result: { schedule_id: schedule.id, window_key: snapshot.window_key, snapshot_id: snapshot.id } };
  }

  if (path === "/rsi/alert-rules" && m === "GET") return { alert_rules: state.alertRules };
  if (path === "/rsi/alert-rules" && m === "POST") {
    const rule: RsiAlertRule = {
      id: nextID(state.alertRules),
      name: str(body.name, "demo rule"),
      kind: str(body.kind, "rollback"),
      severity: str(body.severity, "warning"),
      config: record(body.config),
      cooldown_seconds: Number(body.cooldown_seconds) || 3600,
      channel_ids: Array.isArray(body.channel_ids) ? body.channel_ids.filter((value) => typeof value === "number") : [],
      enabled: body.enabled === true,
    };
    state.alertRules.push(rule);
    audit("alert_rule.create", "alert_rule", rule.id);
    return { alert_rule: rule };
  }
  if (seg[1] === "alert-rules" && seg.length === 3) {
    const id = idAt(2);
    if (m === "PUT") {
      const rule = findRow(state.alertRules, id, "alert rule");
      if (typeof body.name === "string") rule.name = body.name;
      if (typeof body.enabled === "boolean") rule.enabled = body.enabled;
      audit("alert_rule.update", "alert_rule", id);
      return { alert_rule: rule };
    }
    if (m === "DELETE") {
      const index = state.alertRules.findIndex((row) => row.id === id);
      if (index >= 0) state.alertRules.splice(index, 1);
      audit("alert_rule.delete", "alert_rule", id);
      return { ok: true, deleted: index >= 0 ? 1 : 0 };
    }
  }

  if (path === "/rsi/alerts" && m === "GET") {
    let alerts = state.alerts;
    const status = query.get("status");
    if (status) alerts = alerts.filter((alert) => alert.status === status);
    const ruleID = Number(query.get("rule_id"));
    if (ruleID > 0) alerts = alerts.filter((alert) => alert.rule_id === ruleID);
    return { alerts: alerts.slice(0, limitParam(query, 50)), has_more: false };
  }
  if (seg[1] === "alerts" && seg.length === 4 && seg[3] === "retry" && m === "POST") {
    const alert = findRow(state.alerts, idAt(2), "alert");
    alert.notification_status = "pending";
    alert.delivery_attempts += 1;
    delete alert.notification_error;
    audit("alert.retry", "alert", alert.id);
    return { alert };
  }
  if (seg[1] === "alerts" && seg.length === 4 && seg[3] === "resolve" && m === "POST") {
    const alert = findRow(state.alerts, idAt(2), "alert");
    alert.status = "resolved";
    alert.resolution_reason = str(body.reason, "resolved from console");
    audit("alert.resolve", "alert", alert.id);
    return { alert };
  }

  if (path === "/rsi/metrics/definitions" && m === "GET") return { metric_definitions: metricDefinitions };
  if (path === "/rsi/audit" && m === "GET") {
    const actor = query.get("actor");
    const action = query.get("action");
    const objectKind = query.get("object_kind");
    let rows = state.audit;
    if (actor) rows = rows.filter((row) => row.actor === actor);
    if (action) rows = rows.filter((row) => row.action === action);
    if (objectKind) rows = rows.filter((row) => row.object_kind === objectKind);
    return { audit: rows.slice(0, limit), has_more: false };
  }
  if (path === "/rsi/automation" && m === "GET") {
    return { paused: state.paused, effective_paused: state.paused };
  }
  if (path === "/rsi/automation/pause" && (m === "POST" || m === "PUT")) {
    state.paused = body.paused === true;
    audit("automation.pause.set", "automation", "global");
    return { paused: state.paused, effective_paused: state.paused };
  }
  if (path === "/rsi/critic/mode" && m === "PUT") {
    state.criticMode = str(body.mode, state.criticMode);
    audit("critic.mode.set", "setting", "critic_mode");
    return { critic_mode: state.criticMode };
  }
  if (seg[1] === "findings" && seg.length === 4 && m === "POST") {
    if (seg[3] === "risk-tier" || seg[3] === "challenge" || seg[3] === "counterevidence") {
      audit(`finding.${seg[3]}`, "finding", seg[2]);
      return { ok: true, finding_id: idAt(2) };
    }
  }

  if (seg[1] === "targets" && seg.length === 4 && seg[3] === "rollback" && m === "POST") {
    const target = decodeURIComponent(seg[2]);
    const rollback: RsiRow = {
      id: nextID(state.rollbacks),
      target,
      outcome: "applied",
      trigger: "manual",
      reason: str(body.reason, "operator rollback"),
    };
    state.rollbacks.unshift(rollback);
    audit("target.rollback", "target", target);
    return { rollback };
  }

  if (path === "/rsi/candidates" && m === "GET") return { candidates: state.candidates };
  if (seg[1] === "candidates" && seg.length === 4 && seg[3] === "transition" && m === "POST") {
    const candidate = findRow(state.candidates, idAt(2), "candidate");
    if (typeof body.to === "string") candidate.status = body.to;
    audit("candidate.transition", "candidate", candidate.id);
    return { candidate };
  }
  if (seg[1] === "candidates" && seg.length === 4 && seg[3] === "evidence" && m === "GET") {
    const candidate = findRow(state.candidates, idAt(2), "candidate");
    return {
      candidate_id: candidate.id,
      benchmark_evidence: {
        verified: true,
        refs: [{ run_key: "mock-benchmark-run", status: "verified", reason: "synthetic demo evidence" }],
        errors: [],
      },
      snapshots: [{ id: 1, window_key: "2026-12-17", metrics: { findings_created: 9 } }],
    };
  }
  if (path === "/rsi/evaluations" && m === "GET") return { evaluations: state.evaluations.slice(0, limit) };
  if (path === "/rsi/targets" && m === "GET") return { targets: state.targets };
  if (path === "/rsi/rollbacks" && m === "GET") return { rollbacks: state.rollbacks.slice(0, limit) };
  if (path === "/rsi/blindspots" && m === "GET") return { blindspots: state.blindspots.slice(0, limit) };
  if (path === "/rsi/lessons" && m === "GET") return { lessons: state.lessons.slice(0, limit) };
  if (path === "/rsi/skills/effectiveness" && m === "GET") return { skills: state.skills.slice(0, limit) };
  if (path === "/rsi/risk-tiers" && m === "GET") {
    return {
      tiers: Object.keys(state.riskCounts).map((id) => ({ id })),
      counts: state.riskCounts,
      advisory_only: true,
    };
  }
  if (path === "/rsi/kb" && m === "GET") return { entries: state.kbEntries.slice(0, limit) };
  if (path === "/rsi/legislation" && m === "GET") return { proposals: state.legislation.slice(0, limit) };
  if (path === "/rsi/learnings" && m === "GET") return { learnings: state.learnings.slice(0, limit) };

  if (seg[1] === "memory" && seg[2] === "proposals" && seg.length === 3 && m === "GET") {
    const status = query.get("status");
    const proposals = status ? state.proposals.filter((proposal) => proposal.status === status) : state.proposals;
    return { proposals, has_more: false };
  }
  if (seg[1] === "memory" && seg[2] === "proposals" && seg.length === 5 && m === "POST") {
    const proposal = findRow(state.proposals, idAt(3), "memory proposal");
    const action = seg[4];
    if (action !== "approve" && action !== "reject" && action !== "withdraw") {
      throw new Error("memory proposal action must be approve, reject or withdraw");
    }
    const reason = str(body.reason).trim();
    if (action === "reject" && !reason) {
      throw new Error("reason is required to reject a proposal");
    }
    proposal.status = { approve: "applied", reject: "rejected", withdraw: "withdrawn" }[action];
    audit(`memory_proposal.${action}`, "memory_proposal", proposal.id);
    return { proposal };
  }
  return undefined;
}
