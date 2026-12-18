// Pure Evolution Center data mapping (US7). Kept UI-free so node --test can
// cover period selection, KPI insufficient/empty/partial/error/legacy states,
// panel mapping and operator action descriptors.

export const PERIODS = [
  { id: "24h", label: "24 hours", hours: 24 },
  { id: "7d", label: "7 days", hours: 24 * 7 },
  { id: "30d", label: "30 days", hours: 24 * 30 },
];

export function selectPeriod(periodId, now = new Date()) {
  const found = PERIODS.find((p) => p.id === periodId) || PERIODS[0];
  const to = new Date(now.getTime());
  const from = new Date(to.getTime() - found.hours * 3600 * 1000);
  return { id: found.id, label: found.label, from: from.toISOString(), to: to.toISOString() };
}

export function kpiState(kpi, error = null) {
  if (error) return { kind: "error", label: "Unavailable", detail: String(error) };
  if (!kpi || typeof kpi !== "object")
    return { kind: "legacy", label: "Legacy / missing", detail: "Metric payload not returned" };
  const status = kpi.status || "";
  if (status === "insufficient_data") {
    return {
      kind: "insufficient",
      label: "Insufficient data",
      detail: kpi.reason || "No samples in window",
      value: null,
    };
  }
  if (status === "partial" && (kpi.value === null || kpi.value === undefined)) {
    // Partial inputs with no computable value show — (never a fabricated 0).
    return {
      kind: "partial",
      label: "Partial",
      detail: kpi.reason || "Some inputs missing",
      value: null,
      display: "—",
    };
  }
  if (kpi.value === null || kpi.value === undefined) {
    return { kind: "empty", label: "No value", detail: kpi.reason || "No computed value", value: null };
  }
  const value = Number(kpi.value);
  if (Number.isNaN(value))
    return { kind: "error", label: "Invalid value", detail: "Metric value is not numeric", value: null };
  if (status === "partial") {
    return {
      kind: "partial",
      label: "Partial",
      detail: kpi.reason || "Some inputs missing",
      value,
      display: formatNumber(value),
    };
  }
  return { kind: "ok", label: "OK", detail: "", value, display: formatNumber(value) };
}

export function formatNumber(value, digits = 3) {
  if (value === null || value === undefined || Number.isNaN(Number(value))) return "—";
  const n = Number(value);
  if (Number.isInteger(n)) return String(n);
  return n.toFixed(digits).replace(/\.?0+$/, "");
}

function textValue(value, fallback = "") {
  if (typeof value === "string") return value;
  if (value === null || value === undefined) return fallback;
  return String(value);
}

function firstText(...values) {
  for (const value of values) {
    if (typeof value === "string" && value.trim() !== "") return value;
  }
  return "";
}

function versionLabel(value) {
  return value === null || value === undefined ? "builtin" : String(value);
}

function proposalPayload(raw) {
  if (raw && typeof raw === "object" && !Array.isArray(raw)) return raw;
  if (typeof raw === "string" && raw.trim()) {
    try {
      const parsed = JSON.parse(raw);
      if (parsed && typeof parsed === "object" && !Array.isArray(parsed)) return parsed;
    } catch {
      // Malformed payloads fall back to the top-level summary fields.
    }
  }
  return {};
}

// AUD-WEB-02: read the server DTO fields rather than legacy names that are
// absent from the JSON (active_version_id, outcome, line, description, etc.).
export function mapStrategyTarget(row = {}) {
  return {
    target: firstText(row.target) || "—",
    activeVersion: versionLabel(row.active_version_id),
    previousVersion: versionLabel(row.previous_version_id),
  };
}

export function mapRollback(row = {}) {
  return {
    id: row.id ?? "",
    target: firstText(row.target) || "—",
    outcome: firstText(row.outcome) || "—",
    trigger: firstText(row.trigger) || "manual",
    reason: firstText(row.reason),
  };
}

export function mapTargetLearning(row = {}) {
  return {
    id: row.id ?? "",
    scope: firstText(row.scope_kind, row.scope) || "scope",
    host: firstText(row.host),
    kind: firstText(row.kind),
    line: firstText(row.line, row.title, row.summary),
    status: firstText(row.status) || "active",
  };
}

export function mapLegislationProposal(row = {}) {
  let basis = "";
  if (row.basis && typeof row.basis === "object") {
    try {
      basis = JSON.stringify(row.basis);
    } catch {
      basis = "";
    }
  } else if (typeof row.basis === "string") {
    basis = row.basis;
  }
  return {
    id: row.id ?? "",
    title: firstText(row.title) || "untitled",
    kind: firstText(row.kind),
    description: firstText(row.description, row.source_url, row.source),
    basis,
    status: firstText(row.status) || "pending",
  };
}

export function mapMetricDefinition(row = {}) {
  const metricKey = firstText(row.metric_key) || "—";
  return {
    metricKey,
    label: firstText(row.display_name, row.metric_key) || "—",
    definition: firstText(row.definition, row.description),
    numerator: firstText(row.numerator),
    denominator: firstText(row.denominator),
    windowRule: firstText(row.window_rule, row.window),
  };
}

export function mapSkillEffectiveness(row = {}) {
  const key = firstText(row.skill, row.name, row.slug, row.agent_key) || "—";
  const chosen = row.selected ?? row.runs ?? row.calls ?? row.decisions;
  const score = row.score ?? row.effectiveness;
  return {
    key,
    label: key,
    selected: chosen === null || chosen === undefined ? "" : textValue(chosen),
    score: score === null || score === undefined ? "" : textValue(score),
  };
}

export function mapMemoryProposal(row = {}) {
  const payload = proposalPayload(row.payload);
  return {
    id: row.id ?? "",
    kind: firstText(row.kind) || "proposal",
    summary: firstText(
      payload.summary,
      payload.text,
      payload.claim,
      payload.target,
      payload.relation,
      payload.detail,
      row.summary,
      row.claim_text,
      row.target,
      row.title,
    ),
  };
}

export function proposalActionDoneMessage(id, action) {
  const past = { approve: "approved", reject: "rejected", withdraw: "withdrawn" }[action] || `${action}ed`;
  return `Proposal ${id} ${past}`;
}

// AUD-WEB-04: run an operator action and only call reload after the action
// resolved; a rejection keeps its error message and never triggers a reload.
export async function runOperatorAction({ action, okMessage, onMessage, reload = null }) {
  try {
    await action();
    onMessage(okMessage);
  } catch (error) {
    onMessage(error instanceof Error ? error.message : "Action failed");
    return false;
  }
  if (reload) await reload();
  return true;
}

export function mapDashboard(raw, error = null) {
  if (error || !raw || typeof raw !== "object") {
    return {
      state: error ? "error" : "empty",
      error: error ? String(error) : "",
      automation: { paused: false, effectivePaused: false, dreamerMode: "off", criticMode: "shadow" },
      kpis: [],
      snapshots: [],
      schedules: [],
      alertRules: [],
      firingAlerts: [],
      audit: [],
      counts: {},
      metricDefinitions: [],
      riskTiers: { tiers: [], counts: {} },
    };
  }
  const auto = raw.automation || {};
  const kpis = Array.isArray(raw.kpis) ? raw.kpis : [];
  const errorMap = raw.errors && typeof raw.errors === "object" ? raw.errors : {};
  return {
    state: "ready",
    error: "",
    generatedAt: raw.generated_at || "",
    windowStart: raw.window_start || "",
    windowEnd: raw.window_end || "",
    automation: {
      paused: auto.paused === true,
      effectivePaused: auto.paused === true,
      pauseReadError: auto.pause_read_error || "",
      dreamerMode: auto.dreamer_mode || "off",
      criticMode: auto.critic_mode || "shadow",
    },
    kpis: kpis.map((k) => ({ ...k, state: kpiState(k, errorMap[k.metric_key] || null) })),
    snapshots: Array.isArray(raw.snapshots) ? raw.snapshots : [],
    schedules: Array.isArray(raw.schedules) ? raw.schedules : [],
    alertRules: Array.isArray(raw.alert_rules) ? raw.alert_rules : [],
    firingAlerts: Array.isArray(raw.firing_alerts) ? raw.firing_alerts : [],
    audit: Array.isArray(raw.recent_audit) ? raw.recent_audit : [],
    counts: raw.counts && typeof raw.counts === "object" ? raw.counts : {},
    metricDefinitions: Array.isArray(raw.metric_definitions) ? raw.metric_definitions : [],
    riskTiers: raw.risk_tiers || { tiers: [], counts: {} },
  };
}

export function actionDescriptors(view) {
  const paused = view?.automation?.effectivePaused === true;
  return [
    {
      id: "pause",
      label: paused ? "Resume automation" : "Pause automation",
      enabled: true,
      endpoint: "/api/rsi/automation/pause",
      confirm: true,
    },
    { id: "schedule", label: "Create schedule", enabled: true, endpoint: "/api/rsi/schedules", confirm: false },
    { id: "alert-rule", label: "Create alert rule", enabled: true, endpoint: "/api/rsi/alert-rules", confirm: false },
    {
      id: "retry-alert",
      label: "Retry alert delivery",
      enabled: view?.firingAlerts?.length > 0,
      endpoint: "/api/rsi/alerts/{id}/retry",
      confirm: false,
    },
    {
      id: "manual-snapshot",
      label: "Take manual snapshot",
      enabled: true,
      endpoint: "/api/rsi/capability/snapshot",
      confirm: false,
    },
  ];
}
