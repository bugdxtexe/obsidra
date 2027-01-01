// Obsidra domain model — types used across the UI.
// Derived from the functional spec (section 7: core data shapes).

export type TaskStatus = "created" | "queued" | "running" | "paused" | "done" | "failed" | "timeout";
export type EngineMode = "exploring" | "paused" | "stalled" | "idle";

export interface Task {
  id: string;
  name?: string; // optional task name; empty/absent = unnamed, display falls back to the description
  category_id?: number;
  category_name?: string;
  pinned?: boolean;
  pinned_at?: string | null;
  description: string;
  goal: string;
  status: TaskStatus;
  created_at: string;
  created_unix?: number; // created_at as unix seconds (run-duration fallback)
  /** Accumulated running seconds: duration is active time, not wall clock. */
  active_seconds?: number;
  /** Start of the current running span (0 = not running). */
  active_since_unix?: number;
  /** paused_at (0 = not paused) — the clock is frozen while paused. */
  paused_unix?: number;
  /** Money this task spent (priced calls only). */
  cost_usd?: number;
  /** Calls on this task whose price is unknown. */
  unpriced_calls?: number;
  completed_at?: string; // RFC3339 finish time (done/failed); "" if unfinished
  completed_unix?: number; // completed_at as unix seconds (0/undef if unfinished)
  last_activity_unix?: number; // unix seconds of the last activity (0/undef if none)
  paused?: boolean;
  queued?: boolean;
  active?: boolean;
  in_flight?: number;
  findings?: { critical: number; high: number; medium: number; low: number }; // registered finding counts (bucketed by severity)
  last_activity?: string;
  stalled?: boolean;
  goals_total?: number;
  goals_met?: number;
  engine_mode?: EngineMode;
  tokens?: TokenTotal; // whole-task token consumption
  llm_profile_id?: number; // LLM profile used; absent = default profile
  llm_profile_ids?: number[]; // ordered task-level failover chain
  active_llm_profile_id?: number; // profile used by the next LLM call
  llm_failover_state?: "default" | "ready" | "chain_exhausted" | string;
  llm_failover_reason?: string;
  source_task_ids?: string[]; // directly related tasks inherited as read-only context
  archive_blocked_by_task_id?: string; // live direct dependent that must be archived first
  company_ids?: number[]; // associated company scopes; current company assets join the task at creation
  coverage_enabled?: boolean; // asset coverage feature flag (fixed at creation, on by default); false = do not compute/display coverage
  account_identity?: "default" | "researcher_alias"; // per-task test-account identity, fixed at creation; unset = default (disposable mail.tm)
  researcher_alias_family?: "hackerone" | "bugcrowd"; // which alias family an opted-in task uses; unset = hackerone
  timeout_seconds?: number; // task wall-clock run budget in seconds; 0/absent = unlimited
  first_run_unix?: number; // unix seconds when the first real run started
  deadline_unix?: number; // unix seconds when the wall-clock budget expires
  no_result_seconds?: number; // stop when no qualifying finding landed for this long; 0/absent = off
  egress_proxies?: string[]; // per-task egress proxy pool; absent = instance-wide pool or direct
  jump_host?: string; // mandatory egress for private programs: proxy URL or "ssh user@host"
  jump_password_set?: boolean; // SSH password is stored (never returned)
}

export interface CanonicalRoute {
  id: number;
  task_id: number;
  asset_id?: number;
  authority: string;
  method: string;
  path_template: string;
  content_type?: string;
  auth_scheme?: string;
  provenance_sources?: string[];
  first_exchange_id?: string;
  seen_count: number;
  first_seen_at: string;
  last_seen_at: string;
}

export interface CanonicalInput {
  id: number;
  task_id: number;
  route_id: number;
  location:
    | "path"
    | "query"
    | "header"
    | "cookie"
    | "json_path"
    | "form"
    | "multipart"
    | "graphql_arg"
    | "xml_path"
    | string;
  param_name: string;
  inferred_type: string;
  is_object_id: boolean;
  is_state_token: boolean;
  tested_classes?: string[];
  first_seen_at: string;
  last_seen_at: string;
}

export interface CanonicalHypothesis {
  id: number;
  task_id: number;
  exploration_id: number;
  parent_intent_id?: number;
  claimed_intent_id?: number;
  route_id?: number;
  input_id?: number;
  vuln_class: string;
  claim_summary: string;
  confidence: number;
  state: string;
  terminal_cause?: string;
  created_at: string;
  updated_at: string;
}

export interface CanonicalSurfaceData {
  routes: CanonicalRoute[];
  inputs: CanonicalInput[];
  hypotheses: CanonicalHypothesis[];
  summary: {
    total_routes: number;
    routes_total?: number;
    routes_shown?: number;
    total_inputs: number;
    object_id_inputs: number;
    state_token_inputs: number;
    open_hypotheses: number;
    by_location: Record<string, number>;
    by_method: Record<string, number>;
  };
}

export interface AuthMatrixRoleAccount {
  id: string;
  host: string;
  email?: string;
  status?: string;
  has_live_session?: boolean;
  lease_owner?: string;
}

export interface AuthMatrixRoleGroup {
  role: string;
  count: number;
  accounts: AuthMatrixRoleAccount[];
}

export interface AuthMatrixObservedPrincipal {
  id: number;
  role_label: string;
  tenant_label: string;
  privilege_rank: number;
  session_status: string;
  fingerprint?: string;
  vault_account_ref?: string;
  host?: string;
}

export interface AuthMatrixCell {
  cell_id: number;
  route_id: number;
  method: string;
  authority: string;
  path_template: string;
  object_id?: number;
  object_type?: string;
  object_identifier?: string;
  actor_principal_id?: number;
  actor_role?: string;
  actor_tenant?: string;
  relation: string;
  verdict: string;
}

export interface TaskAuthMatrixData {
  task_id: number;
  host: string;
  requested_roles: AuthMatrixRoleGroup[];
  observed_principals: AuthMatrixObservedPrincipal[] | null;
  matrix: {
    total: number;
    untested: number;
    enforced: number;
    anomaly_candidate: number;
    confirmed_bypass: number;
    blocked_env: number;
    by_verdict?: Record<string, number>;
    by_relation?: Record<string, number>;
    routes?: number;
    objects?: number;
    actors?: number;
  } | null;
  missing_roles: string[];
  untested_cells: AuthMatrixCell[] | null;
  note?: string;
}

export interface TaskBudgetData {
  budget: {
    task_id: number;
    max_intents: number;
    max_cost_usd: number;
    max_tool_calls: number;
    max_wall_seconds: number;
    updated_by?: string;
    updated_at?: string;
  } | null;
  usage: {
    used_intents: number;
    used_cost_usd: number;
    used_tool_calls: number;
    used_wall_seconds: number;
    exhausted: boolean;
    exhausted_kinds?: string[];
  };
  effective: {
    max_intents: number;
    max_cost_usd: number;
    max_tool_calls: number;
    max_wall_seconds: number;
  };
}

// Settlement audit recorded when a task reaches a terminal state.
export interface TaskReview {
  task_id: number;
  status: string;
  open_goals: number;
  met_goals: number;
  confirmed_facts: number;
  qualifying_findings: number;
  false_positives: number;
  reviewed_at: string;
}

// One rollup of a task's graph and findings.
export interface TaskIntel {
  task_id: number;
  status: string;
  open_goals: number;
  met_goals: number;
  confirmed_facts: number;
  qualifying_findings: number;
  finding_cases: number;
  findings_by_class: Record<string, number>;
}

// Findings describing the same issue, consolidated under one case.
export interface FindingCase {
  id: number;
  task_id: number;
  vulnclass: string;
  signature: string;
  created_at: string;
  members: { finding_id: number; role: "primary" | "duplicate" | string }[];
}

export interface TaskFileEntry {
  name: string;
  dir: boolean;
  size: number;
  modified_at: number;
}

export interface TaskCategory {
  id: number;
  name: string;
  task_count: number;
  created_at: string;
  updated_at: string;
}

export interface TaskTemplate {
  id: number;
  name: string;
  description: string;
  goal: string;
  category_id?: number | null; // preset category; null/absent = none
  intercept_rules?: AssetInterceptRuleInput[]; // preset task-level block/allow rules
  created_at: string;
  updated_at: string;
}

export interface DeleteTaskOptions {
  delete_assets: boolean;
  delete_traffic: boolean;
  delete_files: boolean;
  delete_findings: boolean;
  delete_llm_records: boolean;
}

export interface DeleteTaskResult {
  deleted: string;
  assets_deleted: number;
  assets_detached: number;
  traffic_deleted: number;
  files_deleted: boolean;
  findings_deleted: number;
  llm_records_deleted: number;
  cleanup_warning?: string;
}

export type TaskArchiveState =
  | "archive_queued"
  | "archiving"
  | "archive_failed"
  | "ready"
  | "restore_queued"
  | "restoring"
  | "restore_failed"
  | "delete_queued"
  | "deleting"
  | "delete_failed";

export interface TaskArchiveTokenStats {
  calls?: number;
  input_tokens?: number;
  output_tokens?: number;
  cache_read_tokens?: number;
  cache_write_tokens?: number;
}

export interface TaskArchive {
  id: number;
  task_id: number;
  state: TaskArchiveState;
  phase: string;
  progress: number;
  error?: string;
  warnings?: string[];
  format_version: number;
  sha256?: string;
  original_size: number;
  compressed_size: number;
  task_name: string;
  task_description: string;
  task_goal: string;
  original_status: TaskStatus;
  category_id?: number;
  category_name?: string;
  source_task_ids: number[];
  remaining_timeout_seconds: number;
  data_counts: Record<string, number>;
  aggregate_stats: {
    tokens?: TaskArchiveTokenStats;
    skills?: Record<string, number>;
    tools?: Record<string, number>;
    findings?: Record<string, number>;
  };
  archived_at?: string;
  requested_at: string;
  created_at: string;
  updated_at: string;
}

export interface TaskArchivePage {
  items: TaskArchive[];
  total: number;
  page: number;
  size: number;
}

export interface ArchiveBatchItem {
  id: string;
  archive_id?: number;
  ok: boolean;
  queued: boolean;
  error?: string;
}

// ---- Asset graph (global, shared across tasks) ----
export type AssetType =
  | "company"
  | "domain"
  | "ip"
  | "port"
  | "service"
  | "site"
  | "endpoint"
  | "parameter"
  | "tech"
  | "credential"
  | "data";

export type NodeState = "observed" | "confirmed" | "tombstoned";

export interface AssetNode {
  id: string;
  type: AssetType;
  name: string;
  key: string; // nkey
  value?: string;
  company_id?: string; // owning company asset id; empty = unassigned
  state: NodeState;
  confidence: number; // 0..1
  attrs?: Record<string, unknown>;
  first_seen: string;
  last_seen: string;
}

export type AssetRel =
  | "owns"
  | "resolves"
  | "exposes"
  | "runs"
  | "serves"
  | "has_endpoint"
  | "has_param"
  | "fingerprinted"
  | "authenticates_as"
  | "reachable"
  | "has_subdomain";

export interface Edge {
  src: string;
  dst: string;
  rel: AssetRel | ExploreRel;
}

// Task asset view — server-side enriched, paginated.
export interface TaskAssetRef {
  id: string;
  name?: string;
  key: string;
  attrs?: Record<string, unknown>;
}

export interface TaskAssetItem extends AssetNode {
  techs?: TaskAssetRef[];
  auth?: TaskAssetRef[];
  params?: TaskAssetRef[];
}

export interface TaskAssetView {
  counts: Record<string, number>;
  total: number;
  items: TaskAssetItem[];
}

// ---- New unified asset model (new backend) ----
export type NewAssetType = "root_domain" | "ip" | "subdomain" | "app" | "service" | "endpoint";

export interface Asset {
  id: number;
  type: NewAssetType;
  company_id?: number;
  task_ids: number[];
  domain?: string;
  root_domain?: string;
  ip?: string;
  c_segment?: string;
  port?: number;
  icp?: string;
  bound_domains?: string[];
  open_ports?: { port: number; service?: string }[];
  record_type?: string;
  record_value?: string[] | string;
  bundle_id?: string;
  app_name?: string;
  category?: string;
  app_description?: string;
  app_icp?: string;
  url?: string;
  service_type?: string;
  service_name?: string;
  favicon_mmh3?: string;
  status_code?: number;
  content_length?: number;
  page_title?: string;
  technologies?: string[];
  auth?: Record<string, unknown>[];
  method?: string;
  params?: Record<string, unknown>[];
  extra?: Record<string, unknown>;
  last_seen: string;
  task_source?: string;
  task_source_summary?: string;
  task_source_node_id?: number;
}

export interface IntentAsset {
  intent_id: number | string;
  asset_id: number;
  type: NewAssetType;
  label: string;
  source: string;
  source_summary: string;
  source_node_id?: number;
  source_task_id: number;
  inherited: boolean;
}

export interface TaskAssetMutation {
  requested: number;
  attached: number;
  existing: number;
}

export interface TaskAssetScopeMutation {
  requested: number;
  assets_linked: number;
  assets_existing: number;
  scopes_added: number;
  scopes_existing: number;
}

// ---- Asset coverage graph (per task) ----
// A node in the force-directed "asset coverage graph". key is unique: asset="a:<id>", company="c:<id>",
// root domain with no asset row="r:<domain>". in_scope=false marks gray context-only nodes used for edges.
export interface CoverageGraphNode {
  key: string;
  kind: "company" | "root_domain" | "subdomain" | "ip" | "service" | "app" | "endpoint";
  label: string;
  tested: boolean;
  in_scope: boolean;
  asset_id?: number;
  company_id?: number;
  domain?: string;
  root_domain?: string;
  ip?: string;
  url?: string;
  port?: number;
  service_type?: string;
  app_name?: string;
  page_title?: string;
  status_code?: number;
}

export interface CoverageGraphEdge {
  src: string;
  dst: string;
}

export interface CoverageGraphData {
  nodes: CoverageGraphNode[];
  edges: CoverageGraphEdge[];
}

// Intents/facts/findings an asset is linked to in this task's exploration graph (for the coverage-graph node drawer).
export interface CoverageAssetRef {
  id: number;
  kind: string;
  state: string;
  summary: string;
  source_task_id?: string;
  inherited?: boolean;
}
export interface CoverageAssetRefs {
  intents: CoverageAssetRef[];
  facts: CoverageAssetRef[];
  findings: CoverageAssetRef[];
}

// ---- Workspace file manager (workDir) ----
export interface WorkspaceEntry {
  name: string;
  path: string; // workspace-relative, forward slashes
  dir: boolean;
  size: number;
  mtime: number; // unix millis
}
export interface WorkspaceListing {
  path: string;
  entries: WorkspaceEntry[];
}
export interface WorkspaceFile {
  path: string;
  size: number;
  binary: boolean;
  too_large?: boolean;
  content?: string;
}

// One entry of the task's test scope (coverage denominator + authorization boundary).
export interface TaskScopeRow {
  id: number;
  task_id: number;
  kind: "company" | "root_domain" | "subdomain" | "ip" | "cidr" | "icp" | "keyword";
  company_id?: number;
  company_name?: string; // resolved by the backend JOIN on companies; only set when kind=company
  domain?: string;
  net?: string;
  value?: string;
  source: "auto" | "agent" | "manual";
  reason?: string;
}

export type CompanyScopeKind = "domain" | "ip" | "cidr" | "icp" | "keyword";

// Structured asset scope rules submitted when creating a company.
export interface CompanyScopeRule {
  kind: CompanyScopeKind;
  value: string;
}

// Result of an asset scope write. errors are invalid rows from this submission; warnings are pre-existing data issues
// unrelated to this submission that would still make the ownership result unexpected (e.g. an asset whose ip field holds a hostname).
export interface CompanyScopeMutation {
  added: number;
  skipped: number;
  invalid: number;
  errors?: string[];
  warnings?: string[];
}

// One company asset scope rule entry (the single source of truth for ownership).
export interface ScopeRow {
  id: number;
  company_id: number;
  kind: CompanyScopeKind;
  domain?: string; // set when kind=domain
  net?: string; // set when kind=ip|cidr
  value?: string; // may be returned directly by the backend when kind=icp|keyword
  raw: string; // raw user input, used for display and refill
  reason?: string;
}

// Company: asset nodes with type=company + icon + asset count + asset scope rules.
export interface Company {
  id: number;
  name: string;
  logo?: string; // remote icon URL; when empty the frontend uses the first letter of the name
  asset_count: number;
  scope?: ScopeRow[];
}

// ---- Exploration graph (per task) ----
export type ExploreKind = "task" | "begin" | "goal" | "intent" | "fact" | "finding" | "hint" | "digest";
export type GoalState = "open" | "met" | "abandoned";
export type IntentState = "open" | "running" | "paused" | "done" | "blocked" | "exhausted" | "stopped";
export type FindingState = "confirmed" | "dismissed";
export type HintState = "active" | "consumed";
export type ExploreRel = "spawns" | "derived_from" | "yields" | "proves" | "covers";

export interface TaskNode {
  id: string;
  type: ExploreKind;
  payload?: string;
  priority: number; // 0..10
  state: string; // GoalState | IntentState | FindingState | HintState
  origin: string;
  ts: string;
  source_task_id?: string;
  inherited?: boolean;
  delete_reason?: string; // deletion reason when an intent is soft-deleted (state='deleted')
}

// One broadcast-board page: nodes paginated by creation order + the edges touching this page + the nodes at the other end (refs, indexed by id),
// so every broadcast can explain "where it came from and what it produced" without pulling the whole graph.
export interface ExplorationNodePage {
  items: TaskNode[];
  total: number;
  page: number;
  size: number;
  edges: Edge[];
  refs: Record<string, TaskNode>;
  // node id -> the asset that node anchors (shown when a broadcast expands; includes this page's nodes and their neighbors).
  assets: Record<string, FindingAsset[]>;
}

export interface ExplorationNodeQuery {
  page?: number;
  size?: number;
  kinds?: ExploreKind[];
  states?: string[];
  q?: string;
  order?: "asc" | "desc";
}

// Goal used by the goal management card (the backend has already split payload into text/vulnclass).
export interface TaskGoal {
  id: string;
  text: string;
  vulnclass?: string;
  state: string; // GoalState
  origin?: string;
  target?: string[];
  success_criteria?: string;
  proof_required?: string;
  min_severity?: string;
  goal_mode?: string;
  budget_max_intents?: number;
  coverage_min_pct?: number;
  // Provenance: derived (LLM decomposition), default (targets-only) or fallback.
  source?: string;
  ts: string;
}

export interface GoalProof {
  id: number;
  goal_node_id: number;
  evidence_node_id: number;
  goal_digest: string;
  evidence_digest: string;
  reason: string;
  actor: string;
  created_at: string;
  verified: boolean;
  verify_detail: string;
}

// Operation constraint used by the constraint management card (allow=allowed / deny=forbidden).
export type ConstraintKind = "allow" | "deny";
export interface TaskConstraint {
  id: string;
  kind: ConstraintKind;
  text: string;
  origin?: string;
  ts?: string;
}

// ---- Findings ----
export type Severity = "critical" | "high" | "medium" | "low";

// Finding triage status: open / in progress / confirmed / resolved / fixed / false positive / ignored / duplicate / risk accepted.
export type FindingStatus =
  | "pending"
  | "in_progress"
  | "confirmed"
  | "needs_evidence"
  | "needs_review"
  | "resolved"
  | "fixed"
  | "false_positive"
  | "ignored"
  | "duplicate"
  | "risk_accepted"
  | "quarantined";

// FindingAsset is an asset bound to a finding (label pre-rendered by the backend).
export interface FindingAsset {
  id: string;
  type: string;
  label: string;
}

export interface Finding {
  traffic_count?: number;
  evidence_version?: number;
  report_evidence_version?: number;
  report_stale?: boolean;
  id: string;
  finding_id?: string; // row id in the standalone findings table; handle for status updates (may be missing on older in-task nodes)
  vulnclass: string;
  name?: string; // finding name; display falls back to vulnclass when empty
  severity: Severity;
  status: FindingStatus;
  summary: string;
  evidence: string;
  report?: string; // detailed report (Markdown); only returned by the detail endpoint, empty in lists
  intent_id?: string;
  param_id?: string;
  task_id?: string;
  task_description?: string;
  source_task_id?: string;
  inherited?: boolean;
  assets?: FindingAsset[];
  // Triage explanation: why the finding is duplicate / needs evidence / needs review.
  acceptance_reason?: string;
  missing_evidence?: string[];
  triage_actor?: string;
  triage_at?: string;
  verification_status?: string;
  verification_note?: string;
  poe_level?: number;
  duplicate_of?: string;
  duplicate_of_name?: string;
  ts: string;
}

export interface FindingReceipt {
  id: number;
  finding_id: number;
  artifact_url: string;
  artifact_sha256: string;
  command: string;
  expected: string;
  output_digest: string;
  output_excerpt?: string;
  control_ok: boolean;
  created_by: string;
  created_at: string;
}

export interface FindingColdReview {
  id: number;
  finding_id: number;
  role: string;
  verdict: string;
  confidence: string;
  duplicate_of?: number;
  summary: string;
  model?: string;
  created_at: string;
}

// FindingsPage is the server-side paginated response for the findings list.
export interface FindingsPage {
  items: Finding[];
  total: number;
  page: number;
  page_size: number;
}

export interface FindingGroup {
  task_id: string | number | null;
  task_name?: string; // optional task name; empty/absent = unnamed
  task_description: string;
  task_status: string;
  count: number;
  critical: number;
  high: number;
  medium: number;
  low: number;
  last_found_at: string;
}

export interface FindingGroupsPage {
  items: FindingGroup[];
  total: number;
  finding_total: number;
  page: number;
  page_size: number;
}

export interface FindingDeepenResponse {
  task_id: string;
  intent_id: string;
  state: IntentState;
  queued: boolean;
}

// FindingStats aggregates the whole findings table (stat cards + vulnclass dropdown); computed server-side, unaffected by pagination.
export interface FindingStats {
  total: number;
  pending: number;
  critical: number;
  high: number;
  medium: number;
  low: number;
  vulnclasses: string[];
  tasks: FindingTaskOption[];
}

// FindingTaskOption is one item in the findings page "by task" filter: a task that has findings (an empty description means the task was deleted,
// in which case the frontend falls back to showing the id) plus its finding count.
export interface FindingTaskOption {
  id: string | number;
  name?: string; // optional task name; empty/absent = unnamed
  description: string;
  count: number;
}

// FindingQuery holds pagination/filter/sort parameters for the findings list.
export interface FindingQuery {
  page: number;
  pageSize: number;
  severity?: "all" | Severity;
  status?: "all" | FindingStatus;
  vulnclass?: string;
  task?: string; // task id; "all"/empty = no task filter
  query?: string;
  sort?: "severity" | "confirmed_first" | "time";
  // hide triage duplicates from the default list (explicit status filter wins)
  hide_duplicates?: boolean;
  // asset tree node key; selecting a node selects its whole subtree. empty = no asset filter.
  assetScope?: string;
}

// ---- Findings by asset (asset view) ----
export type FindingAssetKind = "company" | "root_domain" | "subdomain" | "ip" | "service" | "app" | "endpoint" | "none";

// FindingAssetNode is a node in the asset tree. key looks like a:<id> (asset), c:<id> (company),
// r:<domain> (root domain with no asset row), __none__ (no linked asset).
export interface FindingAssetNode {
  key: string;
  parent?: string;
  kind: FindingAssetKind;
  label: string;
  asset_id?: number;
  company_id?: number;
  self: number; // findings attached directly to this asset
  total: number; // including descendants, deduplicated by finding
  critical: number;
  high: number;
  medium: number;
  low: number;
  last_found_at: string;
}

export interface FindingAssetTree {
  nodes: FindingAssetNode[];
  finding_total: number;
  truncated: boolean;
  dropped_kinds?: string[];
}

// FINDING_UNASSIGNED_ASSET matches the backend's db.FindingUnassignedAsset.
export const FINDING_UNASSIGNED_ASSET = "__none__";

// ---- Activity / sessions ----
export type ActivityKind =
  | "tool_use"
  | "tool_result"
  | "text"
  | "thinking"
  | "result"
  | "user"
  | "intent" // LLM-generated exploration objective leading a worker session (UI-synthesized)
  | "round" // planner round boundary marker (engine-emitted)
  | "usage" // live cumulative token usage (per model turn); not rendered
  | "llm_switch" // automatic/manual task-level LLM switch
  | "llm_failover" // task-level provider switch / chain exhaustion audit event
  | "intercept_request" // user-approval request from the intercept layer
  | "generating"; // one record when a model turn starts; the UI derives the elapsed status from it

// ChatAttachment is one uploaded file: path is relative to the session/task working directory (the agent's CWD).
export interface ChatAttachment {
  name: string;
  path: string;
  size: number;
  abs?: string; // absolute path (returned for scope=staging uploads; write it into the description before creating a task)
}

export interface Activity {
  seq: number;
  intent_id?: string;
  worker: string; // session owner: planner | mainagent | work#1 ...
  ts: string;
  kind: ActivityKind;
  tool?: string;
  tool_use_id?: string;
  is_error?: boolean;
  summary: string;
  detail?: string;
  metadata?: {
    llm_transition?: LLMTransition;
    // Structured approval id (FE-3). Backend emit is an integrator follow-up;
    // the client prefers this over scraping "(#N)" out of the summary text.
    pending_id?: number;
  };
  source_task_id?: string;
  inherited?: boolean;
  main_seg?: number; // main-agent conversation segment (present only on worker="mainagent" rows)
  // token usage (present only on kind='result')
  input_tokens?: number;
  output_tokens?: number;
  cache_read_tokens?: number;
  cache_write_tokens?: number;
}

export interface LLMAuditProfile {
  id: number;
  name: string;
  format: string;
  model: string;
}

export interface LLMTransition {
  mode: "automatic" | "manual" | "exhausted";
  reason: string;
  previous?: LLMAuditProfile;
  next?: LLMAuditProfile;
}

export interface TaskLLMResolution {
  profile_id?: number;
  name: string;
  format: string;
  model: string;
  source: "task_chain" | "agent_binding" | "global_profile" | "environment" | "global";
  available: boolean;
  reason?: string;
}

export interface TaskLLMResolutions {
  mainagent: TaskLLMResolution;
  planner: TaskLLMResolution;
  worker: TaskLLMResolution;
}

// ---- Agent triggers (P3 scheduling, custom agents only) ----
export interface AgentTrigger {
  id: number;
  agent_key: string;
  enabled: boolean;
  interval_sec: number; // schedule: every N seconds (0 = not scheduled)
  on_finding: boolean; // trigger when any task records a finding
  on_goal_met: boolean; // trigger when any task meets a goal
  on_task_timeout: boolean; // trigger when any task times out
  on_tool_call: boolean; // trigger when a selected tool is called (execution finished)
  on_task_create: boolean; // trigger when any task is created
  interval_message: string; // separate user message per trigger condition
  finding_message: string;
  goal_message: string;
  task_timeout_message: string;
  tool_call_message: string;
  task_create_message: string;
  tool_names: string[]; // tool keys selected for on_tool_call (at least one)
  last_fire?: string;
}

// ---- Conversations (chat page) ----
export interface ActiveFindingRetest {
  id: number;
  finding_id: string;
  conversation_id: number;
  status: "pending" | "running";
}

export interface FindingRetest {
  id: number;
  finding_id: number;
  conversation_id: number | null;
  status: "pending" | "running" | "completed" | "failed" | "stopped";
  verdict: "" | "reproduced" | "fixed" | "inconclusive";
  notes: string;
  summary: string;
  evidence: string;
  error: string;
  created_at: string;
  started_at: string | null;
  finished_at: string | null;
}

export interface Conversation {
  id: number;
  running?: boolean; // live server state, returned with the conversation list
  agent_key: string;
  title: string;
  llm_profile_id?: number;
  pinned?: boolean;
  pinned_at?: string | null;
  created_at: string;
  updated_at: string;
}

// ---- Backend logs (/logs page) ----
export interface LogLine {
  seq: number;
  db_id?: number; // server_logs.id; present for DB-persisted lines
  ts: string;
  level: "info" | "warn" | "error";
  tag: string;
  text: string;
}

export type SessionRole = "mainagent" | "planner" | "worker" | "system";
export type SessionStatus = "running" | "paused" | "done" | "blocked" | "exhausted" | "pending" | "stopped" | "deleted";

// Daily token aggregate bucket (GET /api/tokens/daily).
export interface DailyTokenBucket {
  date: string; // "YYYY-MM-DD"
  input_tokens: number;
  output_tokens: number;
  cache_read_tokens: number;
  cache_write_tokens: number;
}

// Per-worker token usage (GET /api/exploration/tokens).
export interface TokenUsage {
  worker: string;
  input_tokens: number;
  output_tokens: number;
  cache_read_tokens: number;
  cache_write_tokens: number;
}

export interface SessionTokenUsage {
  session: string;
  input_tokens: number;
  output_tokens: number;
  cache_read_tokens: number;
  cache_write_tokens: number;
}

export interface BatchControlItem {
  id: string;
  ok: boolean;
  status?: string;
  queued?: boolean;
  error?: string;
}

// Per-task result of a bulk category change. Failure can only mean the task was deleted; the category write itself is atomic.
export interface BatchCategoryItem {
  id: string;
  ok: boolean;
  error?: string;
}

// Whole-task (all agents) token aggregate.
export interface TokenTotal {
  /** Money for this scope (priced calls only). */
  cost_usd?: number;
  /** Calls whose price is unknown, excluded from cost_usd. */
  unpriced_calls?: number;
  input_tokens: number;
  output_tokens: number;
  cache_read_tokens: number;
  cache_write_tokens: number;
}

// Global per-profile token spend from the llm_usage ledger (GET /api/tokens/usage).
export interface ProfileUsage {
  profile_name: string;
  calls: number;
  tasks: number;
  input_tokens: number;
  output_tokens: number;
  cache_read_tokens: number;
  cache_write_tokens: number;
}

// One (profile, UTC day) token bucket for the dashboard's daily chart (new source).
export interface ProfileDayUsage {
  profile_name: string;
  date: string; // YYYY-MM-DD
  input_tokens: number;
  output_tokens: number;
  cache_read_tokens: number;
}

// Response of GET /api/tokens/usage — the dashboard's "new" (llm_usage) token view.
export interface UsageStats {
  by_profile: ProfileUsage[];
  daily: ProfileDayUsage[];
  /** Charge for the same window. unpriced_calls are excluded from cost_usd, not counted as free. */
  cost?: CostTotals;
}

/** A money figure plus the calls that could not be priced. */
export interface CostTotals {
  cost_usd: number;
  priced_calls: number;
  unpriced_calls: number;
}

// Per-model token usage for one task (GET /api/llm/records/by-model), from the
// always-on llm_usage metering ledger. calls = number of LLM calls on this model.
export interface ModelTokenStat {
  model: string;
  calls: number;
  /** Summed charge of the calls with a known price; unpriced_calls are the rest. */
  cost_usd?: number;
  unpriced_calls?: number;
  input_tokens: number;
  output_tokens: number;
  cache_read_tokens: number;
  cache_write_tokens: number;
}

export interface Session {
  id: string;
  role: SessionRole;
  title: string;
  status: SessionStatus;
  live: boolean;
  last_activity: string;
  intent_id?: string;
  source_task_id?: string;
  inherited?: boolean;
  seg?: number; // main-agent session: which conversation segment (0 = original)
}

// ---- Security ----
export interface AuditEntry {
  ts: string;
  tool: string;
  action: "allow" | "block";
  reason?: string;
  command?: string;
}

export interface Audit {
  entries?: AuditEntry[];
  attributions?: Record<string, number>;
}

// ---- Traffic ----
export interface TrafficExchange {
  id: string;
  ts: string;
  host: string;
  method: string;
  url: string;
  status: number;
  content_type: string;
  resp_len: number;
}

export interface TrafficResp {
  enabled: boolean;
  proxy?: string;
  count?: number; // global total (unfiltered)
  total?: number; // rows matching the current filter (for pagination)
  page?: number;
  size?: number;
  exchanges?: TrafficExchange[];
}

// Full raw request/response of one exchange (lazy-loaded on row select).
export interface TrafficDetail {
  req: string;
  resp: string;
}

// One distinct recorded host with its exchange count (target picker).
export interface TrafficHost {
  host: string;
  count: number;
}

// ---- App settings (runtime toggles) ----
/**
 * GET/PUT /api/settings/oob - the out-of-band callback collaborator.
 *
 * The public URL is what a payload embeds; the DNS half is opt-in because it binds port 53 and
 * is normally reached through the authoritative server for the callback zone.
 */
export interface OOBDNSSettings {
  /** Whether the DNS resolver is listening right now. */
  enabled: boolean;
  /** Bound address when running, otherwise the configured one. */
  addr?: string;
  /** Suffix a DNS payload should use, derived from the public URL's hostname (no port). */
  zone?: string;
  /** Ready-to-use example name, e.g. "<token>.collab.example.com". */
  name_hint?: string;
  /** Listener up AND zone known: a DNS payload can work right now. */
  ready: boolean;
}

/** GET/PUT /api/settings/oob. */
export interface OOBSettings {
  /** Externally reachable base URL, e.g. https://collab.example.com (empty = not configured). */
  public_url: string;
  dns: OOBDNSSettings;
}

export interface Settings {
  traffic_capture: boolean;
  agent_traffic_binding: boolean; // the agent auto-binds traffic evidence, off by default; does not affect manual binding
  llm_record: boolean; // LLM recording switch (off by default); when off no LLM call is recorded
  // Auto-approves test-account provisioning, verification, and credential reveal (get with reveal=true); only delete still asks.
  account_auto_approve?: boolean; // default false
  // Auto-approves sensitive Playwright browser actions on a held task lease.
  browser_auto_approve?: boolean; // default false
  // Global browser flow lists (bare hostnames; redirects followed but never promoted into task scope).
  browser_flow_hosts?: string;
  browser_collaborator_host?: string;
  // Program & egress scope policy.
  egress_scope_mode?: string; // "warn" | "block"
  hackerone_username?: string;
  // Web search. brave_key_set / tavily_key_set reflect whether a key is stored
  // (the values are never returned). On PUT, send the corresponding field to set/clear.
  web_search_enabled: boolean;
  web_search_backend: string; // "ddgs" | "brave-free" | "tavily" | "deepseek"
  brave_key_set: boolean;
  tavily_key_set: boolean;
  // write-only: only sent on PUT to store/clear the key.
  brave_search_api_key?: string;
  tavily_search_api_key?: string;
  // External recon / service_intel provider keys. *_set booleans are read-only presence flags;
  // *_api_key(s) fields are write-only (omit/null to keep stored value, "" to clear).
  shodan_keys_set?: boolean;
  virustotal_keys_set?: boolean;
  securitytrails_key_set?: boolean;
  urlscan_key_set?: boolean;
  leakix_key_set?: boolean;
  netlas_key_set?: boolean;
  fofa_key_set?: boolean;
  shodan_api_keys?: string;
  virustotal_api_keys?: string;
  securitytrails_api_key?: string;
  urlscan_api_key?: string;
  leakix_api_key?: string;
  netlas_api_key?: string;
  fofa_api_key?: string;
  // standalone egress proxy (http/https/socks5) used to reach search endpoints; unrelated to the traffic-recording MITM proxy. empty = direct.
  web_search_proxy?: string;
  // Global egress proxy (http/https/socks5, may include user:pass); all target traffic goes through it. With traffic capture on it is the
  // MITM upstream; with capture off it is injected directly into the agent's bash/WebFetch. empty = direct.
  global_proxy?: string;
  python_interpreter?: string; // python interpreter path for custom script tools (empty = detected at runtime)
  workers?: number; // concurrent worker agents (default 3); applies to tasks started afterwards
  // Task concurrency cap: max number of concurrently "running" tasks. Off = unlimited; when on, new tasks queue above the cap and start as slots free up.
  task_concurrency_enabled?: boolean; // default false
  task_concurrency_limit?: number; // default 5 once enabled
  // LLM polling (failover). Off by default; when on, agents with "no model specified" fail over from an unavailable profile
  // (insufficient balance / invalid key / rate limited / service error) to the next one.
  llm_pool_enabled?: boolean; // default false
  // Whether agents/tasks bound to a specific profile also fall back to the polling chain on failure. Default false = bound means exclusive.
  llm_pool_bind_fallback?: boolean;
  // Scope of operation-constraint injection (both on by default): append the task's allow/deny constraints to the matching agent's system prompt.
  constraints_inject_planner?: boolean;
  constraints_inject_worker?: boolean;
  // Experimental: noa model-driven context compaction (off by default). When on, the platform's four agent types (planner/
  // worker/main agent/chat) hand context compaction to noa instead of the built-in compaction; read once per run and applied to
  // runs started afterwards.
  noa_compaction?: boolean;
  // ---- Finding IM push (channels are standalone resources, see /api/notify/*; only three global settings live here) ----
  notify_enabled?: boolean; // master push switch, on by default; one-click stop-bleeding during maintenance
  notify_public_base_url?: string; // external base address used for finding detail links; empty = messages carry no link
  notify_digest_interval_min?: number; // digest mode period in minutes, default 30
}

export type SettingsPatch = Partial<Settings>;

// ---- Finding IM push ----

// NotificationFilter holds a channel's filter conditions; every field is optional and absent means no filtering.
// The backend validates nothing: a malformed config is treated as a match (better to over-push than to miss).
export interface NotificationFilter {
  min_severity?: string; // "" | low | medium | high | critical
  task_ids?: number[]; // empty = any; non-empty requires an intersection with the finding's task
  asset_ids?: number[]; // empty = any; non-empty requires an intersection with the finding's anchored assets
  vulnclass_include?: string[]; // empty = accept all; non-empty requires the vulnclass to match one of the keywords (case-insensitive substring)
  vulnclass_exclude?: string[]; // matching any keyword excludes it (exclusion wins over inclusion)
  on_status_change?: boolean; // whether to also receive finding triage status change events
  // Bounty program alerts (new assets, new programs, reopened programs) are opt-in like status changes. min_severity also applies to
  // them (an alert with no known severity passes); task_ids, asset_ids and the vulnclass keywords are finding-only and do not.
  on_program_events?: boolean;
  program_platforms?: string[]; // "hackerone" | "hackenproof" | "bugcrowd"; empty = every platform
  program_bounty_only?: boolean; // skip alerts from programs that pay no bounty
}

// NotificationChannel is a channel instance. config fields vary by kind,
// and credential fields are replaced on read with a "__masked__" prefixed value - sending it back unchanged means "leave as is".
export interface NotificationChannel {
  id: number;
  name: string;
  kind: string;
  enabled: boolean;
  mode: "realtime" | "digest";
  config: Record<string, unknown>;
  filter: NotificationFilter;
  rate_per_min: number;
  created_at: string;
  updated_at: string;
  // secret_keys is supplied by the backend per channel type; the frontend renders password fields and the "leave empty to keep" hint from it,
  // without hardcoding any channel knowledge.
  secret_keys: string[];
}

export interface ChatBridgeIdentity {
  id: string;
  username: string;
  name: string;
}

export interface ChatBridgeStatus {
  // off: disabled or not configured; connecting: checking the token; online: polling; error: see last_error.
  state: "off" | "connecting" | "online" | "error";
  bot?: ChatBridgeIdentity;
  last_error?: string;
  last_error_at?: string;
  last_poll_at?: string;
  last_update_at?: string;
}

export interface ChatBridge {
  kind: string;
  configured: boolean;
  enabled: boolean;
  // Masked: credential fields come back as "__masked__…"; sending them back unchanged keeps the stored value.
  config: Record<string, unknown>;
  allowed_chats: string[];
  allowed_users: string[];
  share_text: boolean;
  secret_keys: string[];
  status: ChatBridgeStatus;
  updated_at?: string;
}

// NotificationKind is the channel type metadata returned by /api/notify/meta.
export interface NotificationKind {
  kind: string;
  default_rate_per_min: number;
  secret_keys: string[];
}

export interface NotificationMeta {
  kinds: NotificationKind[];
  enabled: boolean;
  public_base_url: string;
  digest_interval_min: string;
  defaults: { digest_interval_min: number };
  stats: {
    channels: number;
    channels_on: number;
    pending: number;
    failed: number;
    sent_today: number;
    backlog_age_ms: number;
  };
}

// NotificationDelivery is one delivery record, used for delivery history and retrying failures.
export interface NotificationDelivery {
  id: number;
  finding_id: string;
  event_kind: string; // finding_created | finding_status_changed
  channel_id: number;
  channel_name: string;
  channel_kind: string;
  state: "pending" | "sending" | "sent" | "failed" | "skipped";
  attempts: number;
  last_error: string;
  batch_id?: number;
  created_at: string;
  sent_at?: string;
  next_attempt_at: string;
  title: string;
  severity: string;
  /** Bounty program alerts (event_kind program_*) have no finding: finding_id is 0 and this id links the program. */
  program_id?: number;
  /** hackerone | hackenproof | bugcrowd, for program alerts. */
  platform?: string;
}

// ---- vision lane ----

/**
 * Which LLM profile reads screenshots. 0 means unbound, and analyze_image is not offered
 * to agents at all. Only openai, openai-responses and anthropic profiles are accepted by
 * the server, and the model behind it must actually accept image input.
 */
export interface VisionConfig {
  profile_id: number;
  /**
   * When true, analyze_image runs without a per-call approval prompt. Off by default: the
   * image leaves the machine for a third-party provider.
   */
  auto_approve: boolean;
}

// ---- browser traffic import ----

/** One manually captured exchange, exactly as a DevTools panel would hand it over. */
export interface BrowserImportExchange {
  url: string;
  method: string;
  headers?: Record<string, string>;
  body?: string;
  status?: number;
  response_headers?: Record<string, string>;
  response_body?: string;
  response_body_omitted?: boolean;
}

export interface BrowserImportResult {
  traffic_id: string;
  /** false when the same bytes were already imported: the import is idempotent. */
  new: boolean;
  hint_id: number;
  intent_id: number;
}

// ---- browser takeover (task detail → Browser tab) ----

/** States a persisted takeover row can be in (specs/003-browser-takeover). */
export type BrowserTakeoverRowState =
  | "operator_paused"
  | "operator_controlled"
  | "releasing"
  | "interrupted"
  | "blocked"
  | "released";

/** Handoff state shown by the UI: a lease with no takeover row is agent-active. */
export type BrowserTakeoverState = "agent_active" | BrowserTakeoverRowState;

export type BrowserTakeoverCheckpointStatus = "none" | "pending" | "verified" | "failed";

/** Actions accepted by POST /api/tasks/{taskId}/browser/leases/{leaseId}/recover. */
export type BrowserTakeoverRecoveryAction = "release" | "resume" | "release_and_resume";

export interface BrowserTakeoverView {
  id: number;
  lease_id: number;
  task_id: number;
  operator: string;
  state: BrowserTakeoverRowState;
  /** Current controller; empty unless state is operator_controlled. */
  controller: string;
  started_at: string;
  last_activity_at: string;
  idle_deadline_at: string;
  max_deadline_at: string;
  ended_at?: string;
  end_reason?: string;
  checkpoint_seq?: number;
  checkpoint_status: BrowserTakeoverCheckpointStatus;
  checkpoint_error?: string;
}

export interface BrowserLeaseCapabilities {
  storage_state: boolean;
  live_control: boolean;
}

/** One browser lease plus its current takeover row (null while the agent is active). */
export interface BrowserLeaseView {
  id: number;
  task_id: number;
  intent_id?: number;
  engine: string;
  status: string;
  proxy_policy?: string;
  profile_path: string;
  profile_slot: string;
  artifact_root: string;
  expires_at: string | null;
  capabilities: BrowserLeaseCapabilities;
  takeover_eligible: boolean;
  takeover_unavailable_reason: string;
  latest_checkpoint_seq: number;
  takeover: BrowserTakeoverView | null;
}

export interface BrowserTakeoverListResponse {
  leases: BrowserLeaseView[];
}

/** GET .../takeover returns the same lease view as one entry of the lease list. */
export type BrowserTakeoverStatusResponse = BrowserLeaseView;

/**
 * Response of the state-changing POSTs. A checkpoint failure can carry `error`
 * together with `takeover.state="blocked"`; the UI re-reads the lease list after
 * every action so the rendered state stays authoritative.
 */
export interface BrowserTakeoverActionResponse {
  takeover: BrowserTakeoverView;
  lease: BrowserLeaseView;
  checkpoint_seq?: number;
  checkpoint_status?: BrowserTakeoverCheckpointStatus;
  agent_active?: boolean;
  error?: string;
}

/**
 * One audit event. Deliberately omits the backend `metadata` blob: the UI renders
 * only these explicit safe fields so unexpected content can never reach the page.
 */
export interface BrowserTakeoverEvent {
  id: number;
  takeover_id: number;
  lease_id: number;
  task_id: number;
  actor: string;
  event: string;
  prior_state?: string;
  new_state?: string;
  reason?: string;
  outcome?: string;
  created_at: string;
}

export interface BrowserTakeoverEventsResponse {
  events: BrowserTakeoverEvent[];
}

// ---- LLM config ----
export interface LLMProfile {
  id: string;
  name: string;
  format: "openai" | "anthropic" | "openai-responses";
  base_url?: string;
  proxy?: string;
  model: string;
  api_key_hint?: string;
  rate_per_second: number;
  rate_per_minute: number;
  context_window_k?: number;
  // thinking switch (thinking.type): ""=not sent (default) | "disabled"=off | "enabled"=on
  thinking_type?: string;
  // thinking effort: ""=not sent (default) | "low"/"medium"/"high"/"xhigh"/"max"
  reasoning_effort?: string;
  is_default: boolean;
  // polling rank: higher is picked first. The active profile is always first in the chain regardless of this value.
  priority?: number;
  // true = not a failover target (can still be bound explicitly by an agent/task).
  pool_exclude?: boolean;
  // true (default) = streaming (SSE) | false = truly non-streaming (stream:false, returned in one shot).
  streaming?: boolean;
  // output cap per reply (tokens). 0 = do not send the field; the server default applies.
  // Not to be confused with context_window_k, which is the model's total capacity and is only used locally for the compaction threshold.
  max_tokens?: number;
  // Which request field name carries the cap; only meaningful for format="openai":
  // ""=max_tokens (default) | "max_completion_tokens" (the only one OpenAI reasoning models accept)
  max_tokens_field?: string;
  // Explicit context-compaction trigger in tokens. 0 = automatic thresholds derived from the context window;
  // >0 triggers compaction at this count (capped at the context window). Useful for long autonomous runs.
  compaction_threshold_tokens?: number;
  // Custom session header name: when non-empty every request carries this HTTP header, with the current session/intent session id as its value.
  // ""=not sent. For gateways that do prompt caching / sticky routing on a session-id header.
  session_header_key?: string;
  // This profile's retry overrides (connect/empty response/same-provider safety window). Empty/all 0 = follow the global policy.
  retry?: LLMRetryOverride;
}

// ---- LLM retry policy ----
// The two knobs for one retry layer. Both treat "0 = not configured":
//   attempts    0=use the default count | -1=disable this layer | >0=retry count
//   interval_ms 0=use default exponential backoff | >0=use this fixed millisecond interval
export interface LLMRetryRule {
  attempts: number;
  interval_ms: number;
}

// The three layers a single LLM profile can override (all retries that "follow the endpoint").
export interface LLMRetryOverride {
  connect: LLMRetryRule; // connect retry: connection reset/timeout/429/5xx, before the stream starts
  empty: LLMRetryRule; // empty response retry: completed with no content (openai format only)
  stream: LLMRetryRule; // same-provider safety window retry: replay the broken stream before any output was delivered
}

// Global policy = defaults for the three layers above + two global-only layers:
//   breaker polling circuit breaker (attempts=consecutive transient failures before tripping, interval_ms=fixed cooldown)
//   intent  intent rerun (rerun the whole intent after a worker ends with model_error)
export interface LLMRetryPolicy extends LLMRetryOverride {
  breaker: LLMRetryRule;
  intent: LLMRetryRule;
}

// ---- LLM polling (failover) ----
// A profile's position and health in the polling chain. state:
//   ok       healthy
//   degraded consecutive failures but below the breaker threshold
//   tripped  circuit open; skipped during cooldown (cooldown_secs is the remaining seconds)
export interface LLMPoolMember {
  profile_id: string;
  name: string;
  model: string;
  format: string;
  priority: number;
  active: boolean; // whether this is the active profile (always first in the chain)
  excluded: boolean; // pool_exclude: not part of polling
  state: "ok" | "degraded" | "tripped";
  fails: number;
  trips: number;
  cooldown_secs: number;
  last_error?: string;
  last_at?: string;
}

export interface LLMPoolStatus {
  enabled: boolean;
  bind_fallback: boolean;
  chain: LLMPoolMember[];
}

// ---- Agents ----
export interface Agent {
  id: string;
  key: string; // built-in keys are goals/planner/mainagent/worker; custom agents use a user-defined key
  name: string;
  description?: string;
  role: string;
  builtin: boolean;
  enabled: boolean;
  llm_profile_id?: number | null; // bound LLM profile; null/absent = follow the task/session/global setting
  max_turns?: number; // 0 = unlimited
  run_seconds?: number; // wall-clock cap for a single worker run (seconds); 0 = unlimited
  web_search?: boolean; // whether web search is enabled (gated by the system-wide switch)
  interactive_shell?: boolean; // whether the interactive shell is enabled (persistent PTY session tool family)
  // Post-trigger handling policy for P3 (only meaningful for custom agents)
  trigger_run_mode?: "serial" | "parallel"; // serial queue / one concurrent session per trigger
  trigger_merge_mode?: "by_task" | "all" | "none"; // serial only: merge per task / merge all / no merge
  trigger_max_parallel?: number; // parallel only: per-agent concurrency cap; 0 = unlimited
  // binding counts (list endpoint only): visible MCPs / visible Skills / bound tools
  mcp_count?: number;
  skill_count?: number;
  tool_count?: number;
}

export interface PromptVar {
  name: string;
  description: string;
  example: string;
  source: "exploration" | "runtime" | "distilled";
}

export interface PromptVersion {
  version: number;
  ts: string;
  note: string;
  template_text: string;
}

export interface AgentDetail {
  agent: Agent;
  prompt: string;
  variables: PromptVar[];
  versions: PromptVersion[];
  visibility: { mcp: number[]; skill: string[] };
  // selectable LLM profile candidates (for the "default model" dropdown); current binding is agent.llm_profile_id
  llm_profiles?: { id: number; name: string; model: string; is_default: boolean }[];
  wrapup_prompt?: string; // saved wrap-up prompt (empty = use the built-in default)
  wrapup_default?: string; // built-in default wrap-up prompt (placeholder / reset to default)
  wrapup_max_turns?: number; // saved wrap-up turn count (0 = use the built-in default)
  wrapup_max_turns_default?: number; // built-in default wrap-up turn count (for the "0=default N" hint)
  // task-level timeout wrap-up prompt (worker/planner only; the section shows only when task_timeout_wrapup_supported=true)
  task_timeout_wrapup_supported?: boolean;
  task_timeout_wrapup_prompt?: string;
  task_timeout_wrapup_default?: string;
  task_timeout_wrapup_max_turns?: number;
  task_timeout_wrapup_max_turns_default?: number;
}

// ---- MCP ----
export interface MCPToken {
  id: number;
  name: string;
  scopes: string[];
  created_at: string;
  last_used_at?: string;
  revoked_at?: string;
}

export interface MCPServer {
  id: number;
  name: string;
  transport: "stdio" | "http" | "sse";
  command?: string;
  args: string[];
  env: Record<string, string>;
  url?: string;
  enabled: boolean;
  insecure?: boolean; // http: skip TLS cert verification (self-signed servers)
  tools?: string[]; // mcp_tools_cache (names only, for the count)
  tools_checked_at?: string; // last live tools/list verification attempt
  tools_check_error?: string; // non-empty when that attempt failed
}

export interface MCPTool {
  name: string;
  description: string;
  schema?: Record<string, unknown>;
}

// ---- Skills ----
// Fields align with the agentskills.io open specification.
// description covers both "what the skill does" and "when to use it".
export interface SkillItem {
  name: string; // unique key = directory name
  description?: string; // required per spec; covers what + when to use
  license?: string; // optional: SPDX identifier or free text
  compatibility?: string; // optional: environment requirements
  mcps?: string[]; // MCP server names this skill unlocks on load
  files: string[]; // files in the skill directory
  // Call stats (skill_usage ledger). A skill that was never called: calls=0 and last_used absent.
  calls: number;
  tasks: number; // number of tasks that loaded it (chat sessions excluded)
  usage_agents: string[]; // agent keys that loaded it
  last_used?: string;
}

// SkillCall is one Skill() invocation (recent call list for a single skill).
export interface SkillCall {
  ts: string;
  agent_key: string;
  task_id: number; // 0 = not a task (chat session)
  session_id: string;
  args_len: number;
}

// MissingSkill is a skill that was referenced but does not exist - a "wanted but missing" gap.
export interface MissingSkill {
  skill: string;
  calls: number;
  agents: string[];
  last_used?: string;
}

// ---- Tools (built-in tool catalog) ----
// key + handler live in Go; only these fields are page-editable. system tools lock
// the key and the parameter *structure* (name/type/required) — the per-param
// description/default and the agent binding are what move.
export interface Tool {
  key: string;
  system: boolean;
  description: string;
  // eslint-disable-next-line @typescript-eslint/no-explicit-any
  schema: Record<string, any>; // full JSON-Schema (object with properties)
  agents: string[]; // bound agent keys
  enabled: boolean;
  kind?: "builtin" | "shell" | "command" | "script" | "http"; // custom tool type
  // eslint-disable-next-line @typescript-eslint/no-explicit-any
  exec?: Record<string, any>; // custom tool execution spec (kind!=builtin)
  deferred?: boolean; // deferred schema (SearchExtraTools/ExecuteExtraTool)
  calls?: number; // persistent runtime invocation count (older APIs may omit it)
}

// ---- Stats ----
export interface Stats {
  assets: number;
  engine_mode: EngineMode;
  llm_configured: boolean;
  roe_enabled: boolean;
  findings_confirmed: number;
  traffic_enabled?: boolean;
  active_task?: Partial<Task>;
}

// ---- Intercept Rules ----
export type InterceptAction = "allow" | "deny" | "ask";
export type InterceptMatchTarget = "tool_name" | "tool_input";
export type InterceptMatchType = "string" | "regex";

export interface InterceptRule {
  id: number;
  name: string;
  enabled: boolean;
  priority: number;
  match_target: InterceptMatchTarget;
  match_type: InterceptMatchType;
  pattern: string;
  action: InterceptAction;
  message: string;
  timeout_enabled: boolean;
  timeout_seconds: number;
  timeout_action: "deny" | "allow";
  created_at: string;
  updated_at: string;
}

// ---- Asset Intercept Rules (asset interception: global blocklist) ----
export type AssetInterceptKind =
  | "exact_domain"
  | "exact_ip"
  | "exact_url"
  | "fuzzy_domain"
  | "fuzzy_ip"
  | "fuzzy_url"
  | "cidr";

// action is only used on task-level rules: block=intercept (testing forbidden) allow=allowed (allowlist).
export type AssetInterceptAction = "block" | "allow";

// Input item for task-level asset block/allow rules (used when creating a task and editing task details).
export interface AssetInterceptRuleInput {
  action: AssetInterceptAction;
  kind: AssetInterceptKind;
  pattern: string;
  note: string;
  enabled: boolean;
}

export interface AssetInterceptRule {
  id: number;
  enabled: boolean;
  action?: AssetInterceptAction; // global rules omit this field (always intercept); task-level rules distinguish block/allow
  kind: AssetInterceptKind;
  pattern: string;
  note: string;
  builtin: boolean;
  created_at: string;
  updated_at: string;
}

export interface InterceptPending {
  decision_source?: "rule" | "model" | "unknown" | "";
  id: number;
  rule_id?: number;
  conversation_id?: number;
  task_id?: string;
  // Structured approval→intent mapping (FE-3). Backend emit is an integrator
  // item: server db.InterceptPending has no intent_id/session_key/node_id JSON
  // fields today (the intercept layer knows the node id — it derives the
  // "intent:<id>" session internally — but never emits it on pending rows).
  // When present the client uses these instead of parsing agent_name
  // ("work#2 · #17"); absent, the regex/equality fallback warns loudly.
  intent_id?: string | number;
  session_key?: string;
  agent_name: string;
  tool_name: string;
  // eslint-disable-next-line @typescript-eslint/no-explicit-any
  tool_input: Record<string, any>;
  status: "pending" | "allowed" | "denied" | "timeout";
  reason: string; // rule message or model rationale (model decisions carry a [model] prefix)
  decided_at?: string;
  created_at: string;
}

// JudgeConfig: global settings for model fallback approval (the model decides only when no intercept rule matched).
export interface JudgeConfig {
  enabled: boolean;
  profile_id: number; // 0 = follow the active/default profile
  prompt: string; // judge prompt; on GET the backend fills in the full built-in template when unset
  timeout_seconds: number; // model call timeout
  fail_action: "allow" | "ask" | "deny"; // fallback when the model errors/times out/returns unparseable output
  ask_timeout_seconds: number; // approval wait timeout after the model answers ask and it goes to a human
  ask_timeout_action: "allow" | "deny"; // default action after the approval wait times out
}

// JudgeUsage: cumulative token usage for model fallback approval (judge channel) + the last N days' daily series.
export interface JudgeDayUsage {
  date: string; // YYYY-MM-DD (UTC)
  calls: number;
  input_tokens: number;
  output_tokens: number;
}
export interface JudgeUsage {
  calls: number;
  input_tokens: number;
  output_tokens: number;
  cache_read_tokens: number;
  cache_write_tokens: number;
  daily: JudgeDayUsage[];
}

export interface InterceptApprovalFilter {
  status?: InterceptPending["status"];
  decision_source?: "rule" | "model" | "unknown";
}

// InterceptApprovalRow enriches InterceptPending with conversation/task and rule context.
export interface InterceptApprovalRow extends InterceptPending {
  conv_title: string; // "" if no linked conversation
  conv_agent_key: string; // "" if no linked conversation
  rule_name: string; // "" if rule was deleted
}

// ConvTokenSummary — one conversation's token total (+ profile/date) for merging
// chat usage into the dashboard token stats. GET /api/tokens/conversations.
export interface ConvTokenSummary {
  llm_profile_id: number | null;
  created_at: string;
  input_tokens: number;
  output_tokens: number;
  cache_read_tokens: number;
  cache_write_tokens: number;
}

// ---- Command recording (Bash execution history) ----
export interface CommandRecord {
  id: number;
  exploration_id: number;
  worker: string;
  tool: string;
  command: string; // raw tool input (JSON)
  output: string;
  is_error: boolean;
  created_at: string;
}

// Call stats for a single tool (/commands/stats); errors is the number of failures among them.
export interface ToolStat {
  tool: string;
  total: number;
  errors: number;
}

// ---- LLM recording ----
export interface LLMRecordItem {
  id: number;
  ts: string;
  model: string;
  profile_name: string;
  session_id: string;
  task_id: string;
  worker: string;
  latency_ms: number;
  input_tokens: number;
  output_tokens: number;
  cache_read: number;
  cache_write: number;
  status: string;
  error?: string;
}

export interface LLMRecordDetail extends LLMRecordItem {
  request_body: string;
  response_body: string;
  // Raw HTTP actually exchanged with the provider: the request is the full body sent by buildBody() (including the tool
  // schema) and the response is the raw SSE frame. request_body/response_body above are the normalized view, which
  // drops the tool schema and tool_use blocks. Empty for older records.
  raw_request?: string;
  raw_response?: string;
}

// One distinct task with its LLM-record count (task picker on the records page).
export interface LLMTask {
  task_id: string;
  count: number;
}

// The exact JSON sent to the review model, retained for all model verdicts.
export interface InterceptReviewInput {
  version: number;
  background?: {
    // worker_summary is retained only for immutable v2/v3 snapshots.
    source: "user_message" | "worker_summary";
    text: string;
    truncated?: boolean;
  };
  // Version 1 snapshots are immutable and remain readable in historical audits.
  task?: {
    task_id: number;
    description: string;
    goal: string;
    constraints: { id: number; kind: string; text: string; origin: string; created_at: number }[];
    truncated?: boolean;
  };
  working_directory?: string;
  worker_intent?: string;
  turn_input?: string;
  background_truncated?: boolean;
  // Legacy v1/v2 snapshots only; v3 never sends execution history.
  history?: {
    tool_use_id: string;
    tool: string;
    arguments_preview: string;
    result: string;
    status: "succeeded" | "failed";
    truncated?: boolean;
  }[];
  history_truncated?: boolean;
  correlation?: "exact" | "ambiguous" | "unavailable";
  tool_name: string;
  arguments: Record<string, unknown>;
}

// Immutable review snapshot plus separately recorded execution outcome.
export interface InterceptAudit {
  model_input?: InterceptReviewInput;
  model_input_digest?: string;
  run_id?: string;
  tool_use_id?: string;
  correlation: "exact" | "ambiguous" | "unavailable";
  input_digest: string;
  user_message: string;
  user_truncated?: boolean;
  context:
    | { kind: string; tool?: string; tool_use_id?: string; text: string; is_error?: boolean; truncated?: boolean }[]
    | null;
  context_truncated?: boolean;
  captured_at: string;
  model_fallback?: boolean;
  initial_action: "allow" | "ask" | "deny";
  initial_reason: string;
  effective_action?: "allow" | "deny";
  decision_reason?: string;
  rule_name?: string;
  config_digest?: string;
  profile_id?: number;
  execution_status: "not_started" | "not_executed" | "awaiting_result" | "succeeded" | "failed" | "unknown";
  output?: string;
  output_truncated?: boolean;
  execution_ended_at?: string;
}
export interface InterceptDetail extends InterceptApprovalRow {
  audit: InterceptAudit | null;
}

export type TrafficEvidenceRole = "baseline" | "proof" | "verification" | "supporting";
export interface TrafficEvidenceRef {
  traffic_id: string;
  role?: TrafficEvidenceRole;
  note?: string;
}
export interface TrafficEvidenceSnapshot {
  id: string;
  source_traffic_id: string;
  captured_at: number;
  url: string;
  method: string;
  status: number;
  content_type: string;
  req_head?: string;
  resp_head?: string;
  req_hash: string;
  resp_hash: string;
  req_len: number;
  resp_len: number;
}
export interface FindingTrafficBinding {
  id: string;
  finding_id: string;
  snapshot_id: string;
  role: TrafficEvidenceRole;
  note: string;
  position: number;
  created_at: string;
  snapshot: TrafficEvidenceSnapshot;
}
export interface FindingTraffic {
  finding_id: string;
  version: number;
  report_version: number;
  bindings: FindingTrafficBinding[];
}
export interface EvidenceBodyPreview {
  content: string;
  offset: number;
  total: number;
  next_offset: number;
  truncated: boolean;
  binary: boolean;
}
export interface FindingTrafficDetail {
  binding: FindingTrafficBinding;
  request: EvidenceBodyPreview;
  response: EvidenceBodyPreview;
}

// Original execution selected from an approval, never submitted to the reviewer.
export interface InterceptExecution {
  conversation_id: number | null;
  task_id: string | null;
  session: string;
  seq: number;
  items: Activity[];
}

// ---- bounty programs (tracked platforms, scope history, HuntScore) ----
// Wire shapes of /api/programs*. Field names match the Go structs exactly. Arrays the backend
// serializes as null when empty (Go nil slices) are typed nullable here, so a page has to guard them.

/** One weighted contribution to a HuntScore. */
export type HuntScoreFactor = {
  name: string;
  points: number;
  max_points: number;
  reason: string;
};

/** 0-100 score for one program, with its band and the factors that produced it. */
export type HuntScore = {
  value: number;
  /** "prime" | "good" | "thin" | "cold"; empty before the program is first scored. */
  band: "prime" | "good" | "thin" | "cold" | string;
  factors: HuntScoreFactor[];
};

/** Public stats captured for one program on one full poll (HackerOne GraphQL profile). */
export type ProgramStats = {
  captured_at: string;
  reports_received_90d: number;
  resolved_report_count: number;
  average_bounty_lower: number;
  average_bounty_upper: number;
  first_response_days: number;
  bounty_time_days: number;
  response_efficiency_pct: number;
  /** Platform percentile enum (e.g. TOP_10_PERCENT); usually empty on HackerOne. */
  competitiveness?: string;
  last_report_resolved_at?: string | null;
  severity_mix?: { severity: string; reports: number; average_bounty?: number }[];
};

/** One severity row of a program's bounty table. */
export type ProgramBountyRow = {
  severity: string;
  range?: boolean;
  min?: number;
  max?: number;
  amount?: number;
  label?: string;
};

/** A program's bounty table as the platform lists it. */
export type ProgramBountyTable = {
  currency?: string;
  use_range?: boolean;
  rows?: ProgramBountyRow[];
};

/**
 * One tracked bounty program. List rows carry stored aggregates only: fresh scope counts and a
 * live score exist on the hunt board rows, and the detail endpoint embeds its own score.
 */
export interface Program {
  id: number;
  platform: string;
  handle: string;
  name: string;
  /** Missing when the platform cannot report it (HackenProof's public listing has no state). */
  state?: string | null;
  submission_state?: string | null;
  offers_bounties: boolean;
  open_scope: boolean;
  private: boolean;
  invited: boolean;
  started_accepting_at?: string | null;
  first_seen_at: string;
  last_seen_at: string;
  scopes_synced_at?: string | null;
  last_change_at?: string | null;
  huntscore?: number | null;
  company_id?: number | null;
  bounty_table?: ProgramBountyTable | null;
  stats?: ProgramStats | null;
  /** Stored score on list rows, live score on the detail endpoint. */
  score?: HuntScore;
  /**
   * True when the program was found while its platform was first being indexed. Such a program
   * is new to this instance, not newly announced, so it is never presented as a new program.
   */
  baseline?: boolean;
  /** Active scope entries (list and detail responses). */
  scope_total?: number;
  /** Active entries really added inside the freshness window (see ProgramScopeEntry.added_at). */
  fresh_scope?: number;
  /** Most recent real add among the active entries; null when none has a known date. */
  newest_asset_at?: string | null;
}

/** Poll bookkeeping the poller keeps per platform. */
export interface ProgramPollStatus {
  platform: string;
  enabled: boolean;
  poll_interval_seconds: number;
  /** Account hint the backend echoes back; the token itself is never returned. */
  credential_hint?: string;
  last_started_at?: string | null;
  last_finished_at?: string | null;
  last_ok?: boolean | null;
  last_error?: string;
  programs_seen: number;
  scopes_seen: number;
  /** Real changes only; baseline anchor events do not count. */
  changes_seen: number;
  next_poll_at?: string | null;
  /** When the platform's first complete listing was stored. Null while it has never been indexed. */
  baselined_at?: string | null;
  /** When the source's credential is expected to stop working, when the platform reports it. */
  credential_expires_at?: string | null;
}

/** One platform's credential and poll state, as the Programs page renders it. */
export interface PlatformStatus {
  platform: string;
  /** A round has started and not finished (bounded, so a crashed row cannot fake it). */
  running?: boolean;
  configured: boolean;
  username: string;
  busy: boolean;
  /** HackerOne's hacker API has no invitation endpoint, so the backend always reports false. */
  accepts_invitations: boolean;
  platform_display_name: string;
  poll: ProgramPollStatus;
}

/** Inventory counts for the Programs page summary strip. */
export interface ProgramCounts {
  total: number;
  private: number;
  /** Stays 0 on HackerOne: pending invitations are not exposed by the hacker API. */
  invites: number;
  open: number;
  paused: number;
  closed: number;
  /**
   * Programs announced inside the window: launched on the platform inside it, or discovered by this
   * instance after its platform was indexed. Programs found during the first indexing never count.
   */
  new_programs_24h: number;
  new_programs_7d: number;
  /** Programs with at least one real (non-baseline) change event inside 24 hours. */
  changed_24h: number;
  /** Active assets really added inside the window. Assets that existed before tracking never count. */
  fresh_scope_24h: number;
  fresh_scope_7d: number;
}

/**
 * Where an asset's added_at came from.
 * - platform: the platform's own created_at.
 * - launch: the program's launch date, for assets present on the first read of a program whose
 *   platform gives no per-asset dates. A lower bound on the true date, so it only under-claims.
 * - observed: this instance watched the asset appear on a later read (accurate to the poll interval).
 * - readded: the asset left the listing and came back.
 * - baseline: present on the first read, age unknown. added_at is null and the asset is never new.
 */
export type ScopeAddedSource = "platform" | "launch" | "observed" | "readded" | "baseline";

/** One in-scope asset of a program. Active while removed_at is null. */
export interface ProgramScopeEntry {
  id: number;
  asset_type: string;
  identifier: string;
  eligible_for_bounty: boolean;
  eligible_for_submission: boolean;
  max_severity?: string;
  instruction?: string;
  platform_created_at?: string | null;
  platform_updated_at?: string | null;
  /** When this instance first read the entry. This is NOT when it was added to the program. */
  first_seen_at: string;
  last_seen_at?: string;
  /**
   * Best-known time the asset was really added; null means it existed before tracking began and its
   * age is unknown. Every "new" label and count is derived from this field, never from first_seen_at.
   */
  added_at?: string | null;
  added_source?: ScopeAddedSource;
  removed_at?: string | null;
}

/** Scope identity as recorded inside a history payload (no database ids). */
export type ProgramScopeLike = {
  asset_type: string;
  identifier: string;
  eligible_for_bounty: boolean;
  max_severity?: string;
};

/** One changed attribute of an edited scope entry. */
export type ProgramScopeFieldChange = { field: string; from?: string; to?: string };

/** One edited scope entry in a scope_changed payload. */
export type ProgramScopeEdit = {
  kind: string;
  key: string;
  item: ProgramScopeLike;
  previous?: ProgramScopeLike;
  fields?: ProgramScopeFieldChange[];
};

/** One inline run of a word-level text diff. */
export type ProgramTextDiffSegment = { op: "equal" | "insert" | "delete"; text: string };

/** Word-level diff of a policy or bounty table, as recorded in history. */
export type ProgramTextDiff = { segments: ProgramTextDiffSegment[]; added: number; removed: number };

/** Payload of a scope_changed event. */
export type ProgramScopeChangedPayload = {
  added: ProgramScopeLike[];
  /** Assets that left the listing and came back. Absent on events recorded before re-adds were tracked. */
  readded?: ProgramScopeLike[];
  removed: ProgramScopeLike[];
  edited: ProgramScopeEdit[];
  added_count: number;
  readded_count?: number;
  removed_count: number;
  edited_count: number;
};

/** Payload of a scope_baselined event: what the scope looked like when tracking started. */
export type ProgramScopeBaselinedPayload = {
  total: number;
  bounty_eligible: number;
  by_type: Record<string, number>;
};

/** Payload of a first_seen event. baseline=true means found while the platform was first indexed. */
export type ProgramFirstSeenPayload = {
  handle: string;
  name: string;
  state?: string;
  baseline: boolean;
};

/** Payload of a policy_changed or bounty_changed event. */
export type ProgramTextChangedPayload = {
  diff: ProgramTextDiff;
  added: number;
  removed: number;
  /** bounty_changed only: the table before and after, so the UI can show row-level deltas. */
  before?: ProgramBountyTable;
  table?: ProgramBountyTable;
};

/** One recorded change in a program's history. Payload shape depends on kind. */
export interface ProgramEvent {
  id: number;
  program_id: number;
  kind: string;
  summary: string;
  payload?: Record<string, unknown> | null;
  occurred_at: string;
  /** Anchors the history (tracking started, scope baseline) but is not news. Hidden by default. */
  baseline?: boolean;
}

/** Event kinds the backend records. Unknown kinds are rendered from their summary. */
export type ProgramEventKind =
  | "first_seen"
  | "scope_baselined"
  | "launched"
  | "paused"
  | "reopened"
  | "scope_changed"
  | "policy_changed"
  | "bounty_changed"
  | "invited";

/** One hunt board row: the program plus the fresh scope counts that ranked it. */
export type ProgramBoardRow = Program & {
  fresh_scope: number;
  fresh_bounty_scope: number;
  total_scope: number;
  score: HuntScore;
  /** The newest fresh assets of this program (at most 6), newest first. */
  fresh_assets: NewAsset[];
  /** Latest LLM verdict for this window, when one exists. May be stale. */
  insight?: ProgramInsight | null;
};

/** GET /api/programs/{id}. */
export interface ProgramDetail {
  program: Program;
  report_policy: string;
  /** Active entries. */
  scope: ProgramScopeEntry[] | null;
  /** Entries removed inside the last 30 days (at most 100), newest removal first. */
  removed_scope?: ProgramScopeEntry[] | null;
  /** First page of the non-baseline history. */
  history: ProgramEvent[] | null;
  company: { id: number; name: string } | null;
  platform_label: string;
}

/** GET /api/programs. */
export interface ProgramListResponse {
  programs: Program[];
  counts: ProgramCounts;
  poll: Record<string, PlatformStatus>;
  platforms: string[];
}

/** GET /api/programs/board. */
export interface ProgramBoardResponse {
  /** How many scope rows carry a date from each source (platform / observed / launch / baseline). */
  date_quality?: Record<string, number>;
  /** Programs tracked for this platform (or every platform when the board is unfiltered). */
  tracked_programs?: number;
  days: number;
  platform: string;
  /** "open" (default) hides paused and closed programs, which cannot be hunted. */
  state: "open" | "all";
  /**
   * How rows are ordered. "llm": programs with a current (not stale) insight first by model priority,
   * then the rest by HuntScore. "score": HuntScore only. Defaults to "llm" when any row has an insight.
   */
  rank: "llm" | "score";
  rows: ProgramBoardRow[];
  /** Programs that qualify for the window before the page cut. */
  total?: number;
  baseline: { median_fresh_scope: number; median_avg_bounty: number };
  /** Whether an LLM profile is usable for insights right now. */
  insights_enabled: boolean;
}

/** One captured stats point of the series. The payload is the stored stats JSON. */
export type ProgramStatsPoint = { captured_at: string; payload: ProgramStats | null };

/** GET /api/programs/{id}/stats. */
export interface ProgramStatsResponse {
  series: ProgramStatsPoint[] | null;
}

/** GET /api/programs/{id}/history and /api/programs/events. */
export interface ProgramHistoryResponse {
  events: ProgramEvent[] | null;
}

/** One history event with the program that owns it (global feed). */
export type ProgramEventWithProgram = ProgramEvent & {
  program_handle: string;
  program_name: string;
  platform: string;
};

/** GET /api/programs/events. */
export interface ProgramEventsResponse {
  events: ProgramEventWithProgram[] | null;
}

/** GET /api/programs/config. */
export interface ProgramConfigResponse {
  poll: Record<string, PlatformStatus>;
}

/** POST /api/programs/{id}/company. */
export interface ProgramCompanyResult {
  company_id: number;
  imported: number;
  skipped: string[] | null;
  invalid: number;
  errors: string[] | null;
}

// ---- Fresh assets, scope diff, live feed (baseline-aware) ---------------------------------------

/** One really-added asset as listed by the "what's new" views and the hunt board. */
export interface NewAsset {
  id: number;
  asset_type: string;
  identifier: string;
  max_severity?: string;
  eligible_for_bounty: boolean;
  added_at: string;
  added_source: ScopeAddedSource;
}

/** New assets of one program inside the window. */
export interface NewAssetGroup {
  program_id: number;
  handle: string;
  name: string;
  platform: string;
  submission_state?: string | null;
  offers_bounties: boolean;
  /** Real adds inside the window, which can exceed assets.length. */
  count: number;
  bounty_count: number;
  newest_at: string;
  /** Newest first, capped at 8. */
  assets: NewAsset[];
}

/** GET /api/programs/new-assets. */
export interface NewAssetsResponse {
  /** Start of the window as an ISO timestamp. */
  since: string;
  total_assets: number;
  total_programs: number;
  /** Groups sorted by newest asset, capped by limit. */
  groups: NewAssetGroup[];
}

/** Attribute values around a scope change. */
export type ScopeAttrs = {
  eligible_for_bounty?: boolean;
  eligible_for_submission?: boolean;
  max_severity?: string;
  instruction?: string;
};

/** One entry of a scope diff: an asset that was added, re-added or removed inside the window. */
export interface ScopeDiffEntry {
  asset_type: string;
  identifier: string;
  max_severity?: string;
  eligible_for_bounty: boolean;
  eligible_for_submission: boolean;
  /** When this instance observed the change. */
  at: string;
  /** The platform's own timestamp for it, when given. */
  platform_at?: string | null;
}

/** An asset whose attributes changed inside the window (first and last value per field). */
export interface ScopeDiffEdit {
  asset_type: string;
  identifier: string;
  at: string;
  fields: ProgramScopeFieldChange[];
}

/**
 * GET /api/programs/{id}/scope/diff?since=. Net changes: an asset added and removed again inside the
 * window appears in neither list. Empty lists are [] and never null.
 */
export interface ScopeDiff {
  since: string;
  until: string;
  counts: { added: number; readded: number; removed: number; edited: number };
  added: ScopeDiffEntry[];
  readded: ScopeDiffEntry[];
  removed: ScopeDiffEntry[];
  edited: ScopeDiffEdit[];
}

export type ScopeLogChange = "added" | "readded" | "removed" | "edited";

/** One row of the asset-level change log. */
export interface ScopeLogEntry {
  id: number;
  change: ScopeLogChange;
  asset_type: string;
  identifier: string;
  occurred_at: string;
  platform_at?: string | null;
  before?: ScopeAttrs | null;
  after?: ScopeAttrs | null;
  fields?: ProgramScopeFieldChange[] | null;
}

/** GET /api/programs/{id}/scope/log. */
export interface ScopeLogResponse {
  changes: ScopeLogEntry[];
}

/** Event kinds the live feed carries by default: things worth interrupting someone for. */
export type ProgramFeedKind = "assets" | "new" | "reopened" | "launched";

/**
 * One live feed item. payload is trimmed: for asset events it holds the counts and at most 10 assets,
 * so a poll stays cheap.
 */
export interface ProgramFeedEvent {
  id: number;
  kind: string;
  summary: string;
  occurred_at: string;
  program_id: number;
  program_handle: string;
  program_name: string;
  platform: string;
  payload?: Record<string, unknown> | null;
}

/** GET /api/programs/feed?after=. latest_id is the newest feed-eligible id, 0 when there is none. */
export interface ProgramFeedResponse {
  events: ProgramFeedEvent[];
  latest_id: number;
}

// ---- LLM hunt board insights ----------------------------------------------------------------------

export type InsightVerdict = "hunt_now" | "worth_a_look" | "low" | "skip";

/** The model's take on one new asset of a program. */
export type InsightAsset = {
  identifier: string;
  interest: "high" | "medium" | "low";
  note: string;
};

/** Cached LLM verdict for one program and window. Everything in it is grounded in the facts supplied. */
export interface ProgramInsight {
  program_id: number;
  window_days: number;
  /** Model-assigned rank value, 0 to 100. */
  priority: number;
  verdict: InsightVerdict;
  /** One or two sentences: why this program, now. */
  summary: string;
  reasons: string[];
  /** Concrete first steps for the new assets. */
  angles: string[];
  /** Policy limits, noise or competition caveats. May be empty. */
  risks: string[];
  assets: InsightAsset[];
  model: string;
  generated_at: string;
  /** True when the program's inputs changed after this verdict was generated. */
  stale: boolean;
}

/** GET /api/programs/board/analyze. */
export interface InsightStatus {
  /** An LLM profile is available and insights are switched on. */
  enabled: boolean;
  running: boolean;
  queued: number;
  done: number;
  failed: number;
  last_error?: string;
  model?: string;
  profile?: string;
  last_run_at?: string | null;
}

/** GET and PUT /api/programs/insight/config. */
export interface InsightConfig {
  enabled: boolean;
  /** LLM profile to use; null follows the active profile. */
  profile_id: number | null;
  /** Refresh the insights of the top board programs automatically when their inputs change. */
  auto: boolean;
  max_per_run: number;
}

/** One scope entry of a company's program snapshot, with platform eligibility intact. */
export interface CompanyProgramScopeLine {
  asset_type: string;
  identifier: string;
  eligible_for_bounty: boolean;
  eligible_for_submission: boolean;
  max_severity: string;
}

/** A program snapshot under a company, as the New-task dialog lists it. */
export interface CompanyProgramSummary {
  id: number;
  company_id: number;
  program_id: number;
  platform: string;
  handle: string;
  name: string;
  url: string;
  scope_total: number;
  policy_hash: string;
  linked_at: string;
  refreshed_at?: string | null;
}

/** One program snapshot's facts, policy and capped scope list. */
export interface CompanyProgramDetail {
  program: CompanyProgramSummary;
  facts: string;
  policy: string;
  scope_total: number;
  scope_lines: CompanyProgramScopeLine[];
  scope_truncated: boolean;
  scope_limit: number;
  /** Submission-eligible lines only, already capped for the fill action. */
  fill_lines: string[];
  eligible_total: number;
  fill_truncated: boolean;
}

// ---- Test-account registry (the vault behind /function/accounts) ----

export type MailProvider = "manual" | "mailtm" | "imap";

/** Which configuration layer supplied one effective verification-mail value. */
export type MailSettingSource = "db" | "env" | "file" | "default";

/**
 * One stored test account as the list endpoints return it: every public field of
 * the vault record, never a secret. A secret exists only on the explicit reveal
 * response (`RevealedAccount`) for one row at a time.
 */
export interface VaultAccount {
  id: string;
  host: string;
  role: string;
  email: string;
  status: string; // free-form; the page renders it verbatim
  provider: string;
  verification_error: string; // non-empty = the last mailbox check failed
  task_id: number; // 0 = added by hand, not attributed to a task
  created_by: string;
  lease_owner: string; // non-empty while a scan holds the account
  lease_expires_at: string;
  created_at: string;
  updated_at: string;
}

/** POST /api/accounts/{id}/reveal: the vault row plus its stored secrets. */
export interface RevealedAccount extends VaultAccount {
  password?: string;
  provider_token?: string;
}

/** GET/PUT /api/accounts/mail-settings: the effective verification-mail config. */
export interface MailSettings {
  provider: MailProvider;
  mailtm_base: string;
  mailtm_domain: string;
  imap_host: string;
  imap_port: number;
  imap_user: string;
  imap_tls: boolean;
  researcher_alias: string; // base address the per-task researcher aliases are derived from; only opted-in tasks use it
  researcher_alias_bugcrowd: string; // Bugcrowd forward-bot base; its mail is matched on the subject
  has_password: boolean; // the password value itself is never returned
  sources: Record<string, MailSettingSource>; // per field: which layer supplied it
  warning: string; // non-empty when the env/file layer could not be read (key names only)
}

export interface H1Gateway {
  id: string;
  name: string;
  team_name: string;
  program_handles?: string[];
  match_domains?: string[];
  container_name: string;
  proxy_url: string;
  status: "online" | "stopped" | "auth_needed" | "error";
  warp_trace?: string;
  last_error?: string;
  last_checked_at?: number;
}

export interface H1GatewayList {
  gateways: H1Gateway[];
  email: string;
  imap_ready: boolean;
  image_ready: boolean;
}

export interface MailProfilePublic {
  id: string;
  name: string;
  kind: "corporate" | "personal" | "hackerone" | "custom";
  email: string;
  domain: string;
  plus_aliases: boolean;
  enabled: boolean;
  imap_host?: string;
  imap_port?: number;
  imap_user?: string;
  imap_tls: boolean;
  has_imap_password: boolean;
  smtp_host?: string;
  smtp_port?: number;
  smtp_user?: string;
  smtp_tls_mode?: "ssl" | "starttls";
  has_smtp_password: boolean;
  has_proxy: boolean;
  proxy_redacted?: string;
  notes?: string;
}

export interface MailProfileTestResult {
  id: string;
  email: string;
  ok: boolean;
  imap_ok: boolean;
  imap_detail?: string;
  imap_error?: string;
  smtp_ok: boolean;
  smtp_detail?: string;
  smtp_error?: string;
}

// ---- VSPhone cloud-device auth / fleet status ----
export interface VSPhoneAuthStatus {
  recommended_runtime: string;
  device_preference: string;
  vsphone_token_set?: boolean;
  vsphone_web_token_configured?: boolean;
  vsphone_user_id?: string;
  vsphone_access_key_set?: boolean;
  vsphone_secret_key_set?: boolean;
  vsphone_openapi_configured?: boolean;
  blocking_issues?: string[];
  local_adb?: { socket?: string; reachable?: boolean; devices?: string[] };
  host_device_agent?: {
    url?: string;
    reachable?: boolean;
    auth_ok?: boolean;
    cloud_count?: number;
    cloud_connected_count?: number;
    ssh_available?: boolean;
    vsphone_auto_refresh?: boolean;
    vsphone_pad_adb_auth?: string;
    vsphone_pad_adb_ready?: boolean;
    vsphone_aksk_configured?: boolean;
    vsphone_web_token_configured?: boolean;
    vsphone_login_expired?: boolean;
    vsphone_auth_error?: string;
    auth_error?: string;
    cloud_devices?: Array<{
      id: string;
      pad_code?: string;
      label?: string;
      android_version?: string;
      region?: string;
      country_code?: string;
      tier?: string;
      serial?: string;
      connected?: boolean;
      tunnel_alive?: boolean;
      leased_by?: string;
      auto_refresh_ready?: boolean;
      meta?: {
        manufacturer?: string;
        model?: string;
        android_version?: string;
        abi?: string;
        phone_number?: string;
        public_ip?: string;
        rooted?: boolean;
      };
    }>;
  };
}

// ---- SMS inboxes (Photon, read-only inbound) ----
export interface SMSAccount {
  id: number;
  provider: string;
  label: string;
  phone_e164: string;
  project_id: string;
  resource_id: string;
  enabled: boolean;
  last_sync_at?: string;
  last_sync_error?: string;
  bound_task_id?: number;
  bound_until?: string;
}

export interface SMSMessage {
  id: number;
  account_id: number;
  message_id: string;
  platform: string;
  direction: string;
  sender: string;
  recipient: string;
  body: string;
  content_type: string;
  status: string;
  thread_id?: string;
  provider_created_at?: string;
  received_at?: string;
  fetched_at?: string;
}

export interface SMSSettings {
  provider: string;
  api_key_set: boolean;
  api_version: string;
  read_only: boolean;
  note: string;
}

/**
 * Any subset of the verification-mail settings. `imap_password` is write-only:
 * only send it to change the stored password, and never with a server value.
 */
export interface MailSettingsPatch {
  provider?: MailProvider;
  mailtm_base?: string;
  mailtm_domain?: string;
  imap_host?: string;
  imap_port?: number;
  imap_user?: string;
  imap_password?: string;
  imap_tls?: boolean;
  researcher_alias?: string; // empty clears the override
  researcher_alias_bugcrowd?: string; // empty clears the override
}

// ---- system monitor (GET /api/system/metrics) ----
export interface SystemMetrics {
  sampled_at: number;
  cpu_percent: number;
  cpu_logical_cores: number;
  cpu: {
    model?: string;
    logical_cores: number;
    physical_cores?: number;
    load1: number;
    load5: number;
    load15: number;
  };
  memory: {
    total_bytes: number;
    used_bytes: number;
    free_bytes: number;
    available_bytes: number;
    used_percent: number;
    swap_total_bytes: number;
    swap_used_bytes: number;
  };
  disk: { path: string; total_bytes: number; used_bytes: number; free_bytes: number; used_percent: number };
  disks?: { path: string; total_bytes: number; used_bytes: number; free_bytes: number; used_percent: number }[];
  process: { pid: number; rss_bytes: number; open_fds: number; uptime_seconds: number };
  go: {
    version: string;
    goroutines: number;
    heap_alloc_bytes: number;
    heap_sys_bytes: number;
    heap_objects: number;
    next_gc_bytes: number;
    num_gc: number;
    pause_total_ms: number;
  };
  host: { hostname?: string; os?: string; platform?: string; kernel?: string; uptime_seconds: number };
  app: { version: string; db_size_bytes: number; task_count: number; finding_count: number };
}
