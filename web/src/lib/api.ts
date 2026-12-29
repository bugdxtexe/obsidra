// Real backend client. /api/* is proxied to the Go backend (next.config rewrites).
// Returns the domain types in lib/types.ts. Shapes match the backend handlers;
// a few fields the backend serializes differently (e.g. created_at as a unix int)
// are passed through and formatted at the call site.

import { auth } from "@/lib/auth";
import type { ChatMention } from "@/lib/chat-mentions";
import { MOCK } from "@/lib/mock/enabled";
import { mockHandle } from "@/lib/mock/handler";
import { buildInitPasswordRequest } from "@/lib/setup-token";
import { sseUrl } from "@/lib/sse-url";
import type {
  ActiveFindingRetest,
  Activity,
  Agent,
  AgentDetail,
  AgentTrigger,
  ArchiveBatchItem,
  Asset,
  AssetInterceptRule,
  AssetInterceptRuleInput,
  Audit,
  BatchCategoryItem,
  BatchControlItem,
  BrowserImportExchange,
  BrowserImportResult,
  BrowserLeaseView,
  BrowserTakeoverActionResponse,
  BrowserTakeoverEventsResponse,
  BrowserTakeoverListResponse,
  BrowserTakeoverRecoveryAction,
  BrowserTakeoverStatusResponse,
  CanonicalSurfaceData,
  ChatAttachment,
  ChatBridge,
  ChatBridgeIdentity,
  CommandRecord,
  Company,
  CompanyProgramDetail,
  CompanyProgramSummary,
  CompanyScopeMutation,
  CompanyScopeRule,
  Conversation,
  ConvTokenSummary,
  CoverageAssetRefs,
  CoverageGraphData,
  DailyTokenBucket,
  DeleteTaskOptions,
  DeleteTaskResult,
  Edge,
  EvidenceBodyPreview,
  ExplorationNodePage,
  ExplorationNodeQuery,
  Finding,
  FindingAssetTree,
  FindingCase,
  FindingColdReview,
  FindingDeepenResponse,
  FindingGroupsPage,
  FindingQuery,
  FindingReceipt,
  FindingRetest,
  FindingStats,
  FindingStatus,
  FindingsPage,
  FindingTraffic,
  FindingTrafficDetail,
  GoalProof,
  H1Gateway,
  H1GatewayList,
  InsightConfig,
  InsightStatus,
  IntentAsset,
  InterceptApprovalFilter,
  InterceptApprovalRow,
  InterceptDetail,
  InterceptPending,
  InterceptRule,
  JudgeConfig,
  JudgeUsage,
  LLMPoolStatus,
  LLMProfile,
  LLMRecordDetail,
  LLMRecordItem,
  LLMRetryOverride,
  LLMRetryPolicy,
  LLMTask,
  LogLine,
  MailProfilePublic,
  MailProfileTestResult,
  MailSettings,
  MailSettingsPatch,
  MCPServer,
  MCPToken,
  MCPTool,
  MissingSkill,
  ModelTokenStat,
  NewAssetsResponse,
  NotificationChannel,
  NotificationDelivery,
  NotificationFilter,
  NotificationMeta,
  OOBSettings,
  PlatformStatus,
  ProgramBoardResponse,
  ProgramCompanyResult,
  ProgramConfigResponse,
  ProgramDetail,
  ProgramEventsResponse,
  ProgramFeedKind,
  ProgramFeedResponse,
  ProgramHistoryResponse,
  ProgramInsight,
  ProgramListResponse,
  ProgramStatsResponse,
  PromptVar,
  PromptVersion,
  RevealedAccount,
  ScopeDiff,
  ScopeLogChange,
  ScopeLogResponse,
  SessionTokenUsage,
  Settings,
  SettingsPatch,
  SMSAccount,
  SMSMessage,
  SMSSettings,
  Severity,
  SkillCall,
  SkillItem,
  Stats,
  Task,
  TaskArchive,
  TaskArchivePage,
  TaskAssetMutation,
  TaskAssetScopeMutation,
  TaskAuthMatrixData,
  TaskBudgetData,
  TaskCategory,
  TaskConstraint,
  TaskFileEntry,
  TaskGoal,
  TaskIntel,
  TaskLLMResolutions,
  TaskNode,
  TaskReview,
  TaskScopeRow,
  TaskTemplate,
  TokenTotal,
  TokenUsage,
  Tool,
  ToolStat,
  TrafficDetail,
  TrafficEvidenceRef,
  TrafficEvidenceRole,
  TrafficHost,
  TrafficResp,
  UsageStats,
  VaultAccount,
  VisionConfig,
  WorkspaceFile,
  WorkspaceListing,
} from "@/lib/types";

function getToken(): string | null {
  return auth.getToken();
}

// Single-flight: a burst of concurrent 401s (pollers + in-flight requests)
// must clear the token and redirect once, not race repeated navigations.
// Reset on any successful response — that includes the login response,
// which flows through http() below before the caller stores the token.
let unauthorizedRedirecting = false;

function resetUnauthorizedRedirect(): void {
  unauthorizedRedirecting = false;
}

function handleUnauthorized(): never {
  if (typeof window !== "undefined" && !unauthorizedRedirecting) {
    unauthorizedRedirecting = true;
    auth.clearToken();
    window.location.replace("/login");
  }
  throw new Error("Unauthorized");
}

async function extractErrorMessage(r: Response, fallback: string): Promise<string> {
  try {
    const text = await r.text();
    if (text.trim()) {
      try {
        const payload = JSON.parse(text) as { error?: unknown };
        if (typeof payload.error === "string" && payload.error.trim()) {
          return payload.error.trim();
        }
      } catch {
        return text.trim();
      }
    }
  } catch {
    // Keep the status-based fallback when the error body cannot be read.
  }
  return fallback;
}

export async function http<T>(path: string, init?: RequestInit): Promise<T> {
  if (MOCK) return mockHandle<T>(init?.method ?? "GET", path, init?.body ?? null);
  const token = getToken();
  const r = await fetch(`/api${path}`, {
    ...init,
    headers: {
      ...(init?.body ? { "Content-Type": "application/json" } : {}),
      ...(token ? { Authorization: `Bearer ${token}` } : {}),
      ...(init?.headers as Record<string, string> | undefined),
    },
  });
  if (r.status === 401) {
    handleUnauthorized();
  }
  if (!r.ok) {
    const fallback = `${init?.method ?? "GET"} ${path}: ${r.status}`;
    throw new Error(await extractErrorMessage(r, fallback));
  }
  resetUnauthorizedRedirect();
  if (r.status === 204) return undefined as T;
  return r.json();
}

// SSE URLs use same-origin cookies (or the dev backend cookie on :8787 with
// credentialed EventSource); see lib/sse-url.ts. No query credentials.
// mockReport returns a canned Markdown report for the demo.
function mockReport(_task?: string): string {
  return `# Obsidra Penetration Test Report - Acme Corp

## Overview
- Scope: acme.com (including the www / admin / api / shop / vpn subdomains)
- Confirmed findings: 6 (3 high · 3 medium · 2 low)
- Engine mode: exploring

## Key findings
1. **[High] Console default credentials** admin.acme.com admin/admin123 -> full console takeover.
2. **[High] SQL injection** www.acme.com/search?q= -> the acme_prod database is readable.
3. **[High] IDOR** api.acme.com/v1/orders?id= -> other users' orders readable (with phone/address).
4. **[Medium] Reflected XSS**, **exposed .git source**, **no login rate limiting**.

## Recommendations
- Force password changes on the console, enable MFA and ban default credentials.
- Use parameterized queries and output encoding on the search API.
- Add object-level authorization checks on the API (IDOR) and rotate to a strong JWT secret.

> (demo) This report is generated from mock data and is for UI demonstration only.`;
}

export { sseUrl };

// Task files download through the authenticated file API. Same-origin (incl.
// the dev rewrite proxy) the HttpOnly session cookie authenticates the
// navigation, so no credential rides in the URL.
export function taskFileDownloadUrl(taskId: string, path: string): string {
  return `/api/tasks/${encodeURIComponent(taskId)}/files/download?path=${encodeURIComponent(path)}`;
}

const get = <T>(p: string) => http<T>(p);
const post = <T>(p: string, body?: unknown) =>
  http<T>(p, { method: "POST", body: body ? JSON.stringify(body) : undefined });
const put = <T>(p: string, body?: unknown) =>
  http<T>(p, { method: "PUT", body: body ? JSON.stringify(body) : undefined });
const patch = <T>(p: string, body?: unknown) =>
  http<T>(p, { method: "PATCH", body: body ? JSON.stringify(body) : undefined });
const del = <T>(p: string, body?: unknown) =>
  http<T>(p, { method: "DELETE", body: body ? JSON.stringify(body) : undefined });

// Go serializes nil slices as JSON null — coerce to [].
const arr = <T>(x: T[] | null | undefined): T[] => x ?? [];
const tq = (task?: string, sep: "?" | "&" = "?") => (task ? `${sep}task=${encodeURIComponent(task)}` : "");

// findingFilterParams serializes the findings page filters into a query string. The list / grouped /
// asset tree / export all share it, so new filters only change here (the backend parses only this too).
function findingFilterParams(q: Omit<FindingQuery, "page" | "pageSize">): URLSearchParams {
  const p = new URLSearchParams();
  if (q.severity && q.severity !== "all") p.set("severity", q.severity);
  if (q.status && q.status !== "all") p.set("status", q.status);
  if (q.vulnclass && q.vulnclass !== "all") p.set("vulnclass", q.vulnclass);
  if (q.task && q.task !== "all") p.set("task_id", q.task);
  if (q.query?.trim()) p.set("q", q.query.trim());
  if (q.sort) p.set("sort", q.sort);
  if (q.assetScope) p.set("asset_scope", q.assetScope);
  if (q.hide_duplicates) p.set("hide_duplicates", "1");
  return p;
}

function interceptPageQuery(page: number, size: number, filter: InterceptApprovalFilter) {
  const query = new URLSearchParams({ page: String(page), size: String(size) });
  if (filter.status) query.set("status", filter.status);
  if (filter.decision_source) query.set("decision_source", filter.decision_source);
  return query.toString();
}

// Task-scoped browser takeover lease path shared by the Browser tab methods.
function browserLeasePath(taskId: string, leaseId: number): string {
  return `/tasks/${encodeURIComponent(taskId)}/browser/leases/${encodeURIComponent(String(leaseId))}`;
}

export const api = {
  // Backend app version (injected via ldflags at release time, defaults to "dev").
  health: () => get<{ ok: boolean; service: string; version: string }>("/health"),
  systemMetrics: () => get<import("@/lib/types").SystemMetrics>("/system/metrics"),

  // ---- auth ----
  authStatus: () => get<{ initialized: boolean }>("/auth/status"),
  login: (username: string, password: string) => post<{ token: string }>("/auth/login", { username, password }),
  initPassword: (password: string, setupToken = "") => {
    const request = buildInitPasswordRequest(password, setupToken);
    return http<{ token: string }>(request.path, request.init);
  },
  changePassword: (oldPassword: string, newPassword: string) =>
    post<{ ok: boolean }>("/auth/change-password", { old_password: oldPassword, new_password: newPassword }),

  // ---- tasks ----
  tasks: () =>
    get<{ tasks: Task[]; active: string }>("/tasks").then((r) => ({ tasks: arr(r.tasks), active: r.active ?? "" })),
  task: (id: string) => get<Task>(`/tasks/${encodeURIComponent(id)}`),
  taskReview: (id: string) => get<TaskReview>(`/tasks/${encodeURIComponent(id)}/review`),
  taskIntel: (id: string) => get<TaskIntel>(`/tasks/${encodeURIComponent(id)}/intel`),
  taskFindingCases: (id: string) =>
    get<{ task_id: number; cases: FindingCase[] }>(`/tasks/${encodeURIComponent(id)}/finding-cases`),
  taskFiles: (id: string, path = "") =>
    get<{ task_id: string; path: string; entries: TaskFileEntry[] }>(
      `/tasks/${encodeURIComponent(id)}/files?path=${encodeURIComponent(path)}`,
    ),
  createTask: (input: {
    name?: string;
    categoryId?: number;
    description: string;
    goal?: string;
    llmProfileIds?: number[];
    sourceTaskIds?: string[];
    companyIds?: number[];
    timeoutSeconds?: number;
    noResultMinutes?: number;
    egressProxies?: string[];
    jumpHost?: string;
    jumpPassword?: string;
    gatewayId?: string;
    seedFirstIntent?: boolean;
    planHeartbeatSeconds?: number;
    coverageEnabled?: boolean;
    accountIdentity?: "default" | "researcher_alias";
    researcherAliasFamily?: "hackerone" | "bugcrowd";
    interceptRules?: AssetInterceptRuleInput[];
  }) =>
    post<Task>("/tasks", {
      name: input.name ?? "",
      category_id: input.categoryId ?? null,
      description: input.description,
      goal: input.goal,
      llm_profile_ids: input.llmProfileIds ?? [],
      source_task_ids: input.sourceTaskIds ?? [],
      company_ids: input.companyIds ?? [],
      timeout_seconds: input.timeoutSeconds ?? 0,
      no_result_seconds: (input.noResultMinutes ?? 0) * 60,
      egress_proxies: input.egressProxies ?? [],
      jump_host: input.jumpHost ?? "",
      jump_password: input.jumpPassword ?? "",
      gateway_id: input.gatewayId ?? "",
      seed_first_intent: input.seedFirstIntent ?? false,
      plan_heartbeat_seconds: input.planHeartbeatSeconds ?? 0, // 0 = the backend normalizes to the default 600 (10min)
      coverage_enabled: input.coverageEnabled ?? true, // on by default; false = disable the asset coverage feature
      account_identity: input.accountIdentity ?? "default", // opt-in only: this task uses derived researcher aliases
      // Only an opted-in task may carry a family: sending "hackerone" with the
      // default identity made the server reject the create ("researcher_alias_family
      // requires account_identity=researcher_alias") for every default-identity task.
      ...(input.accountIdentity === "researcher_alias"
        ? { researcher_alias_family: input.researcherAliasFamily ?? "hackerone" }
        : {}),
      intercept_rules: input.interceptRules ?? [], // task-level asset interception rules
    }),
  taskCategories: () => get<{ categories: TaskCategory[] }>("/task-categories").then((r) => arr(r.categories)),
  updateTask: (id: string, input: { name?: string; pinned?: boolean }) => patch<Task>(`/tasks/${id}`, input),
  renameTask: (id: string, name: string) => patch<Task>(`/tasks/${id}`, { name }),
  pinTask: (id: string, pinned: boolean) => patch<Task>(`/tasks/${id}`, { pinned }),
  createTaskCategory: (name: string) => post<TaskCategory>("/task-categories", { name }),
  renameTaskCategory: (id: number, name: string) => patch<TaskCategory>(`/task-categories/${id}`, { name }),
  deleteTaskCategory: (id: number) => del<{ deleted: number }>(`/task-categories/${id}`),
  updateTaskCategory: (taskId: string, categoryId?: number) =>
    patch<Task>(`/tasks/${taskId}/category`, { category_id: categoryId ?? null }),
  // categoryId omitted/undefined = remove from the category (the backend receives null)
  updateTasksCategory: (taskIds: string[], categoryId?: number) =>
    post<{ items: BatchCategoryItem[]; category: TaskCategory | null }>("/tasks/category/batch", {
      task_ids: taskIds,
      category_id: categoryId ?? null,
    }),
  taskTemplates: () => get<{ templates: TaskTemplate[] }>("/task-templates").then((r) => arr(r.templates)),
  createTaskTemplate: (
    input: Pick<TaskTemplate, "name" | "description" | "goal" | "category_id" | "intercept_rules">,
  ) => post<TaskTemplate>("/task-templates", input),
  updateTaskTemplate: (
    id: number,
    input: Partial<Pick<TaskTemplate, "name" | "description" | "goal" | "category_id" | "intercept_rules">>,
  ) => patch<TaskTemplate>(`/task-templates/${id}`, input),
  deleteTaskTemplate: (id: number) => del<{ deleted: number }>(`/task-templates/${id}`),
  updateTaskLLMProfiles: (id: string, llmProfileIds: number[], activeLLMProfileId?: number) =>
    put<{
      id: string;
      llm_profile_ids: number[];
      active_llm_profile_id?: number;
      llm_failover_state: string;
      reopened_intents: number;
      switch_event?: Activity;
    }>(`/tasks/${id}/llm`, {
      llm_profile_ids: llmProfileIds,
      active_llm_profile_id: activeLLMProfileId ?? null,
    }),
  deleteTask: (id: string, options: DeleteTaskOptions) => del<DeleteTaskResult>(`/tasks/${id}`, options),
  controlTask: (id: string, action: "pause" | "resume", opts?: { keep_mobile_leases?: boolean }) =>
    post<{ id: string; paused: boolean; queued: boolean; status: string }>(`/tasks/${id}/control`, {
      action,
      ...(opts?.keep_mobile_leases ? { keep_mobile_leases: true } : {}),
    }),
  controlTasksBatch: (taskIds: string[], action: "pause" | "resume") =>
    post<{ items: BatchControlItem[] }>("/tasks/control/batch", { task_ids: taskIds, action }),
  taskArchives: (input?: { page?: number; size?: number; q?: string; state?: string }) => {
    const query = new URLSearchParams();
    query.set("page", String(input?.page ?? 1));
    query.set("size", String(input?.size ?? 20));
    if (input?.q) query.set("q", input.q);
    if (input?.state) query.set("state", input.state);
    return get<TaskArchivePage>(`/task-archives?${query.toString()}`).then((response) => ({
      ...response,
      items: arr(response.items),
    }));
  },
  taskArchive: (id: number) => get<TaskArchive>(`/task-archives/${id}`),
  archiveTask: (id: string) => post<TaskArchive>(`/tasks/${id}/archive`),
  archiveTasks: (taskIds: string[]) =>
    post<{ items: ArchiveBatchItem[] }>("/tasks/archive/batch", { task_ids: taskIds }),
  restoreTaskArchive: (id: number) => post<TaskArchive>(`/task-archives/${id}/restore`),
  restoreTaskArchives: (archiveIds: number[]) =>
    post<{ items: ArchiveBatchItem[] }>("/task-archives/restore/batch", { archive_ids: archiveIds }),
  deleteTaskArchive: (id: number) => del<TaskArchive>(`/task-archives/${id}`),
  deleteTaskArchives: (archiveIds: number[]) =>
    post<{ items: ArchiveBatchItem[] }>("/task-archives/delete/batch", { archive_ids: archiveIds }),
  controlIntent: (
    taskId: string,
    intentId: string,
    action: "pause" | "resume" | "cancel",
    reason?: string,
    // cancel only: soft (default, soft delete: mark the intent deleted + record the reason) | hard (hard delete, cascade-remove exclusive descendants).
    mode?: "soft" | "hard",
  ) =>
    post<{
      id: number;
      state: "paused" | "open" | "deleted" | "";
      deleted?: { intents: number; facts: number; findings: number; activities: number };
    }>(`/tasks/${taskId}/intents/${intentId}/control`, { action, reason: reason ?? "", mode: mode ?? "soft" }),
  sendWorkerMessage: (taskId: string, intentId: string, message: string, requestId: string) =>
    post<{
      id: number;
      state: "running";
      accepted: true;
      request_id: string;
    }>(`/tasks/${taskId}/intents/${intentId}/messages`, { message, request_id: requestId }),
  taskLLMResolution: (id: string) => get<TaskLLMResolutions>(`/tasks/${id}/llm/resolution`),
  // Rerun an intent that did not succeed (blocked/exhausted/stopped): set it back to open so a worker claims it again and reruns it from scratch.
  rerunIntent: (taskId: string, intentId: string) =>
    post<{ id: string; reopened: number }>(`/tasks/${taskId}/intents/${intentId}/rerun`),
  // Rerun every blocked intent in this task (one click to retry them all after a network/LLM outage blocked several).
  rerunBlocked: (taskId: string) => post<{ id: string; reopened: number }>(`/tasks/${taskId}/intents/rerun-blocked`),
  // Extend or replace a live task's wall-clock budget without a restart (coordinator re-arms within ~30s).
  extendTaskTimeout: (taskId: string, body: { extend_seconds?: number; timeout_seconds?: number }) =>
    post<{ timeout_seconds: number; deadline_unix: number; remaining_seconds?: number; note?: string }>(
      `/tasks/${taskId}/timeout`,
      body,
    ),
  setActive: (id: string) => post<{ active: string }>("/active", { id }),
  // ---- stats ----
  stats: (task?: string) => get<Stats>(`/stats${tq(task)}`),
  // Asset test coverage (rough, for reference): share of in-scope assets touched by a fact + totals/tested per type.
  taskCoverage: (id: string) =>
    get<{
      enabled: boolean; // whether the asset coverage feature is on; when false the other fields are zero
      scope_rows: number;
      denominator: number;
      tested: number;
      pct: number | null;
      by_type: { type: string; total: number; tested: number }[];
    }>(`/tasks/${id}/coverage`),
  // Asset coverage graph: all in-scope assets + root-domain/company nodes used for edges, including tested/in_scope.
  taskCoverageGraph: (id: string) => get<CoverageGraphData>(`/tasks/${id}/coverage-graph`),
  // Canonical attack-surface & input-vector matrix (routes, typed 9-location inputs, hypotheses).
  taskCanonicalSurface: (id: string) => get<CanonicalSurfaceData>(`/tasks/${id}/canonical-surface`),
  // Role coverage + observed principals + authorization-matrix cells.
  taskAuthMatrix: (id: string, host?: string) =>
    get<TaskAuthMatrixData>(`/tasks/${id}/auth-matrix${host ? `?host=${encodeURIComponent(host)}` : ""}`),
  taskBudget: (id: string) => get<TaskBudgetData>(`/tasks/${id}/budget`),
  setTaskBudget: (id: string, body: { max_intents: number; max_cost_usd: number; reason?: string }) =>
    put<{ budget?: unknown; usage?: unknown; effective?: unknown }>(`/tasks/${id}/budget`, {
      max_intents: body.max_intents,
      max_cost_usd: body.max_cost_usd,
      max_tool_calls: 0,
      max_wall_seconds: 0,
      reason: body.reason ?? "",
    }),
  // Global llm_usage aggregation (new dashboard token view): totals per profile + daily buckets.
  usageStats: (days = 365) => get<UsageStats>(`/tokens/usage?days=${days}`),
  // ---- Goal management (overview) ----
  // Every goal of this task (text/vulnclass/state).
  /** Derive goals before the task exists, so Create can fill the Goal field first. */
  previewTaskGoals: (description: string, goal: string) =>
    post<{ mode: string; goals: { text: string; vulnclass?: string }[]; rules?: string[] }>("/tasks/goals/preview", {
      description,
      goal,
    }),
  /** Rewrite one generated goal in place, keeping its target surface and impact bar. */
  rewriteTaskGoal: (description: string, goal: string) =>
    post<{ mode: string; text: string; vulnclass?: string }>("/tasks/goals/rewrite", {
      description,
      goal,
    }),
  /** Re-derive an existing task's goal from its description and replace the stored goal text. */
  regenerateTaskGoal: (id: string) =>
    post<{ mode: string; text: string; goals: { text: string; vulnclass?: string }[]; rules?: string[] }>(
      `/tasks/${id}/goals/regenerate`,
      {},
    ),
  taskGoals: (id: string) =>
    get<{ goals: TaskGoal[] | null }>(`/tasks/${id}/goals`).then((response) => ({ goals: arr(response.goals) })),
  taskGoalProofs: (id: string, goalId: string) =>
    get<{ task_id: number; goal_id: number; proofs: GoalProof[] }>(`/tasks/${id}/goals/${goalId}/proofs`),
  // Manually add a goal: write it into the graph, notify the planner and revive the task.
  addGoal: (id: string, text: string, vulnclass?: string) =>
    post<TaskGoal>(`/tasks/${id}/goals`, { text, vulnclass: vulnclass ?? "" }),
  // Manually edit the goal text (and vulnclass): tell the planner "old became new" and revive the task.
  updateGoal: (id: string, goalId: string, text: string, vulnclass?: string) =>
    patch<TaskGoal>(`/tasks/${id}/goals/${goalId}`, { text, vulnclass: vulnclass ?? "" }),
  // Manually delete a goal (hard delete): notify the planner; deleting does not revive the task.
  deleteGoal: (id: string, goalId: string) => del<{ ok: boolean }>(`/tasks/${id}/goals/${goalId}`),

  // ---- Operation constraint management (overview) ----
  // Every operation constraint of this task (allow/deny).
  taskConstraints: (id: string) =>
    get<{ constraints: TaskConstraint[] | null }>(`/tasks/${id}/constraints`).then((response) => ({
      constraints: arr(response.constraints),
    })),
  // Add a constraint (does not notify the planner; the next planning round reads it anyway).
  addConstraint: (id: string, text: string, kind: TaskConstraint["kind"]) =>
    post<TaskConstraint>(`/tasks/${id}/constraints`, { text, kind }),
  // Edit a constraint (text + allow/deny).
  updateConstraint: (id: string, constraintId: string, text: string, kind: TaskConstraint["kind"]) =>
    patch<TaskConstraint>(`/tasks/${id}/constraints/${constraintId}`, { text, kind }),
  // Delete a constraint.
  deleteConstraint: (id: string, constraintId: string) =>
    del<{ ok: boolean }>(`/tasks/${id}/constraints/${constraintId}`),

  // ---- Task-level asset block/allow rules (overview) ----
  taskInterceptRules: (id: string) =>
    get<{ rules: AssetInterceptRule[] | null }>(`/tasks/${id}/intercept-rules`).then((r) => arr(r.rules)),
  createTaskInterceptRule: (id: string, rule: AssetInterceptRuleInput) =>
    post<AssetInterceptRule>(`/tasks/${id}/intercept-rules`, rule),
  updateTaskInterceptRule: (id: string, ruleId: number, rule: AssetInterceptRuleInput) =>
    put<AssetInterceptRule>(`/tasks/${id}/intercept-rules/${ruleId}`, rule),
  deleteTaskInterceptRule: (id: string, ruleId: number) =>
    del<{ deleted: boolean }>(`/tasks/${id}/intercept-rules/${ruleId}`),
  toggleTaskInterceptRule: (id: string, ruleId: number, enabled: boolean) =>
    post<{ ok: boolean; enabled: boolean }>(`/tasks/${id}/intercept-rules/${ruleId}/toggle`, { enabled }),

  // This task's test scope list (including scope inherited from the source task).
  taskScope: (id: string) => get<{ scope: TaskScopeRow[] }>(`/tasks/${id}/scope`),
  // Manually add one test scope entry (kind=company/root_domain/subdomain/ip/cidr).
  addTaskScope: (id: string, kind: string, value: string, reason?: string) =>
    post<TaskScopeRow>(`/tasks/${id}/scope`, { kind, value, reason }),
  // Delete one test scope entry from this task.
  deleteTaskScope: (id: string, scopeId: number) => del<{ ok: boolean }>(`/tasks/${id}/scope/${scopeId}`),
  // The intents / facts / findings an asset is linked to in this task (for the coverage-graph node drawer).
  taskAssetRefs: (id: string, assetId: number) => get<CoverageAssetRefs>(`/tasks/${id}/asset-refs?asset_id=${assetId}`),

  // ---- workspace file manager (workDir) ----
  workspaceList: (path = "") => get<WorkspaceListing>(`/workspace/list?path=${encodeURIComponent(path)}`),
  workspaceRead: (path: string) => get<WorkspaceFile>(`/workspace/read?path=${encodeURIComponent(path)}`),
  workspaceWrite: (path: string, content: string) =>
    post<{ ok: boolean; path: string }>(`/workspace/write`, { path, content }),
  workspaceMkdir: (path: string) => post<{ ok: boolean; path: string }>(`/workspace/mkdir`, { path }),
  workspaceDelete: (path: string) => del<{ ok: boolean }>(`/workspace/delete?path=${encodeURIComponent(path)}`),
  workspaceUpload: async (dir: string, files: File[]) => {
    if (MOCK) return { uploaded: files.length };
    const fd = new FormData();
    for (const f of files) fd.append("file", f);
    const token = getToken();
    const r = await fetch(`/api/workspace/upload?path=${encodeURIComponent(dir)}`, {
      method: "POST",
      headers: { ...(token ? { Authorization: `Bearer ${token}` } : {}) },
      body: fd,
    });
    if (r.status === 401) handleUnauthorized();
    if (!r.ok) throw new Error(await extractErrorMessage(r, `Upload failed: ${r.status}`));
    return r.json() as Promise<{ uploaded: number }>;
  },
  workspaceDownload: async (path: string) => {
    let blob: Blob;
    if (MOCK) {
      blob = new Blob([`(demo) Sample download content for ${path}.`], { type: "text/plain" });
    } else {
      const token = getToken();
      const r = await fetch(`/api/workspace/download?path=${encodeURIComponent(path)}`, {
        headers: { ...(token ? { Authorization: `Bearer ${token}` } : {}) },
      });
      if (r.status === 401) handleUnauthorized();
      if (!r.ok) throw new Error(await extractErrorMessage(r, `Download failed: ${r.status}`));
      blob = await r.blob();
    }
    const objUrl = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = objUrl;
    a.download = path.split("/").pop() || "download";
    document.body.appendChild(a);
    a.click();
    a.remove();
    URL.revokeObjectURL(objUrl);
  },

  // ---- assets ----
  // Server-side paginated: pass limit/offset, get back the page + full match total.
  assets: (type = "", limit = 50, offset = 0) =>
    get<{ count: number; total: number; assets: Asset[] }>(`/assets?type=${type}&limit=${limit}&offset=${offset}`).then(
      (r) => ({ assets: r?.assets ?? [], total: r?.total ?? r?.count ?? 0 }),
    ),
  searchAssets: (dsl: string, type = "", limit = 50, offset = 0) =>
    get<{ count: number; total: number; assets: Asset[] }>(
      `/assets?dsl=${encodeURIComponent(dsl)}${type ? `&type=${encodeURIComponent(type)}` : ""}&limit=${limit}&offset=${offset}`,
    ).then((r) => ({ assets: r?.assets ?? [], total: r?.total ?? r?.count ?? 0 })),
  assetCounts: (taskId = "") =>
    get<Record<string, number>>(`/assets/counts${taskId ? `?task_id=${encodeURIComponent(taskId)}` : ""}`),
  deleteAssets: (ids: number[]) =>
    http<{ deleted: number }>("/assets", { method: "DELETE", body: JSON.stringify({ ids }) }),
  // task-scoped view of the same endpoint — server-side paginated like `assets`
  taskAssets: (taskId: string, type = "", limit = 50, offset = 0) =>
    get<{ count: number; total: number; assets: Asset[] }>(
      `/assets?task_id=${encodeURIComponent(taskId)}&type=${encodeURIComponent(type)}&limit=${limit}&offset=${offset}`,
    ).then((r) => ({ assets: r?.assets ?? [], total: r?.total ?? r?.count ?? 0 })),
  // DSL search scoped to a task — the backend forces the task_id filter, so it
  // always stays within that task's assets (same DSL grammar as `searchAssets`).
  searchTaskAssets: (taskId: string, dsl: string, type = "", limit = 50, offset = 0) =>
    get<{ count: number; total: number; assets: Asset[] }>(
      `/assets?task_id=${encodeURIComponent(taskId)}&dsl=${encodeURIComponent(dsl)}&type=${encodeURIComponent(type)}&limit=${limit}&offset=${offset}`,
    ).then((r) => ({ assets: r?.assets ?? [], total: r?.total ?? r?.count ?? 0 })),
  attachTaskAssets: (taskId: string, assetIds: number[], sourceSummary: string) =>
    post<TaskAssetMutation>(`/tasks/${taskId}/assets`, {
      asset_ids: assetIds,
      source_summary: sourceSummary,
    }),
  registerTaskAssetScopes: (taskId: string, scope: CompanyScopeRule[]) =>
    post<TaskAssetScopeMutation>(`/tasks/${taskId}/assets`, { scope }),
  detachTaskAsset: (taskId: string, assetId: number) => del<{ detached: number }>(`/tasks/${taskId}/assets/${assetId}`),
  taskIntentAssets: (taskId: string) =>
    get<{ assets: IntentAsset[] }>(`/tasks/${taskId}/intent-assets`).then((r) => arr(r.assets)),

  // ---- companies (companies + asset scope; single source of ownership) ----
  companies: () => get<Company[]>("/companies").then(arr),
  createCompany: (name: string, scope: CompanyScopeRule[]) =>
    post<{ id: number; created: boolean; scope_added?: number; scope_invalid?: number; scope_errors?: string[] }>(
      "/companies",
      {
        name,
        scope,
      },
    ),
  addCompanyScope: (id: number, scope: CompanyScopeRule[], reason = "") =>
    post<CompanyScopeMutation>(`/companies/${id}/scope`, {
      scope,
      reason,
    }),
  updateCompanyScope: (id: number, scope: CompanyScopeRule[], reason = "") =>
    post<CompanyScopeMutation>(`/companies/${id}/scope`, {
      scope,
      reason,
      reset: true,
    }),
  deleteCompany: (id: number, deleteAssets = false) =>
    http<{ deleted: number; assets_deleted: number }>(`/companies/${id}`, {
      method: "DELETE",
      body: JSON.stringify({ delete_assets: deleteAssets }),
    }),
  /** Program snapshots a company carries (facts + scope counts), for task creation. */
  companyPrograms: (id: number | string) =>
    get<{ programs: CompanyProgramSummary[] }>(`/companies/${id}/programs`).then((r) => arr(r.programs)),
  /** One snapshot's facts, policy and capped scope lines. */
  companyProgramDetail: (companyId: number | string, programId: number | string) =>
    get<CompanyProgramDetail>(`/companies/${companyId}/programs/${programId}`),
  /** Re-read a linked program and report the snapshot diff. */
  refreshCompanyProgram: (programId: number | string) =>
    post<{ refreshed: boolean; added: number; removed: number; eligibility_changed: number; scope_total: number }>(
      `/programs/${programId}/company/refresh`,
      {},
    ),

  // ---- exploration (per task) ----
  frontier: (task?: string) => get<TaskNode[]>(`/exploration/frontier${tq(task)}`).then(arr),
  findings: (task?: string) => get<Finding[]>(`/exploration/findings${tq(task)}`).then(arr),
  findingsPage: (q: FindingQuery) => {
    const p = findingFilterParams(q);
    p.set("page", String(q.page));
    p.set("limit", String(q.pageSize));
    return get<FindingsPage>(`/exploration/findings?${p.toString()}`);
  },
  findingGroups: (q: FindingQuery) => {
    const p = findingFilterParams(q);
    p.set("page", String(q.page));
    p.set("limit", String(q.pageSize));
    return get<FindingGroupsPage>(`/exploration/findings/groups?${p.toString()}`);
  },
  // findingAssetTree fetches the left tree of the "by asset" view: only assets with findings and their ancestors,
  // with subtree aggregate counts on each node. No pagination - the tree is a navigation structure, fetched in one go.
  findingAssetTree: (q: Omit<FindingQuery, "page" | "pageSize">) =>
    get<FindingAssetTree>(`/exploration/findings/asset-tree?${findingFilterParams(q).toString()}`),
  findingStats: () => get<FindingStats>("/exploration/findings/stats"),
  // exportFindings triggers the findings page export and downloads the file. scope=selected passes ids (a finding_id list);
  // scope=filtered passes the current filters (reusing FindingQuery's filter fields); scope=all ignores filters.
  exportFindings: async (opts: {
    format: "md-single" | "md-zip" | "csv" | "json";
    scope: "filtered" | "all" | "selected";
    filters?: Omit<FindingQuery, "page" | "pageSize">;
    ids?: string[];
  }) => {
    const p = new URLSearchParams({ format: opts.format, scope: opts.scope });
    if (opts.scope === "selected") {
      p.set("ids", (opts.ids ?? []).join(","));
    } else if (opts.scope === "filtered" && opts.filters) {
      for (const [k, v] of findingFilterParams(opts.filters)) p.set(k, v);
    }
    const token = getToken();
    const r = await fetch(`/api/exploration/findings/export?${p.toString()}`, {
      headers: token ? { Authorization: `Bearer ${token}` } : {},
    });
    if (r.status === 401) handleUnauthorized();
    if (!r.ok) throw new Error(await extractErrorMessage(r, `export: ${r.status}`));
    const blob = await r.blob();
    // Filename prefers the backend Content-Disposition and falls back to a default name.
    const disp = r.headers.get("Content-Disposition") ?? "";
    const m = disp.match(/filename="?([^"]+)"?/);
    const filename = m?.[1] ?? `findings-export`;
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = filename;
    document.body.appendChild(a);
    a.click();
    a.remove();
    URL.revokeObjectURL(url);
  },
  getFinding: (id: string, contextTaskId?: string) =>
    get<Finding>(
      `/exploration/findings/${id}${contextTaskId ? `?context_task=${encodeURIComponent(contextTaskId)}` : ""}`,
    ),
  findingTraffic: (id: string, contextTask?: string) =>
    get<FindingTraffic>(
      `/exploration/findings/${id}/traffic${contextTask ? `?context_task=${encodeURIComponent(contextTask)}` : ""}`,
    ),
  bindFindingTraffic: (id: string, traffic_refs: TrafficEvidenceRef[], contextTask?: string) =>
    post<FindingTraffic>(
      `/exploration/findings/${id}/traffic${contextTask ? `?context_task=${encodeURIComponent(contextTask)}` : ""}`,
      { traffic_refs },
    ),
  editFindingTraffic: (
    id: string,
    bindingId: string,
    version: number,
    fields: { role: TrafficEvidenceRole; note: string },
    contextTask?: string,
  ) =>
    patch<FindingTraffic>(
      `/exploration/findings/${id}/traffic/${bindingId}${contextTask ? `?context_task=${encodeURIComponent(contextTask)}` : ""}`,
      { version, ...fields },
    ),
  removeFindingTraffic: (id: string, bindingId: string, version: number, contextTask?: string) =>
    del<FindingTraffic>(
      `/exploration/findings/${id}/traffic/${bindingId}${contextTask ? `?context_task=${encodeURIComponent(contextTask)}` : ""}`,
      { version },
    ),
  orderFindingTraffic: (id: string, binding_ids: string[], version: number, contextTask?: string) =>
    http<FindingTraffic>(
      `/exploration/findings/${id}/traffic/order${contextTask ? `?context_task=${encodeURIComponent(contextTask)}` : ""}`,
      { method: "PUT", body: JSON.stringify({ binding_ids, version }) },
    ),
  findingTrafficDetail: (id: string, bindingId: string, contextTask?: string) =>
    get<FindingTrafficDetail>(
      `/exploration/findings/${id}/traffic/${bindingId}${contextTask ? `?context_task=${encodeURIComponent(contextTask)}` : ""}`,
    ),
  findingTrafficBody: (
    id: string,
    bindingId: string,
    side: "request" | "response",
    offset: number,
    contextTask?: string,
  ) =>
    get<EvidenceBodyPreview>(
      `/exploration/findings/${id}/traffic/${bindingId}/body?side=${side}&offset=${offset}${contextTask ? `&context_task=${encodeURIComponent(contextTask)}` : ""}`,
    ),
  downloadFindingTrafficBody: async (
    id: string,
    bindingId: string,
    side: "request" | "response",
    contextTask?: string,
  ) => {
    const token = getToken();
    const response = await fetch(
      `/api/exploration/findings/${id}/traffic/${bindingId}/body?side=${side}&download=1${contextTask ? `&context_task=${encodeURIComponent(contextTask)}` : ""}`,
      { headers: token ? { Authorization: `Bearer ${token}` } : {} },
    );
    if (response.status === 401) handleUnauthorized();
    if (!response.ok) {
      throw new Error(await extractErrorMessage(response, "Download failed"));
    }
    const blob = await response.blob();
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = `evidence-${bindingId}-${side}.bin`;
    a.click();
    setTimeout(() => URL.revokeObjectURL(url), 1000);
  },
  fetchFindingTrafficScreenshot: async (
    id: string,
    bindingId: string,
    opts?: {
      layout?: "side_by_side" | "stacked";
      width_mode?: "full" | "a4" | "letter" | "pixel";
      width?: number;
      headers_to_hide?: string[];
      use_default_hidden?: boolean;
      redact?: boolean;
      redact_mode?: "blur" | "opaque" | "replace" | "off";
      highlight_rules?: Array<{
        pattern: string;
        target: "request" | "response" | "both";
        mode: "highlight" | "rectangle";
        match_mode?: "string" | "regex";
        color: string;
      }>;
      redaction_rules?: Array<{
        pattern: string;
        target: "request" | "response" | "both";
        mode: "blur" | "opaque" | "replace";
        match_mode?: "string" | "regex";
        color?: string;
        replacement?: string;
      }>;
      show_timestamp?: boolean;
      show_response_info?: boolean;
      pretty_json?: boolean;
    },
    contextTask?: string,
  ): Promise<Blob> => {
    const qs = contextTask ? `?context_task=${encodeURIComponent(contextTask)}` : "";
    const token = getToken();
    const response = await fetch(
      `/api/exploration/findings/${encodeURIComponent(id)}/traffic/${encodeURIComponent(bindingId)}/screenshot${qs}`,
      {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          ...(token ? { Authorization: `Bearer ${token}` } : {}),
        },
        body: JSON.stringify(opts ?? {}),
      },
    );
    if (response.status === 401) handleUnauthorized();
    if (!response.ok) {
      throw new Error(await extractErrorMessage(response, "Failed to render evidence screenshot"));
    }
    return response.blob();
  },
  fetchTrafficExchangeScreenshot: async (
    trafficId: string,
    opts?: {
      layout?: "side_by_side" | "stacked";
      width_mode?: "full" | "a4" | "letter" | "pixel";
      width?: number;
      headers_to_hide?: string[];
      use_default_hidden?: boolean;
      redact?: boolean;
      redact_mode?: "blur" | "opaque" | "replace" | "off";
      highlight_rules?: Array<{
        pattern: string;
        target: "request" | "response" | "both";
        mode: "highlight" | "rectangle";
        match_mode?: "string" | "regex";
        color: string;
      }>;
      redaction_rules?: Array<{
        pattern: string;
        target: "request" | "response" | "both";
        mode: "blur" | "opaque" | "replace";
        match_mode?: "string" | "regex";
        color?: string;
        replacement?: string;
      }>;
      show_timestamp?: boolean;
      show_response_info?: boolean;
      pretty_json?: boolean;
    },
  ): Promise<Blob> => {
    const token = getToken();
    const response = await fetch(`/api/traffic/exchange/screenshot?id=${encodeURIComponent(trafficId)}`, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        ...(token ? { Authorization: `Bearer ${token}` } : {}),
      },
      body: JSON.stringify(opts ?? {}),
    });
    if (response.status === 401) handleUnauthorized();
    if (!response.ok) {
      throw new Error(await extractErrorMessage(response, "Failed to render evidence screenshot"));
    }
    return response.blob();
  },
  // Finding chain: the subgraph (nodes + edges) traced from the finding node back to the task's origin node.
  findingLineage: (id: string) => get<{ nodes: TaskNode[]; edges: Edge[] }>(`/exploration/findings/${id}/lineage`),
  // Audit trail for a finding: report, verification, triage verdict and operator status
  // changes with actor and note, so a quarantined state is explainable after the fact.
  findingEvents: (id: string) =>
    get<{
      events: {
        id: string;
        kind: string;
        actor: string;
        from_status?: string;
        to_status?: string;
        field?: string;
        note?: string;
        created_at: string;
      }[];
    }>(`/exploration/findings/${id}/events`),
  setFindingStatus: (id: string, status: FindingStatus) => patch<Finding>(`/exploration/findings/${id}`, { status }),
  setFindingSeverity: (id: string, severity: Severity) => patch<Finding>(`/exploration/findings/${id}`, { severity }),
  // Save a finding's name/category/severity in one call (for inline editing in the findings list); only send the fields that appear.
  updateFinding: (
    id: string,
    fields: { name?: string; vulnclass?: string; severity?: Severity; status?: FindingStatus },
  ) => patch<Finding>(`/exploration/findings/${id}`, fields),
  // Delete a finding: remove the findings record + the source exploration node (it disappears from the findings list, task findings tab and exploration graph together).
  deleteFinding: (id: string) => del<{ deleted: boolean; id: number }>(`/exploration/findings/${id}`),
  findingRetests: (id: string) =>
    get<{ retests: FindingRetest[] }>(`/exploration/findings/${encodeURIComponent(id)}/retests`).then((r) =>
      arr(r.retests),
    ),
  findingReceipts: (id: string) =>
    get<{ finding_id: number; receipts: FindingReceipt[] }>(
      `/exploration/findings/${encodeURIComponent(id)}/receipts`,
    ).then((r) => ({ ...r, receipts: arr(r.receipts) })),
  findingColdReviews: (id: string) =>
    get<{ finding_id: number; reviews: FindingColdReview[] }>(
      `/exploration/findings/${encodeURIComponent(id)}/cold-reviews`,
    ).then((r) => ({ ...r, reviews: arr(r.reviews) })),
  activeFindingRetests: () =>
    get<{ retests: ActiveFindingRetest[] }>("/exploration/findings/retests/active").then((r) => arr(r.retests)),
  startFindingRetest: (id: string, notes: string) =>
    post<{ retest: FindingRetest; created: boolean }>(`/exploration/findings/${encodeURIComponent(id)}/retests`, {
      notes,
    }),
  deepenFinding: (id: string, description: string, mode: "deepen" | "escalate" = "deepen") =>
    post<FindingDeepenResponse>(`/exploration/findings/${id}/deepen`, { description, mode }),
  intents: (task?: string) => get<TaskNode[]>(`/exploration/intents${tq(task)}`).then(arr),
  tokenStats: (task?: string) =>
    get<{ workers: TokenUsage[]; sessions: SessionTokenUsage[]; total: TokenTotal }>(
      `/exploration/tokens${tq(task)}`,
    ).then((r) => ({
      workers: arr(r.workers),
      sessions: arr(r.sessions),
      total: r.total,
    })),
  tokenDaily: (days = 30) => get<DailyTokenBucket[]>(`/tokens/daily?days=${days}`).then(arr),
  conversationTokens: () =>
    get<ConvTokenSummary[]>("/tokens/conversations")
      .then(arr)
      .catch(() => [] as ConvTokenSummary[]),
  explorationGraph: (task?: string) => get<{ nodes: TaskNode[]; edges: Edge[] }>(`/exploration/graph${tq(task)}`),
  // Broadcast board: server-side paginated exploration nodes by creation order (newest first by default).
  explorationNodes: (task: string, query: ExplorationNodeQuery = {}) => {
    const q = new URLSearchParams();
    if (task) q.set("task", task);
    q.set("page", String(query.page ?? 1));
    q.set("size", String(query.size ?? 20));
    if (query.kinds?.length) q.set("kind", query.kinds.join(","));
    if (query.states?.length) q.set("state", query.states.join(","));
    if (query.q?.trim()) q.set("q", query.q.trim());
    if (query.order === "asc") q.set("order", "asc");
    return get<ExplorationNodePage>(`/exploration/nodes?${q.toString()}`).then((r) => ({
      items: arr(r.items),
      total: r.total ?? 0,
      page: r.page ?? 1,
      size: r.size ?? query.size ?? 20,
      edges: arr(r.edges),
      refs: r.refs ?? {},
      assets: r.assets ?? {},
    }));
  },
  activity: (task?: string, opts?: { intent?: string; since?: number; limit?: number }) => {
    const q = new URLSearchParams();
    if (task) q.set("task", task);
    if (opts?.intent) q.set("intent", opts.intent);
    if (opts?.since) q.set("since", String(opts.since));
    if (opts?.limit) q.set("limit", String(opts.limit));
    return get<{ items: Activity[]; cursor: number }>(`/exploration/activity?${q.toString()}`).then((r) => ({
      items: arr(r.items),
      cursor: r.cursor ?? 0,
    }));
  },
  activityDetail: (id: number, task?: string) => get<{ detail: string }>(`/exploration/activity/${id}${tq(task)}`),
  // Reverse-paginated session history. session = "main" | "plan" | "intent:<id>".
  // before=0 → latest page; before=<id> → the older page ending before that id.
  // snapshotCursor is the TASK-level max id at query time — open the task SSE at
  // since=snapshotCursor so history (id≤cursor) and the live tail (id>cursor) meet
  // gap-free. hasMore = still-older steps exist (drives scroll-up loading).
  activityHistory: (task: string, session: string, before = 0, limit = 200) => {
    const q = new URLSearchParams({ session, limit: String(limit) });
    if (task) q.set("task", task);
    if (before > 0) q.set("before", String(before));
    return get<{ items: Activity[]; snapshot_cursor: number; earliest_cursor: number; has_more: boolean }>(
      `/exploration/activity/history?${q.toString()}`,
    ).then((r) => ({
      items: arr(r.items),
      snapshotCursor: r.snapshot_cursor ?? 0,
      earliestCursor: r.earliest_cursor ?? 0,
      hasMore: !!r.has_more,
    }));
  },
  // Paged worker (intent) session list — reaches past the legacy fixed 300 cap.
  // before=0 → newest page; before=<id> → older page. has_more = older intents exist.
  intentsPage: (task: string, before = 0, limit = 300) => {
    const q = new URLSearchParams({ limit: String(limit) });
    if (task) q.set("task", task);
    q.set("before", String(before > 0 ? before : 0));
    q.set("page", "1"); // marker so the backend returns the paged {items,has_more} shape
    return get<{ items: TaskNode[]; has_more: boolean }>(`/exploration/intents?${q.toString()}`).then((r) => ({
      items: arr(r.items),
      hasMore: !!r.has_more,
    }));
  },

  // Main-agent conversation segments of a task. Each segment is a resettable session
  // (clean transcript/context) over the same task; `current` is the writable one.
  mainSessions: (task: string) =>
    get<{ sessions: { seq: number; created_at: string }[]; current: number }>(
      `/exploration/main-sessions${tq(task)}`,
    ).then((r) => ({ sessions: arr(r.sessions), current: r.current ?? 0 })),
  // Start a fresh main-agent session segment (does not touch the task's graph/assets/goal).
  newMainSession: (task: string) =>
    post<{ seq: number; created_at: string; current: number }>(`/exploration/main-session/new${tq(task)}`),

  // ---- traffic / audit / report / chat ----
  audit: (task?: string) => get<Audit>(`/audit${tq(task)}`),
  traffic: (
    page = 0,
    size = 100,
    host = "",
    method = "",
    q = "",
    opts: {
      body?: string;
      path?: string;
      status?: string;
      respMin?: string;
      respMax?: string;
      sort?: string;
      order?: string;
    } = {},
  ) =>
    get<TrafficResp>(
      `/traffic?page=${page}&size=${size}` +
        (host ? `&host=${encodeURIComponent(host)}` : "") +
        (method && method !== "all" ? `&method=${encodeURIComponent(method)}` : "") +
        (q ? `&q=${encodeURIComponent(q)}` : "") +
        (opts.body ? `&body=${encodeURIComponent(opts.body)}` : "") +
        (opts.path ? `&path=${encodeURIComponent(opts.path)}` : "") +
        (opts.status && opts.status !== "all" ? `&status=${encodeURIComponent(opts.status)}` : "") +
        (opts.respMin ? `&resp_min=${encodeURIComponent(opts.respMin)}` : "") +
        (opts.respMax ? `&resp_max=${encodeURIComponent(opts.respMax)}` : "") +
        (opts.sort ? `&sort=${encodeURIComponent(opts.sort)}` : "") +
        (opts.order ? `&order=${encodeURIComponent(opts.order)}` : ""),
    ),
  trafficExchange: (id: string) => get<TrafficDetail>(`/traffic/exchange?id=${encodeURIComponent(id)}`),
  trafficHosts: () => get<{ hosts: TrafficHost[] }>(`/traffic/hosts`),
  trafficDeleteHost: (host: string) => del<{ deleted: number }>(`/traffic?host=${encodeURIComponent(host)}`),
  trafficDeleteHosts: (hosts: string[]) => del<{ deleted: number }>(`/traffic/hosts`, { hosts }),
  // Purges every exchange and compacts the index; `reclaimed` is the bytes of
  // index handed back to the filesystem. Evidence bound to findings is kept.
  trafficDeleteAll: () => del<{ deleted: number; reclaimed: number }>(`/traffic/all`),

  // ---- app settings (runtime toggles) ----
  settings: () => get<Settings>(`/settings`),
  setSettings: (patch: SettingsPatch) => put<Settings>(`/settings`, patch),
  logsHistory: (before?: number, limit = 200) => {
    const sp = new URLSearchParams({ limit: String(limit) });
    if (before && before > 0) sp.set("before", String(before));
    return get<{ items: LogLine[]; has_more: boolean }>(`/logs/history?${sp.toString()}`);
  },
  // ---- out-of-band collaborator (blind SSRF/XXE/RCE proof) ----
  oobSettings: () => get<OOBSettings>(`/settings/oob`),
  // Both fields are optional: the server only changes what the request names, so saving the URL
  // must not stop a running DNS listener and vice versa.
  setOOBSettings: (patch: { public_url?: string; dns_addr?: string }) => put<OOBSettings>(`/settings/oob`, patch),

  // Run a real "test" search with the given (or saved) config to verify it works.
  testWebSearch: (patch: {
    web_search_backend?: string;
    web_search_proxy?: string;
    brave_search_api_key?: string;
    tavily_search_api_key?: string;
  }) => post<{ ok: boolean; error?: string; count?: number; backend?: string }>(`/settings/web-search/test`, patch),

  // ---- test-account vault (the /function/accounts page) ----
  // List responses carry no secret; only revealAccount returns the password/provider token.
  accounts: (params: { task?: string; host?: string; status?: string; q?: string } = {}) => {
    const sp = new URLSearchParams();
    if (params.task) sp.set("task", params.task);
    if (params.host?.trim()) sp.set("host", params.host.trim());
    if (params.status) sp.set("status", params.status);
    if (params.q?.trim()) sp.set("q", params.q.trim());
    const query = sp.toString();
    return get<{ accounts: VaultAccount[]; total: number }>(`/accounts${query ? `?${query}` : ""}`).then((r) => ({
      accounts: arr(r.accounts),
      total: r.total ?? 0,
    }));
  },
  addAccount: (input: {
    host: string;
    role?: string;
    email?: string;
    password?: string;
    provider_token?: string;
    task_id?: number;
    status?: string;
  }) => post<{ account: VaultAccount }>("/accounts", input).then((r) => r.account),
  // The explicit, logged read of one row's secret. Every other response is masked.
  revealAccount: (id: string) =>
    post<{ account: RevealedAccount }>(`/accounts/${encodeURIComponent(id)}/reveal`).then((r) => r.account),
  // A live lease answers 409 with the lease owner and expiry in the error body.
  deleteAccount: (id: string) => del<{ deleted: boolean }>(`/accounts/${encodeURIComponent(id)}`),
  mailSettings: () => get<MailSettings>("/accounts/mail-settings"),
  // Partial update; an empty string clears the DB override and falls back down the layers.
  saveMailSettings: (patch: MailSettingsPatch) => put<MailSettings>("/accounts/mail-settings", patch),
  // Probe the given (possibly unsaved) values; the result never echoes the password.
  testMailSettings: (patch: MailSettingsPatch = {}) =>
    post<{ ok: boolean; provider: string; detail: string }>("/accounts/mail-settings/test", patch),

  // ---- Finding IM push ----
  // Channels are multi-instance resources (the same type can have several bots, each with its own filters), so they get their own group
  // instead of being crammed into the flat settings key/value store.
  notifyMeta: () => get<NotificationMeta>(`/notify/meta`),
  notifyChannels: () => get<{ channels: NotificationChannel[] }>(`/notify/channels`).then((r) => arr(r.channels)),
  // Inbound chat bridges (P2-20): one row per transport kind. Config comes back
  // masked; sending the masked token back unchanged keeps the stored one.
  chatBridges: () => get<ChatBridge[]>(`/chat-bridges`).then(arr),
  chatBridgeSave: (
    kind: string,
    payload: {
      enabled?: boolean;
      config?: Record<string, unknown>;
      allowed_chats?: string[];
      allowed_users?: string[];
      share_text?: boolean;
    },
  ) => put<ChatBridge>(`/chat-bridges/${encodeURIComponent(kind)}`, payload),
  chatBridgeTest: (kind: string) =>
    post<{ ok: boolean; bot: ChatBridgeIdentity; latency_ms: number }>(
      `/chat-bridges/${encodeURIComponent(kind)}/test`,
    ),
  notifyCreateChannel: (payload: {
    name: string;
    kind: string;
    enabled?: boolean;
    mode?: string;
    config: Record<string, unknown>;
    filter?: NotificationFilter;
    rate_per_min?: number;
  }) => post<{ id: number }>(`/notify/channels`, payload),
  // PATCH semantics: send only the fields to change. Sending a masked value from config back unchanged means "keep the original".
  notifyUpdateChannel: (
    id: number,
    payload: {
      name?: string;
      kind?: string;
      enabled?: boolean;
      mode?: string;
      config?: Record<string, unknown>;
      filter?: NotificationFilter;
      rate_per_min?: number;
    },
  ) => patch<{ id: number }>(`/notify/channels/${id}`, payload),
  notifyDeleteChannel: (id: number) => del<{ ok: boolean }>(`/notify/channels/${id}`),
  // Also send a test message; on failure the backend passes back the channel's raw error to help debug the config.
  notifyTestChannel: (id: number) => post<{ ok: boolean; latency_ms: number }>(`/notify/channels/${id}/test`),
  notifyDeliveries: (q: { channelId?: number; state?: string; page?: number; pageSize?: number } = {}) => {
    const p = new URLSearchParams();
    if (q.channelId) p.set("channel_id", String(q.channelId));
    if (q.state) p.set("state", q.state);
    p.set("page", String(q.page ?? 1));
    p.set("page_size", String(q.pageSize ?? 50));
    return get<{ deliveries: NotificationDelivery[]; total: number; page: number; page_size: number }>(
      `/notify/deliveries?${p.toString()}`,
    ).then((r) => ({ ...r, deliveries: arr(r.deliveries) }));
  },
  notifyRetryDelivery: (id: number) => post<{ ok: boolean }>(`/notify/deliveries/${id}/retry`),
  report: async (task?: string) => {
    if (MOCK) return mockReport(task);
    const token = getToken();
    const r = await fetch(`/api/report${tq(task)}`, {
      headers: token ? { Authorization: `Bearer ${token}` } : {},
    });
    if (r.status === 401) handleUnauthorized();
    if (!r.ok) throw new Error(await extractErrorMessage(r, `report: ${r.status}`));
    return r.text();
  },
  chatMentions: (kind: string, query: string, signal?: AbortSignal, cursor = "") =>
    http<{ items: ChatMention[]; next_cursor?: string }>(
      `/chat/mentions?${new URLSearchParams({ kind, q: query, cursor })}`,
      { signal },
    ),
  chat: (message: string, task?: string, attachments?: ChatAttachment[], seg?: number) =>
    post<{ reply: string; mode: string }>(`/chat${tq(task)}`, { message, attachments, seg }),
  chatStatus: (taskId: string) => get<{ running: boolean }>(`/tasks/${taskId}/chat/status`),
  // Option 1 file upload: lands in uploads/ under the session/task working directory and returns a relative path the agent can Read.
  chatUpload: async (
    scope: "task" | "session" | "staging",
    id: string,
    files: File[],
    onProgress?: (loaded: number, total: number) => void,
  ) => {
    if (MOCK)
      return {
        attachments: files.map((f) => ({
          name: f.name,
          path: `uploads/${f.name}`,
          size: f.size,
          abs: `/mock/${f.name}`,
        })),
      };
    const fd = new FormData();
    for (const f of files) fd.append("file", f);
    const token = getToken();
    const url = `/api/chat/upload?scope=${scope}&id=${encodeURIComponent(id)}`;
    if (onProgress) {
      return await new Promise<{ attachments: ChatAttachment[] }>((resolve, reject) => {
        const xhr = new XMLHttpRequest();
        xhr.open("POST", url);
        if (token) xhr.setRequestHeader("Authorization", `Bearer ${token}`);
        xhr.upload.onprogress = (ev) => {
          if (ev.lengthComputable) onProgress(ev.loaded, ev.total);
        };
        xhr.onload = () => {
          if (xhr.status === 401) handleUnauthorized();
          if (xhr.status < 200 || xhr.status >= 300) {
            let message = `Upload failed: ${xhr.status}`;
            try {
              const payload = JSON.parse(xhr.responseText) as { error?: unknown };
              if (typeof payload.error === "string" && payload.error.trim()) message = payload.error.trim();
            } catch {
              // non-JSON error body
            }
            reject(new Error(message));
            return;
          }
          try {
            resolve(JSON.parse(xhr.responseText) as { attachments: ChatAttachment[] });
          } catch {
            reject(new Error("invalid upload response"));
          }
        };
        xhr.onerror = () => reject(new Error("network error during upload"));
        xhr.onabort = () => reject(new Error("upload canceled"));
        xhr.send(fd);
      });
    }
    const r = await fetch(url, {
      method: "POST",
      headers: { ...(token ? { Authorization: `Bearer ${token}` } : {}) },
      body: fd,
    });
    if (r.status === 401) handleUnauthorized();
    if (!r.ok) throw new Error(await extractErrorMessage(r, `Upload failed: ${r.status}`));
    return r.json() as Promise<{ attachments: ChatAttachment[] }>;
  },
  // Attach an artifact already reachable server-side: a pasted http(s) URL or an
  // absolute path under the Obsidra data dir (avoids slow browser uploads over a tunnel).
  chatImport: async (scope: "task" | "session" | "staging", id: string, input: { url?: string; path?: string }) => {
    if (MOCK) {
      return {
        attachments: [
          {
            name: input.url || input.path || "attachment",
            path: "uploads/attachment",
            size: 0,
            abs: `/mock/${input.url || input.path || "attachment"}`,
          },
        ],
      };
    }
    const token = getToken();
    const r = await fetch(`/api/chat/upload?scope=${scope}&id=${encodeURIComponent(id)}`, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        ...(token ? { Authorization: `Bearer ${token}` } : {}),
      },
      body: JSON.stringify(input),
    });
    if (r.status === 401) handleUnauthorized();
    if (!r.ok) throw new Error(await extractErrorMessage(r, `Attach failed: ${r.status}`));
    return r.json() as Promise<{ attachments: ChatAttachment[] }>;
  },
  stopChat: (taskId: string) => post<{ status: string }>(`/tasks/${taskId}/chat/stop`, {}),
  gc: (ttl = 86400) => post<{ removed: number }>(`/gc?ttl=${ttl}`, {}),

  // ---- LLM ----
  getLLM: () =>
    get<{
      configured: boolean;
      provider: string;
      model: string;
      base_url: string;
      proxy?: string;
      key_set: boolean;
      rate_per_second?: number;
      rate_per_minute?: number;
      context_window_k?: number;
      thinking_type?: string;
      reasoning_effort?: string;
    }>("/llm"),
  setLLM: (
    provider: string,
    model: string,
    base_url: string,
    api_key: string,
    rate_per_second = 0,
    rate_per_minute = 0,
    proxy = "",
    context_window_k = 0,
  ) => post("/llm", { provider, model, base_url, proxy, api_key, rate_per_second, rate_per_minute, context_window_k }),
  testLLM: (
    provider: string,
    model: string,
    base_url: string,
    api_key: string,
    proxy = "",
    thinking_type = "",
    reasoning_effort = "",
    profile_id?: number,
    streaming = true, // test with the profile's real streaming mode so a "streaming works, non-streaming doesn't" case does not leak into sessions
    session_header_key = "", // non-empty = the test request also carries this custom session header (value: a one-off session id)
  ) =>
    // reply = the model's actual reply (truncated); a profile that returns nothing at all is failed outright by the backend
    post<{
      ok: boolean;
      error?: string;
      /** Stable failure classification from the server (auth_missing, model_unknown, ...). */
      code?: string;
      /** What to change in the form, in the server's words. */
      hint?: string;
      latency_ms?: number;
      model?: string;
      reply?: string;
    }>("/llm/test", {
      provider,
      model,
      base_url,
      proxy,
      api_key,
      thinking_type,
      reasoning_effort,
      profile_id,
      streaming,
      session_header_key,
    }),
  llmProfiles: () => get<{ profiles: LLMProfile[] }>("/llm/profiles").then((r) => arr(r.profiles)),
  // Vision lane: the profile that reads screenshots for analyze_image (0 = unbound).
  vision: () => get<VisionConfig>("/vision"),
  saveVision: (profile_id: number, auto_approve: boolean) => put<VisionConfig>("/vision", { profile_id, auto_approve }),
  // Browser traffic import: one manually captured exchange, never re-sent, validated server side.
  importBrowserExchange: (body: { task_id: string; exchange: BrowserImportExchange; create_intent?: boolean }) =>
    post<BrowserImportResult>("/traffic/import", body),
  saveLLMProfile: (p: {
    id?: number; // omit/0 = create; set = update that profile
    name: string;
    format: string;
    model: string;
    base_url?: string;
    proxy?: string;
    api_key?: string; // blank on update keeps the existing key
    rate_per_second?: number;
    rate_per_minute?: number;
    context_window_k?: number;
    thinking_type?: string; // ""(not sent)|"disabled"|"enabled"
    reasoning_effort?: string; // ""(not sent)|"low"|"medium"|"high"|"xhigh"|"max"
    priority?: number; // polling rank; higher is used first
    pool_exclude?: boolean; // true = not a failover target
    streaming?: boolean; // true (default) = streaming | false = non-streaming
    max_tokens?: number; // output cap per reply; 0 = not sent, the server default applies
    max_tokens_field?: string; // ""=max_tokens (default) | "max_completion_tokens" (openai format only)
    session_header_key?: string; // non-empty = every request carries this HTTP header with the current session id; ""=not sent
    retry?: LLMRetryOverride; // retry overrides for this profile; leaving entries at 0 = follow the global retry policy
  }) => post<{ id: number }>("/llm/profiles", p),
  deleteLLMProfile: (id: string) => del<{ deleted: number }>(`/llm/profiles/${id}`),
  activateLLMProfile: (id: string) => post<{ ok: boolean }>("/llm/profiles/active", { id: Number(id) }),
  // The poll chain's actual order + each profile's breaker state.
  llmPool: () => get<LLMPoolStatus>("/llm/pool"),
  // Clear the breaker so the next call retries that profile immediately; omitting id = clear all.
  resetLLMPool: (id?: string) => post<LLMPoolStatus>("/llm/pool/reset", { id: id ? Number(id) : 0 }),
  // Global retry policy (count + interval per layer, five layers). All 0 = use the built-in defaults.
  llmRetryPolicy: () => get<LLMRetryPolicy>("/llm/retry-policy"),
  saveLLMRetryPolicy: (p: LLMRetryPolicy) => post<LLMRetryPolicy>("/llm/retry-policy", p),
  fetchLLMModels: (provider: string, base_url: string, api_key: string, proxy = "", profile_id?: number) =>
    post<{ ok: boolean; error?: string; models?: string[] }>("/llm/models", {
      provider,
      base_url,
      api_key,
      proxy,
      profile_id,
    }),

  // ---- agents ----
  agents: () => get<{ agents: Agent[] }>("/agents").then((r) => arr(r.agents)),
  getAgent: (key: string) => get<AgentDetail>(`/agents/${key}`),
  createAgent: (key: string, name: string, description = "") => post<Agent>("/agents", { key, name, description }),
  updateAgent: (key: string, name: string, description = "") =>
    patch<{ ok: boolean }>(`/agents/${key}`, { name, description }),
  deleteAgent: (key: string) => del<{ deleted: string }>(`/agents/${key}`),

  // ---- conversations (chat page) ----
  conversations: () => get<{ conversations: Conversation[] }>("/conversations").then((r) => arr(r.conversations)),
  createConversation: (agent_key: string, title = "", llm_profile_id?: number | null) =>
    post<Conversation>("/conversations", { agent_key, title, llm_profile_id: llm_profile_id ?? null }),
  updateConversation: (id: number, input: { title?: string; pinned?: boolean }) =>
    patch<Conversation>(`/conversations/${id}`, input),
  renameConversation: (id: number, title: string) => patch<Conversation>(`/conversations/${id}`, { title }),
  pinConversation: (id: number, pinned: boolean) => patch<Conversation>(`/conversations/${id}`, { pinned }),
  updateConversationProfile: (id: number, llm_profile_id: number | null) =>
    patch<{ ok: boolean }>(`/conversations/${id}/profile`, { llm_profile_id }),
  deleteConversation: (id: number) => del<{ deleted: number }>(`/conversations/${id}`),
  deleteConversations: (ids: number[]) =>
    post<{ items: { id: number; ok: boolean; error?: string }[] }>("/conversations/delete/batch", { ids }),
  // Incremental tail: steps after `since` (id ASC) — live poll + post-send fetch.
  conversationMessages: (id: number, since = 0) =>
    get<{ items: Activity[]; cursor: number; running: boolean }>(`/conversations/${id}/messages?since=${since}`).then(
      (r) => ({ items: arr(r.items), cursor: r.cursor ?? 0, running: !!r.running }),
    ),
  // Reverse pagination: the latest `limit` steps (before=0) or the page of older
  // steps ending before id `before`. hasMore = still-older steps exist.
  conversationHistory: (id: number, before = 0, limit = 200) => {
    const q = new URLSearchParams({ limit: String(limit) });
    if (before > 0) q.set("before", String(before));
    return get<{ items: Activity[]; cursor: number; running: boolean; hasMore: boolean }>(
      `/conversations/${id}/messages?${q.toString()}`,
    ).then((r) => ({ items: arr(r.items), cursor: r.cursor ?? 0, running: !!r.running, hasMore: !!r.hasMore }));
  },
  conversationMsgDetail: (id: number, seq: number) =>
    get<{ detail: string }>(`/conversations/${id}/messages/${seq}`).then((r) => r.detail ?? ""),
  sendConversationMessage: (id: number, message: string, attachments?: ChatAttachment[]) =>
    post<{ status: string }>(`/conversations/${id}/messages`, { message, attachments }),
  stopConversation: (id: number) => post<{ status: string }>(`/conversations/${id}/stop`, {}),
  saveAgentPrompt: (key: string, template: string, note = "") =>
    put<{ version: number }>(`/agents/${key}/prompt`, { template, note }),
  resetAgentPrompt: (key: string) => post<{ version: number }>(`/agents/${key}/prompt/reset`, {}),
  // Wrap-up prompt (settlement prompt for timeout/exhausted steps); an empty prompt string = clear the override and use the built-in default;
  // omitting max_turns leaves it alone; 0 = use the built-in default turn count
  saveAgentWrapup: (key: string, prompt: string, maxTurns?: number) =>
    put<{ ok: boolean }>(`/agents/${key}/wrapup`, { prompt, max_turns: maxTurns }),
  resetAgentWrapup: (key: string) =>
    post<{ ok: boolean; wrapup_default: string; wrapup_max_turns_default: number }>(`/agents/${key}/wrapup/reset`, {}),
  // Task-level timeout wrap-up prompt (worker/planner only); empty prompt = clear and use the built-in default
  saveAgentTaskTimeoutWrapup: (key: string, prompt: string, maxTurns?: number) =>
    put<{ ok: boolean }>(`/agents/${key}/wrapup/task-timeout`, { prompt, max_turns: maxTurns }),
  resetAgentTaskTimeoutWrapup: (key: string) =>
    post<{ ok: boolean; task_timeout_wrapup_default: string; task_timeout_wrapup_max_turns_default: number }>(
      `/agents/${key}/wrapup/task-timeout/reset`,
      {},
    ),
  // P3 triggers (custom agents only)
  agentTriggers: (key: string) =>
    get<{ triggers: AgentTrigger[] }>(`/agents/${key}/triggers`).then((r) => arr(r.triggers)),
  createTrigger: (key: string, t: Omit<AgentTrigger, "id" | "agent_key" | "last_fire">) =>
    post<AgentTrigger>(`/agents/${key}/triggers`, t),
  updateTrigger: (id: number, t: Omit<AgentTrigger, "id" | "agent_key" | "last_fire">) =>
    patch<{ ok: boolean }>(`/triggers/${id}`, t),
  deleteTrigger: (id: number) => del<{ deleted: number }>(`/triggers/${id}`),
  saveAgentConfig: (
    key: string,
    patch: {
      llm_profile_id?: number | null; // number=bind; null=unbind (follow the task/global setting); absent=leave alone
      max_turns?: number;
      run_seconds?: number;
      web_search?: boolean;
      interactive_shell?: boolean;
      trigger_run_mode?: "serial" | "parallel";
      trigger_merge_mode?: "by_task" | "all" | "none";
      trigger_max_parallel?: number;
    },
  ) => put<{ ok: boolean }>(`/agents/${key}/config`, patch),
  agentPromptVersions: (key: string) =>
    get<{ versions: PromptVersion[] }>(`/agents/${key}/prompts`).then((r) => arr(r.versions)),
  agentVariables: (key: string) =>
    get<{ variables: PromptVar[] }>(`/agents/${key}/variables`).then((r) => arr(r.variables)),
  previewAgentPrompt: (key: string, template: string, sample?: Record<string, string>) =>
    post<{ rendered: string; error?: string }>(`/agents/${key}/prompt/preview`, { template, sample }),
  getAgentVisibility: (key: string) => get<{ mcp: number[]; skill: string[] }>(`/agents/${key}/visibility`),
  setAgentVisibility: (key: string, mcp: number[], skill: string[]) =>
    put<{ ok: boolean }>(`/agents/${key}/visibility`, { mcp, skill }),

  // ---- tools (built-in tool catalog) ----
  tools: () => get<{ tools: Tool[] }>("/tools").then((r) => arr(r.tools)),
  saveTool: (key: string, patch: Pick<Tool, "description" | "schema" | "agents" | "enabled">) =>
    put<{ ok: boolean }>(`/tools/${key}`, patch),
  resetTool: (key: string) => post<{ ok: boolean }>(`/tools/${key}/reset`, {}),
  // custom tools (user-defined tools)
  createCustomTool: (
    t: Pick<Tool, "key" | "description" | "schema" | "agents" | "enabled" | "kind" | "exec" | "deferred">,
  ) => post<{ key: string }>("/tools/custom", t),
  updateCustomTool: (
    key: string,
    t: Pick<Tool, "description" | "schema" | "agents" | "enabled" | "kind" | "exec" | "deferred">,
  ) => put<{ ok: boolean }>(`/tools/custom/${key}`, t),
  deleteCustomTool: (key: string) => del<{ deleted: string }>(`/tools/custom/${key}`),
  testCustomTool: (body: { kind: string; exec: Record<string, unknown>; params: Record<string, unknown> }) =>
    post<{ output: string; is_error: boolean }>("/tools/custom/test", body),
  detectPython: () => post<{ python_interpreter: string }>("/settings/python/detect", {}),

  // ---- mcp ----
  mcpServers: () => get<{ servers: MCPServer[] }>("/mcp").then((r) => arr(r.servers)),
  saveMcpServer: (m: Partial<MCPServer>) => post<{ id: number }>("/mcp", m),
  deleteMcpServer: (id: number) => del<{ deleted: number }>(`/mcp/${id}`),
  mcpTools: (id: number) => get<{ tools: MCPTool[] }>(`/mcp/${id}/tools`).then((r) => arr(r.tools)),
  refreshMcpServer: (id: number) => post<{ tools: MCPTool[] }>(`/mcp/${id}/refresh`, {}).then((r) => arr(r.tools)),
  refreshAllMcpServers: () =>
    post<{
      results: { id: number; name: string; ok: boolean; tools?: number; error?: string }[];
    }>("/mcp/refresh-all", {}).then((r) => arr(r.results)),
  // ---- inbound MCP server (POST /mcp) access tokens ----
  mcpTokens: () => get<{ tokens: MCPToken[] }>("/mcp-server/tokens").then((r) => arr(r.tokens)),
  createMcpToken: (name: string, scopes: string[]) =>
    post<{ id: number; name: string; scopes: string[]; token: string }>("/mcp-server/tokens", { name, scopes }),
  revokeMcpToken: (id: number) => del<{ revoked: boolean; id: number }>(`/mcp-server/tokens/${id}`),

  // Asset sync (mosaic data source)
  msStatus: () =>
    get<{
      exists: boolean;
      configured: boolean;
      enabled: boolean;
      reachable: boolean;
      url?: string;
      agent_bindings?: number;
      tools: string[];
    }>("/sync/mosaic/status"),
  msDatasource: (body: { url?: string; api_key?: string }) =>
    post<{ id: number; enabled: boolean }>("/sync/mosaic/datasource", body),
  msTargets: () =>
    get<{ targets: { root: string; program?: string; verified?: number; rules?: unknown[] }[] }>(
      "/sync/mosaic/targets",
    ).then((r) => ({
      targets: arr(r.targets),
    })),
  msSync: (body: {
    targets: string[];
    create_company?: boolean;
    page_size?: number;
    asset_types?: string[];
    only_new?: boolean;
  }) =>
    post<{
      synced: Record<string, number>;
      companies: string[] | null;
      programs?: string[] | null;
      scope: { company: string; roots: number; added: number; skipped: number; invalid: number }[] | null;
      warnings: string[] | null;
      errors: string[] | null;
    }>("/sync/mosaic/sync", body),

  msHosts: (targetRoot = "", offset = 0, limit = 100, sort = "host") =>
    get<{
      hosts: {
        host: string;
        ips: string[];
        ports: number[];
        sources: string[];
        attrs: { title?: string | null; status?: number | null; tech?: string[]; url?: string };
      }[];
      total: number;
    }>(`/sync/mosaic/hosts?target_root=${encodeURIComponent(targetRoot)}&offset=${offset}&limit=${limit}&sort=${sort}`),
  msFindings: (targetRoot = "", findingType = "endpoint", offset = 0, limit = 100) =>
    get<{
      findings: {
        value: string;
        host: string;
        finding_type: string;
        source_url?: string;
        pattern?: string;
        port?: number;
        params?: string[];
      }[];
      total: number;
    }>(
      `/sync/mosaic/findings?target_root=${encodeURIComponent(targetRoot)}&finding_type=${findingType}&offset=${offset}&limit=${limit}${findingType === "secret-candidate" ? "&include_secrets=true" : ""}`,
    ),
  msTakeScreenshot: (host: string) =>
    post<{ host: string; ok: boolean; error?: string }>(`/sync/mosaic/shot/${encodeURIComponent(host)}/take`, {}),
  msHostDetail: (host: string) =>
    get<{
      value: string;
      kind: string;
      verified: boolean;
      sources: string[];
      attrs: Record<string, unknown>;
      edges_out: { dst: string; kind: string; source: string; verified: boolean }[];
      edges_in: { src: string; kind: string; source: string; verified: boolean }[];
      events: { source: string; scan_id: string; ts: number; attrs: Record<string, unknown> }[];
    }>(`/sync/mosaic/hosts/${encodeURIComponent(host)}`),
  msHealth: () =>
    get<Record<string, { events: number; accepted: number; deduped: number; errors: number; last_error?: string }>>(
      "/sync/mosaic/health",
    ),
  msTriggerScan: (body: { target: string; mode: string; rounds?: number }) =>
    post<{ id: string; status: string; pid: number }>("/sync/mosaic/scan", body),
  msCancelScan: (jobId: string) =>
    post<{ id: string; status: string; returncode: number | null }>(
      `/sync/mosaic/scan/${encodeURIComponent(jobId)}/cancel`,
      {},
    ),
  msScanStatus: (jobId: string) =>
    get<{ id: string; status: string; returncode: number | null; lines: string[] }>(
      `/sync/mosaic/scan/${encodeURIComponent(jobId)}`,
    ),

  msServiceStatus: () =>
    get<
      Record<
        string,
        { service: string; unit: string; active: boolean; state: string; pid?: number | null; since?: string }
      >
    >("/sync/mosaic/service"),
  msServiceControl: (service: string, action: string) =>
    post<{ service: string; action: string; scheduled?: boolean }>(`/sync/mosaic/service`, { service, action }),
  msAddTarget: (body: { root?: string; program?: string; rules?: { kind: string; pattern: string }[] }) =>
    post<{ root: string; rules: number }>("/sync/mosaic/targets", body),
  msDeleteTarget: (root: string) => del<{ deleted: boolean }>(`/sync/mosaic/targets/${encodeURIComponent(root)}`),

  msDiff: (targetRoot: string) =>
    get<{ new_hosts: string[]; dead_hosts: string[]; flapping: string[]; persistent_count: number; scan_id: string }>(
      `/sync/mosaic/diff?target_root=${encodeURIComponent(targetRoot)}`,
    ),
  msDiffIngest: (targetRoot: string) =>
    post<{
      new: number;
      dead: number;
      flapping: number;
      events_created: number;
      program: string;
      linked: boolean;
      warning?: string;
    }>("/sync/mosaic/diff/ingest", { target_root: targetRoot }),

  // ---- skills (filesystem) ----
  skills: () => get<{ skills: SkillItem[] }>("/skills").then((r) => arr(r.skills)),
  createSkill: (s: {
    name: string;
    description: string;
    license?: string;
    compatibility?: string;
    mcps?: string[];
    instructions?: string;
  }) => post<{ name: string }>("/skills", s),
  // uploadSkill installs a skill from a .zip (multipart). Surfaces the backend
  // error text (e.g. already exists / missing SKILL.md) so the UI can show a precise message.
  uploadSkill: async (file: File, overwrite = false): Promise<{ name: string; files: number }> => {
    if (MOCK) return { name: file.name.replace(/\.zip$/i, ""), files: 1 };
    const fd = new FormData();
    fd.append("file", file);
    const token = getToken();
    const r = await fetch(`/api/skills/upload${overwrite ? "?overwrite=true" : ""}`, {
      method: "POST",
      body: fd,
      headers: token ? { Authorization: `Bearer ${token}` } : {},
    });
    if (r.status === 401) handleUnauthorized();
    if (!r.ok) throw new Error(await extractErrorMessage(r, `Upload failed (${r.status})`));
    return r.json() as Promise<{ name: string; files: number }>;
  },
  deleteSkill: (name: string) => del<{ deleted: string }>(`/skills/${name}`),
  updateSkillMeta: (
    name: string,
    meta: { mcps?: string[]; description?: string; license?: string; compatibility?: string },
  ) => put<{ ok: boolean }>(`/skills/${name}/meta`, meta),
  createSkillDir: (skill: string, path: string) => post<{ dir: string }>(`/skills/${skill}/dirs`, { path }),
  skillFiles: (name: string) => get<{ files: string[] }>(`/skills/${name}/files`).then((r) => r.files),
  readSkillFile: (name: string, file: string) =>
    get<{ content: string; file: string }>(`/skills/${name}/files/${file}`).then((r) => r.content),
  writeSkillFile: (name: string, file: string, content: string) =>
    put<{ ok: boolean }>(`/skills/${name}/files/${file}`, { content }),
  deleteSkillPath: (skill: string, path: string) => del<{ deleted: string }>(`/skills/${skill}/files/${path}`),
  skillUsage: (name: string, limit = 50) =>
    get<{ calls: SkillCall[] }>(`/skills/${name}/usage?limit=${limit}`).then((r) => arr(r.calls)),
  missingSkills: (limit = 20) =>
    get<{ missing: MissingSkill[] }>(`/skills/missing?limit=${limit}`).then((r) => arr(r.missing)),

  // ---- visibility (MCP resource side) ---- (agent ids are strings per spec)
  resourceVisibility: (kind: string, id: number) =>
    get<{ agents: string[] }>(`/visibility/${kind}/${id}`).then((r) => arr(r.agents)),
  toggleVisibility: (agentId: string, kind: string, resourceId: number, visible: boolean) =>
    post<{ ok: boolean }>("/visibility/toggle", { agent_id: agentId, kind, resource_id: resourceId, visible }),

  // ---- visibility (Skill, by name) ----
  skillVisibility: (name: string) => get<{ agents: string[] }>(`/visibility/skill/${name}`).then((r) => arr(r.agents)),
  toggleSkillVisibility: (agentId: string, skillName: string, visible: boolean) =>
    post<{ ok: boolean }>("/visibility/skill/toggle", { agent_id: agentId, skill_name: skillName, visible }),

  // ---- intercept rules ----
  interceptRules: () => get<{ rules: InterceptRule[] }>("/intercept/rules").then((r) => arr(r.rules)),
  createInterceptRule: (rule: Omit<InterceptRule, "id" | "created_at" | "updated_at">) =>
    post<InterceptRule>("/intercept/rules", rule),
  updateInterceptRule: (id: number, rule: Omit<InterceptRule, "id" | "created_at" | "updated_at">) =>
    put<InterceptRule>(`/intercept/rules/${id}`, rule),
  deleteInterceptRule: (id: number) => del<{ deleted: number }>(`/intercept/rules/${id}`),
  toggleInterceptRule: (id: number, enabled: boolean) =>
    post<{ ok: boolean; enabled: boolean }>(`/intercept/rules/${id}/toggle`, { enabled }),

  // ---- asset intercept rules (asset interception: global blocklist) ----
  assetInterceptRules: () => get<{ rules: AssetInterceptRule[] }>("/asset-intercept/rules").then((r) => arr(r.rules)),
  createAssetInterceptRule: (rule: Pick<AssetInterceptRule, "enabled" | "kind" | "pattern" | "note">) =>
    post<AssetInterceptRule>("/asset-intercept/rules", rule),
  updateAssetInterceptRule: (id: number, rule: Pick<AssetInterceptRule, "enabled" | "kind" | "pattern" | "note">) =>
    put<AssetInterceptRule>(`/asset-intercept/rules/${id}`, rule),
  deleteAssetInterceptRule: (id: number) => del<{ deleted: number }>(`/asset-intercept/rules/${id}`),
  toggleAssetInterceptRule: (id: number, enabled: boolean) =>
    post<{ ok: boolean; enabled: boolean }>(`/asset-intercept/rules/${id}/toggle`, { enabled }),

  // ---- intercept pending (ask) ----
  interceptPending: () => get<{ pending: InterceptPending[] }>("/intercept/pending").then((r) => arr(r.pending)),
  interceptGetOne: (id: number) => get<InterceptPending>(`/intercept/pending/${id}`),
  interceptDecide: (id: number, decision: "allowed" | "denied", note?: string) =>
    post<{ ok: boolean }>(`/intercept/pending/${id}/decide`, note ? { decision, note } : { decision }),
  interceptExecution: (id: number, conversationId?: number) =>
    get<import("@/lib/types").InterceptExecution>(
      `/intercept/history/${id}/execution${conversationId ? `?conversation=${conversationId}` : ""}`,
    ),
  interceptDetail: (id: number) => get<InterceptDetail>(`/intercept/history/${id}`),
  interceptHistory: () => get<{ items: InterceptApprovalRow[] }>("/intercept/history").then((r) => arr(r.items)),
  interceptHistoryPage: (page = 1, size = 20, filter: InterceptApprovalFilter = {}) =>
    get<{ items: InterceptApprovalRow[]; total?: number }>(
      `/intercept/history?${interceptPageQuery(page, size, filter)}`,
    ).then((r) => ({
      items: arr(r.items),
      total: r.total ?? r.items?.length ?? 0,
    })),
  interceptTask: (taskId: string) =>
    get<{ items: InterceptApprovalRow[] }>(`/intercept/task/${taskId}`).then((r) => arr(r.items)),
  interceptTaskPage: (taskId: string, page = 1, size = 20, filter: InterceptApprovalFilter = {}) =>
    get<{ items: InterceptApprovalRow[]; total?: number }>(
      `/intercept/task/${encodeURIComponent(taskId)}?${interceptPageQuery(page, size, filter)}`,
    ).then((r) => ({
      items: arr(r.items),
      total: r.total ?? r.items?.length ?? 0,
    })),

  // ---- intercept tool-config (global tool interception scope) ----
  interceptGetToolConfig: async (): Promise<{ enabled_tools: string[] }> => {
    if (MOCK) return { enabled_tools: ["bash"] };
    return get<{ enabled_tools: string[] }>("/intercept/tool-config");
  },
  interceptSetToolConfig: async (enabledTools: string[]): Promise<void> => {
    if (MOCK) return;
    await put<unknown>("/intercept/tool-config", { enabled_tools: enabledTools });
  },

  // ---- intercept LLM judge (model fallback approval, global settings) ----
  interceptGetJudgeConfig: () => get<JudgeConfig>("/intercept/judge"),
  interceptSetJudgeConfig: (cfg: JudgeConfig) => put<{ ok: boolean }>("/intercept/judge", cfg),
  interceptJudgeUsage: (days = 30) => get<JudgeUsage>(`/intercept/judge/usage?days=${days}`),

  // ---- commands (tool execution history, any tool) ----
  commands: (params?: { task?: string; q?: string; page?: number; size?: number }) => {
    const sp = new URLSearchParams();
    if (params?.task) sp.set("task", params.task);
    if (params?.q) sp.set("q", params.q);
    sp.set("page", String(params?.page ?? 0));
    sp.set("size", String(params?.size ?? 50));
    return get<{ commands: CommandRecord[]; total: number }>(`/commands?${sp}`);
  },
  // Call count per tool; reuses the list's task/q filters and counts the whole result set, not just the current page.
  commandStats: (params?: { task?: string; q?: string }) => {
    const sp = new URLSearchParams();
    if (params?.task) sp.set("task", params.task);
    if (params?.q) sp.set("q", params.q);
    return get<{ stats: ToolStat[] }>(`/commands/stats?${sp}`);
  },

  // ---- LLM records ----
  llmRecords: (params?: { model?: string; session?: string; task?: string; page?: number; size?: number }) => {
    const sp = new URLSearchParams();
    if (params?.model) sp.set("model", params.model);
    if (params?.session) sp.set("session", params.session);
    if (params?.task) sp.set("task", params.task);
    if (params?.page !== undefined) sp.set("page", String(params.page));
    sp.set("size", String(params?.size ?? 50));
    return get<{ records: LLMRecordItem[]; total: number }>(`/llm/records?${sp}`);
  },
  llmRecordDetail: (id: number) => get<LLMRecordDetail>(`/llm/records/${id}`),
  llmTasks: () => get<{ tasks: LLMTask[] }>(`/llm/records/tasks`),
  llmRecordsDeleteTask: (task: string) => del<{ deleted: number }>(`/llm/records?task=${encodeURIComponent(task)}`),
  // Token usage for this task aggregated by model (from the always-on llm_usage ledger; exact per call,
  // covering per-agent bindings / polling / aborted consumption).
  tokensByModel: (task: string) =>
    get<{ models: ModelTokenStat[] }>(`/llm/records/by-model?task=${encodeURIComponent(task)}`),

  // ---- bounty programs (tracked platforms, scope freshness, HuntScore) ----
  // The token side of credentials is write-only: it goes up in saveCredentials and is never read back.
  programs: {
    list: (params?: {
      platform?: string;
      query?: string;
      state?: string;
      bounties?: boolean;
      linked?: boolean;
      sort?: "recent_change" | "name" | "score" | "newest" | "fresh";
      /** Only programs with at least one really-added asset inside the last 7 days. */
      fresh?: boolean;
      limit?: number;
      offset?: number;
    }) => {
      const sp = new URLSearchParams();
      if (params?.platform) sp.set("platform", params.platform);
      if (params?.fresh) sp.set("fresh", "1");
      if (params?.query?.trim()) sp.set("query", params.query.trim());
      if (params?.state && params.state !== "all") sp.set("state", params.state);
      if (params?.bounties) sp.set("bounties", "1");
      if (params?.linked) sp.set("linked", "1");
      if (params?.sort) sp.set("sort", params.sort);
      if (params?.limit !== undefined) sp.set("limit", String(params.limit));
      if (params?.offset !== undefined) sp.set("offset", String(params.offset));
      return get<ProgramListResponse>(`/programs?${sp}`);
    },
    detail: (id: number | string) => get<ProgramDetail>(`/programs/${id}`),
    history: (
      id: number | string,
      params?: {
        before?: number;
        limit?: number;
        kind?: string /** include baseline anchor events */;
        baseline?: boolean;
      },
    ) => {
      const sp = new URLSearchParams();
      if (params?.before) sp.set("before", String(params.before));
      if (params?.limit) sp.set("limit", String(params.limit));
      if (params?.kind) sp.set("kind", params.kind);
      if (params?.baseline) sp.set("baseline", "1");
      const q = sp.toString();
      return get<ProgramHistoryResponse>(`/programs/${id}/history${q ? `?${q}` : ""}`);
    },
    stats: (id: number | string, limit?: number) =>
      get<ProgramStatsResponse>(`/programs/${id}/stats${limit ? `?limit=${limit}` : ""}`),
    events: (params?: { before?: number; limit?: number; kind?: string; platform?: string }) => {
      const sp = new URLSearchParams();
      if (params?.before) sp.set("before", String(params.before));
      if (params?.limit) sp.set("limit", String(params.limit));
      if (params?.kind) sp.set("kind", params.kind);
      if (params?.platform) sp.set("platform", params.platform);
      const q = sp.toString();
      return get<ProgramEventsResponse>(`/programs/events${q ? `?${q}` : ""}`);
    },
    board: (params?: {
      days?: number;
      platform?: string;
      limit?: number;
      state?: "open" | "all";
      rank?: "llm" | "score";
    }) => {
      const sp = new URLSearchParams();
      if (params?.days) sp.set("days", String(params.days));
      if (params?.platform) sp.set("platform", params.platform);
      if (params?.limit) sp.set("limit", String(params.limit));
      if (params?.state) sp.set("state", params.state);
      if (params?.rank) sp.set("rank", params.rank);
      return get<ProgramBoardResponse>(`/programs/board?${sp}`);
    },
    /** Really-added assets grouped by program. `since` is 24h, 7d or 30d. */
    newAssets: (params?: {
      since?: "24h" | "7d" | "30d";
      platform?: string;
      /** Only bounty-eligible assets. */
      bounty?: boolean;
      programId?: number;
      limit?: number;
    }) => {
      const sp = new URLSearchParams();
      if (params?.since) sp.set("since", params.since);
      if (params?.platform) sp.set("platform", params.platform);
      if (params?.bounty) sp.set("bounty", "1");
      if (params?.programId) sp.set("program_id", String(params.programId));
      if (params?.limit) sp.set("limit", String(params.limit));
      return get<NewAssetsResponse>(`/programs/new-assets?${sp}`);
    },
    /** Net scope changes of one program since `since` (24h, 7d, 30d or an RFC 3339 time). */
    scopeDiff: (id: number | string, since: string) =>
      get<ScopeDiff>(`/programs/${id}/scope/diff?since=${encodeURIComponent(since)}`),
    scopeLog: (id: number | string, params?: { before?: number; limit?: number; change?: ScopeLogChange }) => {
      const sp = new URLSearchParams();
      if (params?.before) sp.set("before", String(params.before));
      if (params?.limit) sp.set("limit", String(params.limit));
      if (params?.change) sp.set("change", params.change);
      const q = sp.toString();
      return get<ScopeLogResponse>(`/programs/${id}/scope/log${q ? `?${q}` : ""}`);
    },
    /** Live feed. Pass the newest id already seen; the first call with after=0 returns only latest_id. */
    feed: (params?: { after?: number; limit?: number; kinds?: ProgramFeedKind[] }) => {
      const sp = new URLSearchParams();
      sp.set("after", String(params?.after ?? 0));
      if (params?.limit) sp.set("limit", String(params.limit));
      if (params?.kinds?.length) sp.set("kinds", params.kinds.join(","));
      return get<ProgramFeedResponse>(`/programs/feed?${sp}`);
    },
    insightStatus: () => get<InsightStatus>("/programs/board/analyze"),
    /** Queue LLM analysis for the current board candidates. force re-analyses even unchanged ones. */
    analyzeBoard: (body: { days?: number; platform?: string; limit?: number; force?: boolean }) =>
      post<{ started: boolean; queued: number }>("/programs/board/analyze", body),
    insight: (id: number | string, days = 7) => get<ProgramInsight | null>(`/programs/${id}/insight?days=${days}`),
    /** Generate one program's insight now, waiting for the model. */
    generateInsight: (id: number | string, days = 7) => post<ProgramInsight>(`/programs/${id}/insight`, { days }),
    insightConfig: () => get<InsightConfig>("/programs/insight/config"),
    saveInsightConfig: (body: InsightConfig) => put<InsightConfig>("/programs/insight/config", body),
    config: () => get<ProgramConfigResponse>("/programs/config"),
    saveCredentials: (body: {
      platform: string;
      username: string;
      token: string;
      api_token?: string;
      public_only?: boolean;
    }) =>
      put<{ ok: boolean; poll_started: boolean; poll: Record<string, PlatformStatus> }>("/programs/credentials", body),
    clearCredentials: (platform: string) =>
      del<{ ok: boolean; poll: Record<string, PlatformStatus> }>(
        `/programs/credentials?platform=${encodeURIComponent(platform)}`,
      ),
    poll: (platform?: string) => post<{ started: boolean; platform: string }>("/programs/poll", { platform }),
    linkCompany: (id: number | string, body: { company_id?: number; create_name?: string; import_scope?: boolean }) =>
      post<ProgramCompanyResult>(`/programs/${id}/company`, body),
  },
  // ---- browser takeover (task detail → Browser tab) ----
  // All routes are task/lease scoped and authenticated by the existing session
  // (Bearer header or HttpOnly cookie). State changes are POSTs with an empty or
  // bounded JSON body; callers re-read the lease list after every action so the
  // rendered state stays authoritative.
  listBrowserLeases: (taskId: string) =>
    get<BrowserTakeoverListResponse>(`/tasks/${encodeURIComponent(taskId)}/browser/leases`).then((r) => ({
      leases: arr(r.leases),
    })),
  getBrowserTakeover: (taskId: string, leaseId: number) =>
    get<BrowserTakeoverStatusResponse>(`${browserLeasePath(taskId, leaseId)}/takeover`),
  startBrowserTakeover: (taskId: string, leaseId: number) =>
    post<BrowserTakeoverActionResponse>(`${browserLeasePath(taskId, leaseId)}/takeover`, {}),
  pauseBrowserTakeover: (taskId: string, leaseId: number) =>
    post<BrowserTakeoverActionResponse>(`${browserLeasePath(taskId, leaseId)}/pause`, {}),
  releaseBrowserTakeover: (taskId: string, leaseId: number, resumeAgent: boolean) =>
    post<BrowserTakeoverActionResponse>(`${browserLeasePath(taskId, leaseId)}/release`, { resume_agent: resumeAgent }),
  resumeBrowserTakeover: (taskId: string, leaseId: number) =>
    post<BrowserTakeoverActionResponse>(`${browserLeasePath(taskId, leaseId)}/resume`, {}),
  recoverBrowserTakeover: (taskId: string, leaseId: number, action: BrowserTakeoverRecoveryAction) =>
    post<BrowserTakeoverActionResponse>(`${browserLeasePath(taskId, leaseId)}/recover`, { action }),
  listBrowserTakeoverEvents: (taskId: string, leaseId: number, limit = 50) => {
    const bounded = Math.min(200, Math.max(1, Math.trunc(limit)));
    return get<BrowserTakeoverEventsResponse>(
      `${browserLeasePath(taskId, leaseId)}/takeover/events?limit=${encodeURIComponent(String(bounded))}`,
    ).then((r) => ({ events: arr(r.events) }));
  },

  // ---- live mobile & cloud device control plane ----
  mobile: {
    devices: () =>
      get<{
        recommended_runtime: string;
        device_preference: string;
        vsphone_token_set?: boolean;
        vsphone_user_id?: string;
        vsphone_openapi_configured?: boolean;
        local_adb?: { socket?: string; reachable?: boolean; devices?: string[] };
        host_device_agent?: {
          url?: string;
          reachable?: boolean;
          cloud_count?: number;
          cloud_connected_count?: number;
          vsphone_auto_refresh?: boolean;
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
      }>("/mobile/devices"),
    syncFleet: () =>
      post<{ ok: boolean; synced_count: number; total_cloud_devices: number }>("/mobile/cloud/vsphone/sync"),
    saveSettings: (body: {
      device_preference?: "auto" | "cloud" | "local";
      device_agent_url?: string;
      device_agent_token?: string;
      vsphone_token?: string;
      vsphone_user_id?: string;
      vsphone_access_key?: string;
      vsphone_secret_key?: string;
    }) => put<{ vsphone_openapi_configured?: boolean; vsphone_token_set?: boolean }>("/mobile/settings", body),
    vsphoneInstalledApps: (padCode: string) =>
      post<{ ok: boolean; pad_code: string; apps: Array<{ app_name: string; package_name: string }> }>(
        "/mobile/cloud/vsphone/installed-apps",
        { pad_code: padCode },
      ),
    vsphoneSwitchRoot: (body: { pad_code: string; root_status: 0 | 1; global_root: boolean; packages?: string[] }) =>
      post<{ ok: boolean; pad_codes: string[]; root_status: number; global_root: boolean; packages?: string[] }>(
        "/mobile/cloud/vsphone/switch-root",
        body,
      ),
    vsphoneHideApps: (padCode: string, packages: string[], remove = false) =>
      post<{ ok: boolean; hidden_count: number }>("/mobile/cloud/vsphone/hide-apps", {
        pad_code: padCode,
        packages,
        remove,
      }),
    vsphoneRestart: (padCode: string) =>
      post<{ ok: boolean; pad_codes: string[] }>("/mobile/cloud/vsphone/restart", { pad_code: padCode }),
    rtcToken: (padCode: string) =>
      post<{ ok: boolean; pad_code: string; token: string; user_id: string; base_url: string }>(
        "/mobile/cloud/rtc-token",
        { pad_code: padCode },
      ),
    ensure: (body: {
      task_id: string;
      device_id?: string;
      android_version?: string;
      region?: string;
      prefer?: string;
      proxy_port?: number;
    }) =>
      post<{
        ok: boolean;
        serial: string;
        device_id?: string;
        device_type?: string;
        device_proxy?: string;
        proxy_mode?: string;
        error?: string;
      }>("/mobile/cloud/ensure", body),
    disconnect: (body: { id?: string; serial?: string }) =>
      post<{ ok: boolean; error?: string }>("/mobile/cloud/disconnect", body),
    releaseTaskLeases: (taskId: string) =>
      post<{ ok: boolean; released?: Array<{ serial: string; device_id: string }> }>("/mobile/cloud/lease/release", {
        task_id: taskId,
      }),
    deviceInfo: (serial: string) =>
      get<{
        ok: boolean;
        serial: string;
        width: number;
        height: number;
        http_proxy: string;
        foreground: string;
      }>(`/mobile/device/info?serial=${encodeURIComponent(serial)}`),
    deviceProxy: (serial: string, proxyPort: number) =>
      post<{ ok: boolean; http_proxy: string; proxy_mode: string }>("/mobile/device/proxy", {
        serial,
        proxy: proxyPort > 0 ? `10.0.2.2:${proxyPort}` : "",
        proxy_port: proxyPort,
      }),
    input: (body: {
      serial: string;
      action:
        | "tap"
        | "longpress"
        | "swipe"
        | "scroll"
        | "text"
        | "key"
        | "notifications"
        | "collapse_notifications"
        | "rotate";
      x?: number;
      y?: number;
      x2?: number;
      y2?: number;
      delta_x?: number;
      delta_y?: number;
      duration_ms?: number;
      text?: string;
      keycode?: string;
    }) => post<{ ok: boolean }>("/mobile/device/input", body),
    apps: (serial: string) =>
      get<{ ok: boolean; serial: string; packages: string[] }>(
        `/mobile/device/apps?serial=${encodeURIComponent(serial)}`,
      ),
    appAction: (serial: string, pkg: string, action: "launch" | "stop" | "clear" | "uninstall") =>
      post<{ ok: boolean }>("/mobile/device/app-action", { serial, package: pkg, action }),
    installApk: async (serial: string, file: File) => {
      const fd = new FormData();
      fd.append("serial", serial);
      fd.append("file", file);
      const token = getToken();
      const resp = await fetch("/api/mobile/device/install-apk", {
        method: "POST",
        credentials: "include",
        headers: token ? { Authorization: `Bearer ${token}` } : undefined,
        body: fd,
      });
      if (resp.status === 401) handleUnauthorized();
      if (!resp.ok) {
        throw new Error(await extractErrorMessage(resp, `Install failed (${resp.status})`));
      }
      return (await resp.json()) as { ok: boolean; filename: string; bytes: number };
    },
    saveEvidence: (serial: string, taskId: string, label?: string) =>
      post<{ ok: boolean; path: string; bytes: number; width: number; height: number }>(
        "/mobile/device/save-evidence",
        {
          serial,
          task_id: taskId,
          label,
        },
      ),
    streamUrl: (serial: string) => sseUrl(`/api/mobile/device/stream?serial=${encodeURIComponent(serial)}`),
    h264StreamUrl: (serial: string) => sseUrl(`/api/mobile/device/h264?serial=${encodeURIComponent(serial)}`),
    screenshotUrl: (serial: string, fmt: "jpeg" | "png" = "jpeg") =>
      sseUrl(`/api/mobile/device/screenshot?serial=${encodeURIComponent(serial)}&format=${fmt}&t=${Date.now()}`),
  },
  gateways: {
    list: (refresh = false) => get<H1GatewayList>(`/gateways${refresh ? "?refresh=1" : ""}`),
    upsert: (payload: {
      id?: string;
      name: string;
      team_name: string;
      program_handles?: string[];
      match_domains?: string[];
    }) => post<H1Gateway>("/gateways", payload),
    setEmail: (email: string) => put<{ email: string; imap_ready: boolean }>("/gateways/email", { email }),
    remove: (id: string) => del<{ deleted: string }>(`/gateways/${encodeURIComponent(id)}`),
    connect: (id: string, email?: string) =>
      post<{ ok: boolean; id: string; status: string; warp_trace: string }>(
        `/gateways/${encodeURIComponent(id)}/connect`,
        email ? { email } : {},
      ),
    submitToken: (id: string, tokenUrl: string) =>
      post<{ ok: boolean; gateway: H1Gateway }>(`/gateways/${encodeURIComponent(id)}/token`, { token_url: tokenUrl }),
    disconnect: (id: string) =>
      post<{ ok: boolean; gateway: H1Gateway }>(`/gateways/${encodeURIComponent(id)}/disconnect`, {}),
  },
  mailboxes: {
    list: () => get<{ mailboxes: MailProfilePublic[] }>("/mailboxes"),
    upsert: (payload: {
      id?: string;
      name: string;
      kind?: "corporate" | "personal" | "hackerone" | "custom";
      email: string;
      plus_aliases?: boolean;
      imap_host?: string;
      imap_port?: number;
      imap_user?: string;
      imap_password?: string;
      imap_tls?: boolean;
      smtp_host?: string;
      smtp_port?: number;
      smtp_user?: string;
      smtp_password?: string;
      smtp_tls_mode?: "ssl" | "starttls";
      proxy_url?: string;
      notes?: string;
    }) => post<MailProfilePublic>("/mailboxes", payload),
    remove: (id: string) => del<{ deleted: string }>(`/mailboxes/${encodeURIComponent(id)}`),
    test: (id: string) => post<MailProfileTestResult>(`/mailboxes/${encodeURIComponent(id)}/test`, {}),
  },
  sms: {
    settings: () => get<SMSSettings>("/sms/settings"),
    saveSettings: (apiKey: string) => put<SMSSettings>("/sms/settings", { api_key: apiKey }),
    accounts: () => get<{ accounts: SMSAccount[] }>("/sms/accounts").then((r) => arr(r.accounts)),
    saveAccount: (payload: {
      id?: number;
      label: string;
      phone_e164: string;
      project_id: string;
      resource_id: string;
      enabled?: boolean;
    }) => post<{ account: SMSAccount }>("/sms/accounts", payload).then((r) => r.account),
    deleteAccount: (id: number) => del<{ deleted: number }>(`/sms/accounts/${id}`),
    syncAccount: (id: number) =>
      post<{ account: SMSAccount; messages: SMSMessage[]; read_only: boolean }>(`/sms/accounts/${id}/sync`, {}),
    messages: (id: number, params?: { limit?: number; sender_contains?: string; body_contains?: string }) => {
      const q = new URLSearchParams();
      if (params?.limit) q.set("limit", String(params.limit));
      if (params?.sender_contains) q.set("sender_contains", params.sender_contains);
      if (params?.body_contains) q.set("body_contains", params.body_contains);
      const qs = q.toString();
      return get<{ account: SMSAccount; messages: SMSMessage[] }>(`/sms/accounts/${id}/messages${qs ? `?${qs}` : ""}`).then(
        (r) => arr(r.messages),
      );
    },
    releaseAccount: (id: number) => post<{ released: number }>(`/sms/accounts/${id}/release`, {}),
  },
  // Evolution Center / operating cadence (US7). Additive methods; shapes are
  // validated by the pure mapping in components/rsi/evolution-center-model.mjs.
  rsiOps: {
    dashboard: (from?: string, to?: string) => {
      const q = new URLSearchParams();
      if (from) q.set("from", from);
      if (to) q.set("to", to);
      const qs = q.toString();
      return get<Record<string, unknown>>(`/rsi/dashboard${qs ? `?${qs}` : ""}`);
    },
    schedules: () => get<{ schedules: Record<string, unknown>[] }>("/rsi/schedules"),
    createSchedule: (payload: Record<string, unknown>) => post<Record<string, unknown>>("/rsi/schedules", payload),
    updateSchedule: (id: number, payload: Record<string, unknown>) =>
      put<Record<string, unknown>>(`/rsi/schedules/${id}`, payload),
    deleteSchedule: (id: number) => del<{ ok: boolean; deleted: number }>(`/rsi/schedules/${id}`),
    runSchedule: (id: number) => post<{ result: Record<string, unknown> }>(`/rsi/schedules/${id}/run`, {}),
    alertRules: () => get<{ alert_rules: Record<string, unknown>[] }>("/rsi/alert-rules"),
    createAlertRule: (payload: Record<string, unknown>) => post<Record<string, unknown>>("/rsi/alert-rules", payload),
    updateAlertRule: (id: number, payload: Record<string, unknown>) =>
      put<Record<string, unknown>>(`/rsi/alert-rules/${id}`, payload),
    deleteAlertRule: (id: number) => del<{ ok: boolean; deleted: number }>(`/rsi/alert-rules/${id}`),
    alerts: (params?: { status?: string; rule_id?: number; limit?: number }) => {
      const q = new URLSearchParams();
      if (params?.status) q.set("status", params.status);
      if (params?.rule_id) q.set("rule_id", String(params.rule_id));
      if (params?.limit) q.set("limit", String(params.limit));
      const qs = q.toString();
      return get<{ alerts: Record<string, unknown>[]; has_more: boolean }>(`/rsi/alerts${qs ? `?${qs}` : ""}`);
    },
    retryAlert: (id: number) => post<{ alert: Record<string, unknown> }>(`/rsi/alerts/${id}/retry`, {}),
    resolveAlert: (id: number, reason?: string) =>
      post<{ alert: Record<string, unknown> }>(`/rsi/alerts/${id}/resolve`, { reason: reason || "" }),
    metricDefinitions: () => get<{ metric_definitions: Record<string, unknown>[] }>("/rsi/metrics/definitions"),
    audit: (params?: { actor?: string; action?: string; object_kind?: string; limit?: number }) => {
      const q = new URLSearchParams();
      if (params?.actor) q.set("actor", params.actor);
      if (params?.action) q.set("action", params.action);
      if (params?.object_kind) q.set("object_kind", params.object_kind);
      if (params?.limit) q.set("limit", String(params.limit));
      const qs = q.toString();
      return get<{ audit: Record<string, unknown>[]; has_more: boolean }>(`/rsi/audit${qs ? `?${qs}` : ""}`);
    },
    automation: () => get<{ paused: boolean; effective_paused: boolean }>("/rsi/automation"),
    setPaused: (paused: boolean, reason?: string) =>
      post<{ paused: boolean; effective_paused: boolean }>("/rsi/automation/pause", { paused, reason: reason || "" }),
    manualSnapshot: (days = 1, generatedBy = "operator") =>
      post<Record<string, unknown>>("/rsi/capability/snapshot", { days, generated_by: generatedBy }),
    setCriticMode: (mode: string, reason: string) => put<Record<string, unknown>>("/rsi/critic/mode", { mode, reason }),
    classifyRisk: (findingId: number, riskTier: string, reason: string) =>
      post<Record<string, unknown>>(`/rsi/findings/${findingId}/risk-tier`, { risk_tier: riskTier, reason }),
    challengeFinding: (findingId: number, reason: string, evidence: string) =>
      post<Record<string, unknown>>(`/rsi/findings/${findingId}/challenge`, { reason, evidence }),
    recordCounterevidence: (findingId: number, reason: string, evidence: string) =>
      post<Record<string, unknown>>(`/rsi/findings/${findingId}/counterevidence`, { reason, evidence }),
    rollbackTarget: (target: string, reason: string) =>
      post<Record<string, unknown>>(`/rsi/targets/${encodeURIComponent(target)}/rollback`, { reason }),
    promoteCandidate: (candidateId: number, payload: Record<string, unknown>) =>
      post<Record<string, unknown>>(`/rsi/candidates/${candidateId}/transition`, payload),
    memoryProposals: (status = "pending") =>
      get<{ proposals: Record<string, unknown>[]; has_more?: boolean }>(
        `/rsi/memory/proposals?status=${encodeURIComponent(status)}`,
      ),
    memoryProposalAction: (id: number, action: "approve" | "reject" | "withdraw", reason: string) =>
      post<Record<string, unknown>>(`/rsi/memory/proposals/${id}/${action}`, { reason }),
    // Read-only panel feeds (T121).
    candidates: () => get<{ candidates: Record<string, unknown>[] }>("/rsi/candidates"),
    evaluations: () => get<{ evaluations: Record<string, unknown>[] }>("/rsi/evaluations?limit=10"),
    targets: () => get<{ targets: Record<string, unknown>[] }>("/rsi/targets"),
    rollbacks: () => get<{ rollbacks: Record<string, unknown>[] }>("/rsi/rollbacks?limit=10"),
    blindspots: () => get<{ blindspots: Record<string, unknown>[] }>("/rsi/blindspots?limit=10"),
    lessons: () => get<{ lessons: Record<string, unknown>[] }>("/rsi/lessons?limit=10"),
    skillEffectiveness: () => get<{ skills: Record<string, unknown>[] }>("/rsi/skills/effectiveness?limit=10"),
    riskTiers: () =>
      get<{ tiers: Record<string, unknown>[]; counts: Record<string, number>; advisory_only: boolean }>(
        "/rsi/risk-tiers",
      ),
    capabilitySnapshots: () => get<{ snapshots: Record<string, unknown>[] }>("/rsi/capability?limit=10"),
    kbEntries: () => get<{ entries: Record<string, unknown>[] }>("/rsi/kb?limit=10"),
    legislation: () => get<{ proposals: Record<string, unknown>[] }>("/rsi/legislation?limit=10"),
    learnings: () => get<{ learnings: Record<string, unknown>[] }>("/rsi/learnings?limit=10"),
    candidateEvidence: (id: number) =>
      get<{ evidence?: Record<string, unknown>; snapshot?: Record<string, unknown> }>(`/rsi/candidates/${id}/evidence`),
  },
};
