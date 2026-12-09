"use client";

import * as React from "react";

import Link from "next/link";

import {
  ActivityIcon,
  ArrowUpRightIcon,
  BugIcon,
  CircleDollarSignIcon,
  ClockIcon,
  NetworkIcon,
  ShieldCheckIcon,
  TargetIcon,
  ZapIcon,
} from "lucide-react";
import { Bar, BarChart, CartesianGrid, Tooltip as RechartsTooltip, XAxis, YAxis } from "recharts";

import { NavAnimatedIcon } from "@/components/fx/animated-icons";
import { AnimatedWords } from "@/components/fx/animated-words";
import { CountUp } from "@/components/fx/count-up";
import { HuntRadarVisual } from "@/components/fx/hunt-radar-visual";
import { LiveDot } from "@/components/fx/live-dot";
import { RadialGauge } from "@/components/fx/radial-gauge";
import { Reveal } from "@/components/fx/reveal";
import { Sparkline } from "@/components/fx/sparkline";
import { StatCard } from "@/components/fx/stat-card";
import { StatusBadge } from "@/components/status-badge";
import { Badge } from "@/components/ui/badge";
import { Card } from "@/components/ui/card";
import { type ChartConfig, ChartContainer, ChartTooltip, ChartTooltipContent } from "@/components/ui/chart";
import { Progress } from "@/components/ui/progress";
import { api } from "@/lib/api";
import type {
  Activity,
  Agent,
  ConvTokenSummary,
  Finding,
  InterceptPending,
  LLMProfile,
  MCPServer,
  Settings,
  SkillItem,
  Stats,
  Task,
  TokenTotal,
  Tool,
  TrafficExchange,
  UsageStats,
} from "@/lib/types";
import { cn } from "@/lib/utils";

// ── chart constants ───────────────────────────────────────────────────────────

const dailyTrendConfig = {
  input: { label: "Input", color: "var(--chart-input)" },
  output: { label: "Output", color: "var(--chart-output)" },
  cacheRead: { label: "Cache read", color: "var(--chart-cache)" },
} satisfies ChartConfig;

// ── helpers ──────────────────────────────────────────────────────────────────

function fmtRel(ts?: string | number): string {
  if (!ts) return "n/a";
  const ms = Date.now() - (typeof ts === "number" ? ts * 1000 : Date.parse(ts as string));
  const s = Math.floor(ms / 1000);
  if (s < 60) return `${s}s ago`;
  const m = Math.floor(s / 60);
  if (m < 60) return `${m}m ago`;
  const h = Math.floor(m / 60);
  if (h < 24) return `${h}h ago`;
  return `${Math.floor(h / 24)}d ago`;
}

function fmtTokens(n: number): string {
  if (n >= 1_000_000) return (n / 1_000_000).toFixed(1) + "M";
  if (n >= 1000) return (n / 1000).toFixed(1) + "k";
  return String(n);
}

const ASSET_TYPE_LABELS: Record<string, string> = {
  root_domain: "Root domain",
  ip: "IP",
  subdomain: "Subdomain",
  app: "App",
  service: "Service",
  endpoint: "Endpoint",
};

// Asset types are a depth hierarchy, so they use one violet-to-ion ramp
// instead of six unrelated hues.
const ASSET_COLORS: Record<string, string> = {
  root_domain: "bg-violet-400",
  ip: "bg-indigo-400",
  subdomain: "bg-fuchsia-400",
  app: "bg-purple-300",
  service: "bg-cyan-400",
  endpoint: "bg-teal-300",
};

function statusColor(code: number): string {
  if (code < 300) return "text-emerald-700 dark:text-emerald-400";
  if (code < 400) return "text-ion";
  if (code < 500) return "text-amber-800 dark:text-amber-400";
  return "text-rose-700 dark:text-rose-400";
}

function statusBg(code: number): string {
  if (code < 300) return "bg-emerald-500";
  if (code < 400) return "bg-cyan-400";
  if (code < 500) return "bg-amber-400";
  return "bg-rose-400";
}

const TasksCardIcon = ({ className }: { className?: string }) => <NavAnimatedIcon id="tasks" className={className} />;
const FindingsCardIcon = ({ className }: { className?: string }) => (
  <NavAnimatedIcon id="findings" className={className} />
);
const AssetsCardIcon = ({ className }: { className?: string }) => <NavAnimatedIcon id="assets" className={className} />;
const TrafficCardIcon = ({ className }: { className?: string }) => (
  <NavAnimatedIcon id="traffic" className={className} />
);

// ── sub-components ────────────────────────────────────────────────────────────

function SectionTitle({
  icon: Icon,
  children,
  sub,
}: {
  icon: React.ElementType;
  children: React.ReactNode;
  sub?: React.ReactNode;
}) {
  return (
    <div className="mb-4 flex items-center justify-between gap-3">
      <div className="flex min-w-0 items-center gap-2">
        <span className="flex size-6 shrink-0 items-center justify-center rounded-md bg-muted text-muted-foreground">
          <Icon className="size-3.5" />
        </span>
        <span className="truncate text-[12px] font-semibold tracking-tight">{children}</span>
      </div>
      {sub && (
        <span className="shrink-0 font-mono text-[9px] uppercase tracking-[0.12em] text-muted-foreground">{sub}</span>
      )}
    </div>
  );
}

// Status chip used in the hero. Text carries the state; colour is a second signal.
function StatusChip({
  tone,
  live = false,
  children,
}: {
  tone: "ion" | "amber" | "muted" | "signal";
  live?: boolean;
  children: React.ReactNode;
}) {
  const tones = {
    ion: "border-cyan-400/35 bg-cyan-400/[0.09] text-ion shadow-[0_0_12px_-2px_rgb(34_211_238/0.5)]",
    amber: "border-amber-400/35 bg-amber-400/[0.09] text-amber-800 shadow-[0_0_12px_-2px_rgb(255_154_61/0.45)] dark:text-amber-300",
    signal: "border-[var(--signal-line)] bg-[var(--signal-soft)] text-signal shadow-[0_0_12px_-2px_rgb(168_85_247/0.5)]",
    muted: "border-border bg-muted/40 text-muted-foreground",
  } as const;
  return (
    <span
      className={cn(
        "inline-flex items-center gap-1.5 rounded-md border px-2 py-1 font-mono text-[9px] uppercase tracking-[0.1em]",
        tones[tone],
      )}
    >
      {live && <LiveDot tone={tone === "muted" ? "muted" : tone === "amber" ? "amber" : "ion"} />}
      {children}
    </span>
  );
}

// ── page ─────────────────────────────────────────────────────────────────────

export default function DashboardPage() {
  // data state
  const [tasks, setTasks] = React.useState<Task[]>([]);
  const [findings, setFindings] = React.useState<Finding[]>([]);
  const [stats, setStats] = React.useState<Stats | null>(null);
  const [settings, setSettings] = React.useState<Settings | null>(null);
  const [pending, setPending] = React.useState<InterceptPending[]>([]);
  const [activity, setActivity] = React.useState<Activity[]>([]);
  const [tokens, setTokens] = React.useState<TokenTotal | null>(null);
  const [convTokens, setConvTokens] = React.useState<ConvTokenSummary[]>([]);
  const [usageStats, setUsageStats] = React.useState<UsageStats | null>(null);
  const [assetCounts, setAssetCounts] = React.useState<Record<string, number>>({});
  const [traffic, setTraffic] = React.useState<TrafficExchange[]>([]);
  const [agents, setAgents] = React.useState<Agent[]>([]);
  const [mcpServers, setMcpServers] = React.useState<MCPServer[]>([]);
  const [skills, setSkills] = React.useState<SkillItem[]>([]);
  const [tools, setTools] = React.useState<Tool[]>([]);
  const [llmProfiles, setLLMProfiles] = React.useState<LLMProfile[]>([]);
  // Tracks the health of the 5s telemetry poll, so the hero can say "syncing"
  // on first paint and "feed stale" if the backend stops answering.
  const [feedState, setFeedState] = React.useState<"loading" | "live" | "stale">("loading");

  // The task list is the most expensive dashboard source. Poll it independently
  // so a large history cannot hold back every other dashboard panel.
  React.useEffect(() => {
    let alive = true;
    let loading = false;
    let signature = "";
    const load = async () => {
      if (loading) return;
      loading = true;
      try {
        const tr = await api.tasks();
        if (!alive) return;
        const nextSignature = JSON.stringify(tr.tasks);
        if (nextSignature !== signature) {
          signature = nextSignature;
          setTasks(tr.tasks);
        }
      } catch {
        /* transient errors — next poll retries */
      } finally {
        loading = false;
      }
    };
    void load();
    const t = setInterval(load, 5000);
    return () => {
      alive = false;
      clearInterval(t);
    };
  }, []);

  // The remaining fast sources stay batched so one poll causes a single render,
  // while Promise.allSettled isolates individual failures from blanking healthy panels.
  React.useEffect(() => {
    let alive = true;
    let loading = false;
    const load = async () => {
      if (loading) return;
      loading = true;
      try {
        const results = await Promise.allSettled([
          api.findings(),
          api.settings(),
          api.interceptPending(),
          api.activity(undefined, { limit: 30 }),
          api.tokenStats(),
          api.conversationTokens(),
        ]);
        if (!alive) return;
        const [findingsRes, settingsRes, pendingRes, activityRes, tokensRes, convTokensRes] = results;
        if (findingsRes.status === "fulfilled") setFindings(findingsRes.value);
        if (settingsRes.status === "fulfilled") setSettings(settingsRes.value);
        if (pendingRes.status === "fulfilled") setPending(pendingRes.value);
        if (activityRes.status === "fulfilled") setActivity(activityRes.value.items);
        if (tokensRes.status === "fulfilled") setTokens(tokensRes.value.total ?? null);
        if (convTokensRes.status === "fulfilled") setConvTokens(convTokensRes.value);
        setFeedState(results.some((r) => r.status === "fulfilled") ? "live" : "stale");
        api
          .stats()
          .then((s) => {
            if (alive && s) setStats(s);
          })
          .catch(() => {
            // stats is supplementary; never block the primary dashboard feed on it.
          });
      } finally {
        loading = false;
      }
    };
    void load();
    const timer = setInterval(load, 5000);
    return () => {
      alive = false;
      clearInterval(timer);
    };
  }, []);

  // slow poll: traffic, assets, system-static (every 15s)
  React.useEffect(() => {
    let alive = true;
    let loading = false;
    const load = async () => {
      if (loading) return;
      loading = true;
      try {
        const [trafRes, countsRes, agentRes, mcpRes, skillRes, toolRes, profileRes, usageRes] =
          await Promise.allSettled([
            api.traffic(0, 50),
            api.assetCounts(),
            api.agents(),
            api.mcpServers(),
            api.skills(),
            api.tools(),
            api.llmProfiles(),
            api.usageStats(365),
          ]);
        if (!alive) return;
        if (trafRes.status === "fulfilled") setTraffic(trafRes.value.exchanges ?? []);
        if (countsRes.status === "fulfilled") setAssetCounts(countsRes.value ?? {});
        if (agentRes.status === "fulfilled") setAgents(agentRes.value);
        if (mcpRes.status === "fulfilled") setMcpServers(mcpRes.value);
        if (skillRes.status === "fulfilled") setSkills(skillRes.value);
        if (toolRes.status === "fulfilled") setTools(toolRes.value);
        if (profileRes.status === "fulfilled") setLLMProfiles(profileRes.value);
        if (usageRes.status === "fulfilled") setUsageStats(usageRes.value);
      } finally {
        loading = false;
      }
    };
    void load();
    const t = setInterval(load, 15000);
    return () => {
      alive = false;
      clearInterval(t);
    };
  }, []);

  // ── derived ───────────────────────────────────────────────────────────────

  const tasksByStatus = React.useMemo(() => {
    const m: Record<string, number> = {};
    for (const t of tasks) m[t.status] = (m[t.status] ?? 0) + 1;
    return m;
  }, [tasks]);

  const findingsBySev = React.useMemo(() => {
    const m = { critical: 0, high: 0, medium: 0, low: 0 };
    for (const f of findings) {
      if (f.severity in m) m[f.severity as keyof typeof m]++;
    }
    return m;
  }, [findings]);

  // "Confirmed findings" must count triage-confirmed findings, not every row in the
  // list; the old count read findings.length (pending/quarantined included).
  const confirmedFindings = React.useMemo(
    () => findings.filter((f) => f.status === "confirmed"),
    [findings],
  );
  const confirmedBySev = React.useMemo(() => {
    const out: { critical: number; high: number; medium: number; low: number } = { critical: 0, high: 0, medium: 0, low: 0 };
    for (const f of confirmedFindings) out[f.severity] += 1;
    return out;
  }, [confirmedFindings]);

  const sortedTasks = React.useMemo(
    () =>
      [...tasks]
        .sort((a, b) => (b.last_activity_unix ?? b.created_unix ?? 0) - (a.last_activity_unix ?? a.created_unix ?? 0))
        .slice(0, 5),
    [tasks],
  );

  const recentFindings = React.useMemo(
    () => [...findings].sort((a, b) => Date.parse(b.ts) - Date.parse(a.ts)).slice(0, 8),
    [findings],
  );

  const recentActivity = React.useMemo(
    () =>
      [...activity]
        .filter((a) => a.kind !== "usage")
        .sort((a, b) => b.seq - a.seq)
        .slice(0, 10),
    [activity],
  );

  // 30 two-minute buckets over the last hour: the activity sparkline answers
  // "is the system working right now", not "how many events exist".
  const activitySignal = React.useMemo(() => {
    const buckets = Array.from({ length: 30 }, () => 0);
    const horizon = 60 * 60 * 1000;
    const now = Date.now();
    for (const item of activity) {
      if (item.kind === "usage") continue;
      const ts = Date.parse(item.ts);
      if (!Number.isFinite(ts)) continue;
      const age = now - ts;
      if (age < 0 || age > horizon) continue;
      const index = 29 - Math.floor(age / (2 * 60 * 1000));
      if (index >= 0 && index < 30) buckets[index] += 1;
    }
    return buckets;
  }, [activity]);

  const activityLastHour = React.useMemo(() => activitySignal.reduce((sum, n) => sum + n, 0), [activitySignal]);

  // "live" means an event landed in the last two minutes, not merely that the
  // page is open.
  const lastActivityTs = recentActivity[0] ? Date.parse(recentActivity[0].ts) : 0;
  const activityLive = Number.isFinite(lastActivityTs) && lastActivityTs > 0 && Date.now() - lastActivityTs < 120_000;

  const goalProgress = React.useMemo(() => {
    let met = 0;
    let total = 0;
    for (const task of tasks) {
      if (!task.goals_total) continue;
      total += task.goals_total;
      met += task.goals_met ?? 0;
    }
    return { met, total, pct: total > 0 ? Math.round((met / total) * 100) : 0 };
  }, [tasks]);

  const totalAssets = React.useMemo(() => Object.values(assetCounts).reduce((a, b) => a + b, 0), [assetCounts]);

  // asset type breakdown
  const assetByType = React.useMemo(() => {
    return Object.entries(assetCounts)
      .filter(([, n]) => n > 0)
      .sort(([, a], [, b]) => b - a)
      .slice(0, 8);
  }, [assetCounts]);

  const assetMax = assetByType[0]?.[1] ?? 1;

  // traffic status code breakdown
  const trafficByCodes = React.useMemo(() => {
    const m: Record<number, number> = {};
    for (const e of traffic) {
      const bucket = Math.floor(e.status / 100) * 100;
      m[bucket] = (m[bucket] ?? 0) + 1;
    }
    return Object.entries(m)
      .sort(([a], [b]) => Number(a) - Number(b))
      .map(([code, n]) => ({ code: Number(code), n }));
  }, [traffic]);

  const trafficMax = Math.max(...trafficByCodes.map((x) => x.n), 1);
  const recentTraffic = [...traffic].sort((a, b) => Date.parse(b.ts) - Date.parse(a.ts)).slice(0, 5);

  // system
  const activeProfile = llmProfiles.find((p) => p.is_default);
  const pendingCount = pending.length;

  // ── token stats per LLM profile ──────────────────────────────────────────
  // tasks whose llm_profile_id is null/undefined used the active default profile
  const defaultProfileId = activeProfile ? Number(activeProfile.id) : null;

  // Data source toggle: old = activity (task.tokens + conversations), new = llm_usage ledger.
  const [tokenVersion, setTokenVersion] = React.useState<"old" | "new">("old");
  // selected profile tab: "all" = everything; number = specific profile id
  const [tokenTab, setTokenTab] = React.useState<number | null | "all">("all");
  // day range for the daily bar chart
  const [tokenDays, setTokenDays] = React.useState<7 | 30 | 90 | 180 | 365>(30);

  // profile name -> id, to map llm_usage profile_name onto the existing profile tabs.
  const profileIdByName = React.useMemo(() => {
    const m = new Map<string, number>();
    for (const p of llmProfiles) m.set(p.name, Number(p.id));
    return m;
  }, [llmProfiles]);

  type Bucket = { input: number; output: number; cacheRead: number; cacheWrite: number; taskCount: number };

  // Old source: bucket by profile (task.tokens plus conversation usage from activity).
  const tokenByProfileOld = React.useMemo<Map<number | null, Bucket>>(() => {
    const m = new Map<number | null, Bucket>();
    const fold = (key: number | null, inp: number, out: number, cr: number, cw: number, addTask: boolean) => {
      const prev = m.get(key) ?? { input: 0, output: 0, cacheRead: 0, cacheWrite: 0, taskCount: 0 };
      m.set(key, {
        input: prev.input + inp,
        output: prev.output + out,
        cacheRead: prev.cacheRead + cr,
        cacheWrite: prev.cacheWrite + cw,
        taskCount: prev.taskCount + (addTask ? 1 : 0),
      });
    };
    for (const t of tasks) {
      fold(
        t.llm_profile_id ?? defaultProfileId,
        t.tokens?.input_tokens ?? 0,
        t.tokens?.output_tokens ?? 0,
        t.tokens?.cache_read_tokens ?? 0,
        t.tokens?.cache_write_tokens ?? 0,
        true,
      );
    }
    for (const c of convTokens) {
      fold(
        c.llm_profile_id ?? defaultProfileId,
        c.input_tokens,
        c.output_tokens,
        c.cache_read_tokens,
        c.cache_write_tokens,
        false,
      );
    }
    return m;
  }, [tasks, convTokens, defaultProfileId]);

  // New source: bucket by profile (global llm_usage aggregation, exact per call).
  const tokenByProfileNew = React.useMemo<Map<number | null, Bucket>>(() => {
    const m = new Map<number | null, Bucket>();
    for (const p of usageStats?.by_profile ?? []) {
      // No matching profile (renamed, deleted, empty name): fall into the default bucket,
      // still counted under "all".
      const key = profileIdByName.get(p.profile_name) ?? defaultProfileId;
      const prev = m.get(key) ?? { input: 0, output: 0, cacheRead: 0, cacheWrite: 0, taskCount: 0 };
      m.set(key, {
        input: prev.input + p.input_tokens,
        output: prev.output + p.output_tokens,
        cacheRead: prev.cacheRead + p.cache_read_tokens,
        cacheWrite: prev.cacheWrite + p.cache_write_tokens,
        taskCount: prev.taskCount + p.tasks,
      });
    }
    return m;
  }, [usageStats, profileIdByName, defaultProfileId]);

  const tokenByProfile = tokenVersion === "new" ? tokenByProfileNew : tokenByProfileOld;

  // Cost for the same window, from the provider-reported or rate-estimated charge. A call whose
  // price is unknown is excluded from the sum and counted separately, so the figure is never
  // silently short.
  const costHint = React.useMemo(() => {
    const c = usageStats?.cost;
    if (!c || (c.priced_calls === 0 && c.unpriced_calls === 0)) return "";
    const money = `$${c.cost_usd.toFixed(c.cost_usd >= 1 ? 2 : 4)}`;
    // The money figure covers priced calls only; say so rather than implying it is the total.
    return c.unpriced_calls > 0 ? `${money} priced · ${fmtTokens(c.unpriced_calls)} unpriced` : money;
  }, [usageStats]);

  const displayedTokens = React.useMemo(() => {
    if (tokenTab === "all") {
      let input = 0,
        output = 0,
        cacheRead = 0,
        cacheWrite = 0,
        taskCount = 0;
      for (const v of tokenByProfile.values()) {
        input += v.input;
        output += v.output;
        cacheRead += v.cacheRead;
        cacheWrite += v.cacheWrite;
        taskCount += v.taskCount;
      }
      return { input, output, cacheRead, cacheWrite, taskCount };
    }
    const v = tokenByProfile.get(tokenTab as number | null);
    return v
      ? { input: v.input, output: v.output, cacheRead: v.cacheRead, cacheWrite: v.cacheWrite, taskCount: v.taskCount }
      : { input: 0, output: 0, cacheRead: 0, cacheWrite: 0, taskCount: 0 };
  }, [tokenTab, tokenByProfile]);

  // Input already includes cache reads, so the hit rate is cache over total input.
  const cacheHitPct =
    displayedTokens.input > 0 ? Math.round((displayedTokens.cacheRead / displayedTokens.input) * 100) : 0;

  // Old source, daily: bucket task/conversation totals by creation date (approximate, not true
  // per-day consumption).
  const dailyTokenDataOld = React.useMemo(() => {
    const now = new Date();
    now.setDate(now.getDate() - tokenDays);
    const cutoff = now.toISOString().slice(0, 10);
    const m = new Map<string, { input: number; output: number; cacheRead: number }>();
    const fold = (date: string, inp: number, out: number, cr: number) => {
      if (date < cutoff) return;
      const prev = m.get(date) ?? { input: 0, output: 0, cacheRead: 0 };
      m.set(date, { input: prev.input + inp, output: prev.output + out, cacheRead: prev.cacheRead + cr });
    };
    for (const t of tasks) {
      if (tokenTab !== "all" && (t.llm_profile_id ?? defaultProfileId) !== tokenTab) continue;
      fold(
        t.created_at.slice(0, 10),
        t.tokens?.input_tokens ?? 0,
        t.tokens?.output_tokens ?? 0,
        t.tokens?.cache_read_tokens ?? 0,
      );
    }
    for (const c of convTokens) {
      if (tokenTab !== "all" && (c.llm_profile_id ?? defaultProfileId) !== tokenTab) continue;
      fold(c.created_at.slice(0, 10), c.input_tokens, c.output_tokens, c.cache_read_tokens);
    }
    return [...m.entries()].sort(([a], [b]) => a.localeCompare(b)).map(([date, v]) => ({ date: date.slice(5), ...v }));
  }, [tasks, convTokens, tokenDays, tokenTab, defaultProfileId]);

  // New source, daily: real per-day usage from llm_usage (ts is the actual call time).
  const dailyTokenDataNew = React.useMemo(() => {
    const now = new Date();
    now.setDate(now.getDate() - tokenDays);
    const cutoff = now.toISOString().slice(0, 10);
    const m = new Map<string, { input: number; output: number; cacheRead: number }>();
    for (const d of usageStats?.daily ?? []) {
      if (d.date < cutoff) continue;
      if (tokenTab !== "all" && (profileIdByName.get(d.profile_name) ?? defaultProfileId) !== tokenTab) continue;
      const prev = m.get(d.date) ?? { input: 0, output: 0, cacheRead: 0 };
      m.set(d.date, {
        input: prev.input + d.input_tokens,
        output: prev.output + d.output_tokens,
        cacheRead: prev.cacheRead + d.cache_read_tokens,
      });
    }
    return [...m.entries()].sort(([a], [b]) => a.localeCompare(b)).map(([date, v]) => ({ date: date.slice(5), ...v }));
  }, [usageStats, tokenDays, tokenTab, profileIdByName, defaultProfileId]);

  const dailyTokenData = tokenVersion === "new" ? dailyTokenDataNew : dailyTokenDataOld;

  // activity kind label
  function kindLabel(a: Activity): string {
    if (a.kind === "tool_use") return a.tool ?? "tool_use";
    if (a.kind === "tool_result") return "tool_result";
    return a.kind;
  }

  function workerBg(w: string): string {
    if (w === "planner") return "border-[var(--signal-line)] bg-[var(--signal-soft)] text-signal";
    if (w === "mainagent") return "border-cyan-400/20 bg-cyan-400/10 text-ion";
    return "border-border bg-muted text-muted-foreground";
  }

  // ── render ────────────────────────────────────────────────────────────────

  return (
    <div className="flex flex-1 flex-col gap-4 pb-6">
      {/* ── Hero: live picture + one signal ── */}
      <Reveal as="section" className="hero-atmosphere hero-shear rounded-2xl border px-5 py-5 md:px-7 md:py-6">
        <div className="aurora-blob aurora-blob-a" aria-hidden="true" />
        <div className="aurora-blob aurora-blob-b" aria-hidden="true" />
        <div className="aurora-blob aurora-blob-c" aria-hidden="true" />
        <div className="synth-grid absolute inset-x-0 bottom-0 h-24 opacity-70" aria-hidden="true" />
        <div className="hero-scan" aria-hidden="true" />
        <div className="grid gap-5 lg:grid-cols-[minmax(0,1fr)_auto_minmax(280px,330px)] lg:items-center">
          <div className="min-w-0">
            <div className="flex flex-wrap items-center gap-2.5">
              <span className="eyebrow eyebrow-plain">
                <LiveDot tone="ion" />
                Command center
              </span>
              <span className="font-mono text-[9px] uppercase tracking-[0.14em] text-muted-foreground">
                {feedState === "loading"
                  ? "syncing telemetry"
                  : feedState === "stale"
                    ? "feed stale · retrying"
                    : "polling 5s"}
              </span>
            </div>
            <h1 className="mt-3 text-[30px] font-semibold leading-[1.02] tracking-[-0.03em] md:text-[36px]">
              <AnimatedWords text="Operations" gradient />
              <span className="text-foreground">
                {" "}
                <AnimatedWords text="overview" delay={120} />
              </span>
            </h1>
            <p className="mt-2.5 max-w-xl text-[13px] leading-relaxed text-muted-foreground">
              Every running hunt, verified finding and captured request on this instance. Data refreshes every five
              seconds.
            </p>
            <div className="mt-4 flex flex-wrap gap-1.5">
              <StatusChip
                tone={(tasksByStatus.running ?? 0) > 0 ? "ion" : "muted"}
                live={(tasksByStatus.running ?? 0) > 0}
              >
                {tasksByStatus.running ?? 0} running
              </StatusChip>
              {(tasksByStatus.paused ?? 0) > 0 && <StatusChip tone="amber">{tasksByStatus.paused} paused</StatusChip>}
              <StatusChip tone={settings?.traffic_capture ? "ion" : "muted"} live={Boolean(settings?.traffic_capture)}>
                capture {settings?.traffic_capture ? "on" : "off"}
              </StatusChip>
              {pendingCount > 0 ? (
                <StatusChip tone="amber" live>
                  {pendingCount} approval{pendingCount === 1 ? "" : "s"}
                </StatusChip>
              ) : (
                <StatusChip tone="muted">no approvals waiting</StatusChip>
              )}
              {feedState === "stale" && (
                <StatusChip tone="amber" live>
                  feed stale
                </StatusChip>
              )}
            </div>
          </div>

          <HuntRadarVisual
            runningTasks={tasksByStatus.running ?? 0}
            criticalFindings={confirmedBySev.critical}
            highFindings={confirmedBySev.high}
            totalFindings={confirmedFindings.length}
            captureOn={Boolean(settings?.traffic_capture)}
            className="hidden sm:flex"
          />

          <div className="rounded-xl border border-border/80 bg-background/25 p-4">
            <div className="flex items-start justify-between gap-4">
              <div>
                <div className="font-mono text-[9px] uppercase tracking-[0.14em] text-muted-foreground">
                  Activity signal / 60 min
                </div>
                <div className="mt-1.5 flex items-baseline gap-1.5">
                  <CountUp
                    value={activityLastHour}
                    className="text-[28px] font-semibold leading-none tracking-[-0.02em]"
                  />
                  <span className="text-[10px] text-muted-foreground">events</span>
                </div>
              </div>
              <RadialGauge value={goalProgress.pct} size={74} label={`Goal coverage ${goalProgress.pct} percent`}>
                <span className="text-[15px] font-semibold tabular-nums">{goalProgress.pct}%</span>
                <span className="mt-0.5 font-mono text-[7px] uppercase tracking-[0.1em] text-muted-foreground">
                  coverage
                </span>
              </RadialGauge>
            </div>
            <div className="mt-2">
              {activityLastHour > 0 ? (
                <Sparkline
                  values={activitySignal}
                  width={300}
                  height={54}
                  formatBucket={(idx, val, total) => {
                    const minsAgo = (total - 1 - idx) * 2;
                    return `${minsAgo === 0 ? "now" : `-${minsAgo}m`} · ${val} ${val === 1 ? "event" : "events"}`;
                  }}
                />
              ) : (
                <div className="flex h-[54px] flex-col items-center justify-center gap-0.5 rounded-md border border-dashed border-border/70 bg-muted/10 text-center">
                  <span className="text-[10px] text-muted-foreground">No events in the last hour.</span>
                  <span className="text-[9px] text-muted-foreground">Start a task to see the signal.</span>
                </div>
              )}
            </div>
            <div className="mt-1 flex items-center justify-between font-mono text-[8px] uppercase tracking-[0.12em] text-muted-foreground">
              <span>-60m</span>
              <span>2 min buckets</span>
              <span>now</span>
            </div>
            <p className="sr-only">
              Goal coverage: {goalProgress.met} of {goalProgress.total} goals met.
            </p>
          </div>
        </div>

        <div className="relative mt-5 flex items-center gap-3 border-t border-border/60 pt-3">
          <span className="eyebrow eyebrow-plain shrink-0">
            <LiveDot tone={activityLive ? "ion" : "muted"} />
            Live feed
          </span>
          {recentActivity.length > 0 ? (
            <div className="ticker-viewport min-w-0 flex-1">
              <div className="ticker-track items-center">
                <div className="flex shrink-0 items-center">
                  {recentActivity.map((item) => (
                    <span
                      key={`feed-${item.seq}`}
                      className="flex shrink-0 items-center gap-2 pr-8 font-mono text-[10px]"
                    >
                      <span className="text-ion">{item.worker}</span>
                      <span className="text-foreground/85">{kindLabel(item)}</span>
                      <span className="max-w-[26rem] truncate text-muted-foreground">{item.summary}</span>
                      <span className="text-muted-foreground/80">{fmtRel(item.ts)}</span>
                      <span className="text-border" aria-hidden="true">
                        /
                      </span>
                    </span>
                  ))}
                </div>
                <div className="flex shrink-0 items-center" aria-hidden="true">
                  {recentActivity.map((item) => (
                    <span
                      key={`feed-clone-${item.seq}`}
                      className="flex shrink-0 items-center gap-2 pr-8 font-mono text-[10px]"
                    >
                      <span className="text-ion">{item.worker}</span>
                      <span className="text-foreground/85">{kindLabel(item)}</span>
                      <span className="max-w-[26rem] truncate text-muted-foreground">{item.summary}</span>
                      <span className="text-muted-foreground/80">{fmtRel(item.ts)}</span>
                      <span className="text-border" aria-hidden="true">
                        /
                      </span>
                    </span>
                  ))}
                </div>
              </div>
            </div>
          ) : (
            <span className="text-[10px] text-muted-foreground">No events in the last hour.</span>
          )}
          <Link
            href="/function/tasks"
            className="flex shrink-0 items-center gap-0.5 text-[10px] text-muted-foreground transition-colors hover:text-foreground"
          >
            Activity <ArrowUpRightIcon className="size-3" />
          </Link>
        </div>
      </Reveal>

      {/* ── Row 1: five real metrics ── */}
      <Reveal delay={70} className="grid grid-cols-2 gap-3 sm:grid-cols-3 xl:grid-cols-5">
        <StatCard
          label="Active tasks"
          value={tasksByStatus.running ?? 0}
          icon={TasksCardIcon}
          tone="ion"
          href="/function/tasks"
          hint={`${tasks.length} total · ${tasksByStatus.paused ?? 0} paused · ${tasksByStatus.done ?? 0} done`}
        >
          <div className="mt-auto flex h-1 gap-0.5 overflow-hidden rounded-full bg-muted">
            <span
              className="bar-fill-x h-full rounded-full bg-cyan-400"
              style={
                {
                  "--bar-w": `${tasks.length ? ((tasksByStatus.running ?? 0) / tasks.length) * 100 : 0}%`,
                } as React.CSSProperties
              }
            />
            <span
              className="bar-fill-x h-full rounded-full bg-amber-400/70"
              style={
                {
                  "--bar-w": `${tasks.length ? ((tasksByStatus.paused ?? 0) / tasks.length) * 100 : 0}%`,
                  "--bar-delay": "80ms",
                } as React.CSSProperties
              }
            />
            <span
              className="bar-fill-x h-full rounded-full bg-muted-foreground/30"
              style={
                {
                  "--bar-w": `${tasks.length ? ((tasksByStatus.done ?? 0) / tasks.length) * 100 : 0}%`,
                  "--bar-delay": "160ms",
                } as React.CSSProperties
              }
            />
          </div>
        </StatCard>

        <StatCard
          label="Confirmed findings"
          value={confirmedFindings.length}
          icon={FindingsCardIcon}
          tone="rose"
          href="/function/findings"
          hint={`${findings.length} total · ${confirmedBySev.critical} critical · ${confirmedBySev.high} high · ${confirmedBySev.medium} medium`}
        >
          <div className="mt-auto flex h-1 gap-0.5 overflow-hidden rounded-full bg-muted">
            {(
              [
                { key: "critical", n: confirmedBySev.critical, cls: "bg-rose-500" },
                { key: "high", n: confirmedBySev.high, cls: "bg-orange-400" },
                { key: "medium", n: confirmedBySev.medium, cls: "bg-amber-400" },
                { key: "low", n: confirmedBySev.low, cls: "bg-slate-400" },
              ] as const
            ).map(({ key, n, cls }, index) => (
              <span
                key={key}
                className={cn("bar-fill-x h-full", cls)}
                style={
                  {
                    "--bar-w": `${confirmedFindings.length ? (n / confirmedFindings.length) * 100 : 0}%`,
                    "--bar-delay": `${index * 60}ms`,
                  } as React.CSSProperties
                }
              />
            ))}
          </div>
        </StatCard>

        <StatCard
          label="Asset nodes"
          value={totalAssets}
          icon={AssetsCardIcon}
          tone="signal"
          href="/function/assets"
          hint={`${assetByType.length} types · shared across tasks`}
        >
          <div className="mt-auto flex h-1 gap-0.5 overflow-hidden rounded-full bg-muted">
            {assetByType.slice(0, 4).map(([type, n], index) => (
              <span
                key={type}
                className={cn("bar-fill-x h-full", ASSET_COLORS[type] ?? "bg-slate-400")}
                style={
                  {
                    "--bar-w": `${totalAssets ? (n / totalAssets) * 100 : 0}%`,
                    "--bar-delay": `${index * 60}ms`,
                  } as React.CSSProperties
                }
              />
            ))}
          </div>
        </StatCard>

        <StatCard
          label="Traffic"
          value={traffic.length}
          icon={TrafficCardIcon}
          tone={settings?.traffic_capture ? "ion" : "muted"}
          href="/function/traffic"
          hint={settings?.traffic_capture ? "Capture recording" : "Capture off"}
        >
          <div className="mt-auto flex h-1 gap-0.5 overflow-hidden rounded-full bg-muted">
            {trafficByCodes.map(({ code, n }, index) => (
              <span
                key={code}
                className={cn("bar-fill-x h-full", statusBg(code))}
                style={
                  {
                    "--bar-w": `${traffic.length ? (n / traffic.length) * 100 : 0}%`,
                    "--bar-delay": `${index * 60}ms`,
                  } as React.CSSProperties
                }
              />
            ))}
          </div>
        </StatCard>

        <StatCard
          label="Spend · 30d"
          value={usageStats?.cost?.cost_usd ?? 0}
          format={(v: number) => `$${v.toFixed(v >= 1 ? 2 : 4)}`}
          icon={CircleDollarSignIcon}
          tone="signal"
          href="/function/llm-records"
          hint={
            usageStats?.cost
              ? `${usageStats.cost.unpriced_calls > 0 ? `${fmtTokens(usageStats.cost.unpriced_calls)} calls unpriced` : "every call priced"}`
              : "no priced calls yet"
          }
        />

        <StatCard
          label="Token usage"
          value={displayedTokens.input + displayedTokens.output}
          format={fmtTokens}
          icon={ZapIcon}
          tone="signal"
          href="/system/llm"
          emphasis
          className="col-span-2 sm:col-span-1"
          hint={`in ${fmtTokens(displayedTokens.input)} · out ${fmtTokens(displayedTokens.output)}${
            costHint ? ` · ${costHint}` : ""
          }`}
        >
          <div className="mt-auto">
            <div className="mb-1 flex items-center justify-between font-mono text-[8px] uppercase tracking-[0.1em] text-muted-foreground">
              <span>cache hit</span>
              <span className="text-foreground/80">{cacheHitPct}%</span>
            </div>
            <div className="h-1 overflow-hidden rounded-full bg-muted">
              <span
                className="bar-fill-x block h-full rounded-full bg-[var(--chart-cache)]"
                style={{ "--bar-w": `${cacheHitPct}%` } as React.CSSProperties}
              />
            </div>
          </div>
        </StatCard>
      </Reveal>

      {/* ── Row 2: LLM token usage ── */}
      <Reveal delay={130}>
        <Card className="p-4 md:p-5">
          <div className="mb-5 flex flex-wrap items-center justify-between gap-3">
            <div className="flex flex-wrap items-center gap-2.5">
              <span className="flex size-6 items-center justify-center rounded-md bg-[var(--signal-soft)] text-signal">
                <ZapIcon className="size-3.5" />
              </span>
              <span className="text-[13px] font-semibold tracking-tight">LLM token usage</span>
              {/* old = activity stats (historical, approximate); new = llm_usage ledger (exact) */}
              <div className="flex gap-0.5 rounded-md border bg-muted/30 p-0.5">
                {(
                  [
                    { v: "old", label: "activity" },
                    { v: "new", label: "ledger" },
                  ] as const
                ).map(({ v, label }) => (
                  <button
                    type="button"
                    key={v}
                    onClick={() => setTokenVersion(v)}
                    title={
                      v === "new"
                        ? "Ledger: exact per call from llm_usage, includes interrupted runs; covers only time since it was enabled"
                        : "Activity: historical task totals; interrupted runs are missed and it cannot break down by model"
                    }
                    className={cn(
                      "rounded px-2 py-0.5 font-mono text-[9px] uppercase tracking-[0.08em] transition-colors",
                      tokenVersion === v
                        ? "bg-background text-foreground shadow-sm"
                        : "text-muted-foreground hover:text-foreground",
                    )}
                  >
                    {label}
                  </button>
                ))}
              </div>
            </div>

            <div className="flex flex-wrap items-center gap-1">
              <button
                type="button"
                onClick={() => setTokenTab("all")}
                className={cn(
                  "rounded-md px-2.5 py-1 text-[10px] font-medium transition-colors",
                  tokenTab === "all"
                    ? "bg-foreground text-background"
                    : "bg-muted/40 text-muted-foreground hover:text-foreground",
                )}
              >
                All profiles
              </button>
              {llmProfiles.map((p) => {
                const key = Number(p.id);
                const hasData = tokenByProfile.has(key) || (p.is_default && tokenByProfile.has(defaultProfileId));
                const resolvedKey = tokenByProfile.has(key) ? key : p.is_default ? defaultProfileId : key;
                return (
                  <button
                    type="button"
                    key={p.id}
                    onClick={() => setTokenTab(resolvedKey)}
                    className={cn(
                      "flex items-center gap-1 rounded-md px-2.5 py-1 text-[10px] font-medium transition-colors",
                      tokenTab === resolvedKey
                        ? "bg-foreground text-background"
                        : "bg-muted/40 text-muted-foreground hover:text-foreground",
                      !hasData && "opacity-40",
                    )}
                  >
                    {p.name}
                    {p.is_default && (
                      <span
                        className={cn(
                          "rounded px-1 py-0 text-[8px]",
                          tokenTab === resolvedKey
                            ? "bg-background/20 text-background"
                            : "bg-[var(--signal-soft)] text-signal",
                        )}
                      >
                        default
                      </span>
                    )}
                  </button>
                );
              })}
            </div>
          </div>

          <div className="grid grid-cols-1 gap-6 lg:grid-cols-[240px_1fr]">
            <div className="flex flex-col gap-5">
              <div>
                <div className="font-mono text-[9px] uppercase tracking-[0.12em] text-muted-foreground">
                  Total in + out
                </div>
                <div className="mt-1 flex items-baseline gap-2">
                  <CountUp
                    value={displayedTokens.input + displayedTokens.output}
                    format={fmtTokens}
                    className="text-[34px] font-semibold leading-none tracking-[-0.03em]"
                  />
                </div>
                <div className="mt-1 font-mono text-[10px] text-muted-foreground">
                  {displayedTokens.taskCount} tasks contributing
                </div>
              </div>

              <div className="space-y-3">
                {(() => {
                  const total = displayedTokens.input + displayedTokens.output;
                  return [
                    {
                      label: "Input uncached",
                      value: displayedTokens.input - displayedTokens.cacheRead,
                      barColor: "var(--chart-input)",
                      text: "text-[var(--chart-input)]",
                    },
                    {
                      label: "Cache hit",
                      value: displayedTokens.cacheRead,
                      barColor: "var(--chart-cache)",
                      text: "text-[var(--chart-cache)]",
                    },
                    {
                      label: "Output",
                      value: displayedTokens.output,
                      barColor: "var(--chart-output)",
                      text: "text-[var(--chart-output)]",
                    },
                  ].map(({ label, value, barColor, text }, index) => {
                    const pct = total > 0 ? (value / total) * 100 : 0;
                    return (
                      <div key={label}>
                        <div className="mb-1.5 flex items-center justify-between text-[10px]">
                          <span className="text-muted-foreground">{label}</span>
                          <span className={cn("font-mono font-semibold tabular-nums", text)}>{fmtTokens(value)}</span>
                        </div>
                        <div className="h-1.5 overflow-hidden rounded-full bg-muted">
                          <div
                            className="bar-fill-x h-full rounded-full"
                            style={
                              {
                                "--bar-w": `${pct}%`,
                                "--bar-delay": `${index * 80}ms`,
                                background: barColor,
                              } as React.CSSProperties
                            }
                          />
                        </div>
                      </div>
                    );
                  });
                })()}
              </div>

              <div className="flex items-center gap-3 rounded-lg border bg-muted/20 px-3 py-2.5">
                <RadialGauge
                  value={cacheHitPct}
                  size={44}
                  strokeWidth={4}
                  color="var(--chart-cache)"
                  label={`Cache hit rate ${cacheHitPct} percent`}
                >
                  <span className="font-mono text-[10px] font-semibold tabular-nums">{cacheHitPct}%</span>
                </RadialGauge>
                <div className="min-w-0">
                  <div className="text-[10px] font-medium">Cache hit rate</div>
                  <div className="text-[9px] leading-snug text-muted-foreground">
                    {fmtTokens(displayedTokens.cacheRead)} reused of {fmtTokens(displayedTokens.input)} input
                  </div>
                </div>
              </div>
            </div>

            <div className="flex min-h-0 flex-col">
              <div className="mb-2 flex flex-wrap items-center justify-between gap-2">
                <div className="flex gap-3 text-[9px] text-muted-foreground">
                  {(["input", "output", "cacheRead"] as const).map((k) => (
                    <span key={k} className="flex items-center gap-1">
                      <span
                        className="inline-block size-2 rounded-[2px]"
                        style={{ background: dailyTrendConfig[k].color }}
                      />
                      {dailyTrendConfig[k].label}
                    </span>
                  ))}
                </div>
                <div className="flex gap-0.5 rounded-md border bg-muted/30 p-0.5">
                  {(
                    [
                      { days: 7, label: "7d" },
                      { days: 30, label: "30d" },
                      { days: 90, label: "3m" },
                      { days: 180, label: "6m" },
                      { days: 365, label: "1y" },
                    ] as const
                  ).map(({ days, label }) => (
                    <button
                      type="button"
                      key={days}
                      onClick={() => setTokenDays(days)}
                      className={cn(
                        "rounded px-2.5 py-0.5 font-mono text-[9px] transition-colors",
                        tokenDays === days
                          ? "bg-background text-foreground shadow-sm"
                          : "text-muted-foreground hover:text-foreground",
                      )}
                    >
                      {label}
                    </button>
                  ))}
                </div>
              </div>

              {dailyTokenData.length === 0 ? (
                <div
                  className="flex flex-1 flex-col items-center justify-center gap-1 rounded-lg border bg-muted/10 text-[11px] text-muted-foreground"
                  style={{ minHeight: 200 }}
                >
                  <span>No usage recorded in this window.</span>
                  <span className="text-[10px] text-muted-foreground">Pick a wider range above.</span>
                </div>
              ) : (
                <div className="rounded-lg border border-border/60 bg-muted/10 p-2">
                  <ChartContainer config={dailyTrendConfig} className="h-[200px] w-full">
                    <BarChart data={dailyTokenData} margin={{ top: 4, right: 4, bottom: 0, left: 0 }} maxBarSize={40}>
                      <CartesianGrid vertical={false} stroke="var(--border)" />
                      <XAxis
                        dataKey="date"
                        tickLine={false}
                        axisLine={false}
                        tick={{ fontSize: 10 }}
                        tickMargin={6}
                        interval="preserveStartEnd"
                      />
                      <YAxis
                        tickFormatter={(v) => fmtTokens(Number(v))}
                        tickLine={false}
                        axisLine={false}
                        tick={{ fontSize: 10 }}
                        width={44}
                      />
                      <ChartTooltip
                        cursor={false}
                        content={
                          <ChartTooltipContent
                            indicator="line"
                            formatter={(value, name) => (
                              <div className="flex w-full items-center justify-between gap-4">
                                <span>
                                  {(dailyTrendConfig as Record<string, { label: string }>)[String(name)]?.label ??
                                    String(name)}
                                </span>
                                <span className="font-mono font-semibold tabular-nums">{fmtTokens(Number(value))}</span>
                              </div>
                            )}
                          />
                        }
                      />
                      <defs>
                        <linearGradient id="dashBarInput" x1="0" y1="0" x2="0" y2="1">
                          <stop offset="0%" stopColor="#a855f7" />
                          <stop offset="100%" stopColor="#7c3aed" stopOpacity={0.55} />
                        </linearGradient>
                        <linearGradient id="dashBarOutput" x1="0" y1="0" x2="0" y2="1">
                          <stop offset="0%" stopColor="#ff4dff" />
                          <stop offset="100%" stopColor="#c026d3" stopOpacity={0.55} />
                        </linearGradient>
                        <linearGradient id="dashBarCache" x1="0" y1="0" x2="0" y2="1">
                          <stop offset="0%" stopColor="#22d3ee" />
                          <stop offset="100%" stopColor="#0891b2" stopOpacity={0.55} />
                        </linearGradient>
                      </defs>
                      <Bar dataKey="input" stackId="1" fill="url(#dashBarInput)" radius={[0, 0, 0, 0]} />
                      <Bar dataKey="output" stackId="1" fill="url(#dashBarOutput)" radius={[0, 0, 0, 0]} />
                      <Bar dataKey="cacheRead" stackId="1" fill="url(#dashBarCache)" radius={[4, 4, 0, 0]} />
                    </BarChart>
                  </ChartContainer>
                </div>
              )}
            </div>
          </div>
        </Card>
      </Reveal>

      {/* ── Row 3: activity | findings ── */}
      <Reveal delay={180} className="grid grid-cols-1 gap-3 lg:grid-cols-2">
        {/* Activity */}
        <Card className="p-4">
          <div className="mb-3 flex items-center justify-between gap-3">
            <div className="flex items-center gap-2">
              <span className="flex size-6 items-center justify-center rounded-md bg-muted text-muted-foreground">
                <ActivityIcon className="size-3.5" />
              </span>
              <span className="text-[12px] font-semibold tracking-tight">Activity</span>
              {activityLive && (
                <span className="inline-flex items-center gap-1 font-mono text-[8px] uppercase tracking-[0.1em] text-ion">
                  <LiveDot tone="ion" />
                  live
                </span>
              )}
            </div>
            <div className="flex items-center gap-2.5">
              <span className="font-mono text-[9px] uppercase tracking-[0.1em] text-muted-foreground">
                {activity.filter((a) => a.kind !== "usage").length} events
              </span>
              <Link
                href="/function/tasks"
                className="flex items-center gap-0.5 text-[10px] text-muted-foreground transition-colors hover:text-foreground"
              >
                Tasks <ArrowUpRightIcon className="size-3" />
              </Link>
            </div>
          </div>

          <div className="mb-3 flex flex-wrap gap-1.5">
            {(["tool_use", "tool_result", "text", "thinking", "result"] as const).map((kind) => {
              const count = activity.filter((a) => a.kind === kind).length;
              if (count === 0) return null;
              return (
                <span
                  key={kind}
                  className="rounded-[5px] border border-border/70 bg-muted/20 px-1.5 py-0.5 font-mono text-[8.5px] text-muted-foreground"
                >
                  {kind} <strong className="font-semibold text-foreground/75">{count}</strong>
                </span>
              );
            })}
          </div>

          <div className="divide-y divide-border/60">
            {recentActivity.length === 0 ? (
              <div className="flex flex-col items-center gap-1 py-8 text-center">
                <span className="text-[11px] text-muted-foreground">
                  {feedState === "loading" ? "Loading activity..." : "No activity recorded yet."}
                </span>
                <span className="text-[10px] text-muted-foreground">
                  {feedState === "loading"
                    ? "Pulling the latest telemetry."
                    : "Events appear here as soon as a task runs."}
                </span>
              </div>
            ) : (
              recentActivity.map((a) => (
                <div key={a.seq} className="group/event flex gap-2.5 py-2.5">
                  <span
                    className={cn(
                      "shrink-0 self-start rounded-[5px] border px-1.5 py-0.5 font-mono text-[9px]",
                      workerBg(a.worker),
                    )}
                  >
                    {a.worker}
                  </span>
                  <div className="min-w-0 flex-1">
                    <div className="truncate text-[11px] font-medium">{kindLabel(a)}</div>
                    <div className="mt-0.5 truncate font-mono text-[9.5px] text-muted-foreground">{a.summary}</div>
                  </div>
                  <div className="shrink-0 text-right">
                    <div className="font-mono text-[9px] tabular-nums text-muted-foreground">{fmtRel(a.ts)}</div>
                    <div className="mt-0.5 font-mono text-[8px] uppercase tracking-[0.08em] text-muted-foreground">
                      {a.kind}
                    </div>
                  </div>
                </div>
              ))
            )}
          </div>
        </Card>

        {/* Findings */}
        <Card className="p-4">
          <div className="mb-3 flex items-center justify-between gap-3">
            <div className="flex items-center gap-2">
              <span className="flex size-6 items-center justify-center rounded-md bg-rose-500/10 text-rose-700 dark:text-rose-400">
                <BugIcon className="size-3.5" />
              </span>
              <span className="text-[12px] font-semibold tracking-tight">Findings</span>
              <span className="font-mono text-[9px] uppercase tracking-[0.1em] text-muted-foreground">
                {findings.length} confirmed
              </span>
            </div>
            <Link
              href="/function/findings"
              className="flex items-center gap-0.5 text-[10px] text-muted-foreground transition-colors hover:text-foreground"
            >
              All findings <ArrowUpRightIcon className="size-3" />
            </Link>
          </div>

          <div className="divide-y divide-border/60">
            {recentFindings.length === 0 ? (
              <div className="flex flex-col items-center gap-1 py-8 text-center">
                <span className="text-[11px] text-muted-foreground">
                  {feedState === "loading" ? "Loading findings..." : "No findings confirmed yet."}
                </span>
                <span className="text-[10px] text-muted-foreground">
                  {feedState === "loading"
                    ? "Pulling the latest telemetry."
                    : "Findings appear after a task verifies one."}
                </span>
              </div>
            ) : (
              recentFindings.map((f) => (
                <div key={f.id} className="flex items-start gap-2.5 py-2.5">
                  <StatusBadge
                    domain="severity"
                    value={f.severity}
                    className="mt-0.5 shrink-0 px-1.5 py-0 text-[10px]"
                  />
                  <div className="min-w-0 flex-1">
                    <div className="flex flex-wrap items-center gap-1.5">
                      <span className="text-[11px] font-semibold">{f.vulnclass}</span>
                      {f.task_description && (
                        <span className="truncate text-[10px] text-muted-foreground">{f.task_description}</span>
                      )}
                    </div>
                    <div className="mt-0.5 line-clamp-2 text-[10px] leading-snug text-muted-foreground">
                      {f.summary}
                    </div>
                  </div>
                  <span className="shrink-0 font-mono text-[9px] tabular-nums text-muted-foreground">
                    {fmtRel(f.ts)}
                  </span>
                </div>
              ))
            )}
          </div>
        </Card>
      </Reveal>

      {/* ── Row 4: task table ── */}
      <Reveal delay={230}>
        <Card className="overflow-hidden p-0">
          <div className="flex flex-wrap items-center justify-between gap-2 border-b px-4 py-3">
            <div className="flex items-center gap-2">
              <span className="flex size-6 items-center justify-center rounded-md bg-muted text-muted-foreground">
                <ClockIcon className="size-3.5" />
              </span>
              <span className="text-[12px] font-semibold tracking-tight">Recent tasks</span>
              <span className="font-mono text-[9px] uppercase tracking-[0.1em] text-muted-foreground">
                {tasks.length} total
              </span>
            </div>
            <Link
              href="/function/tasks"
              className="flex items-center gap-0.5 text-[10px] text-muted-foreground transition-colors hover:text-foreground"
            >
              Open tasks <ArrowUpRightIcon className="size-3" />
            </Link>
          </div>
          <div className="w-full overflow-x-auto">
            <table className="w-full min-w-[720px] border-collapse text-xs">
              <thead>
                <tr className="border-b bg-muted/20">
                  {["Task", "Status", "Engine", "Goals", "In flight", "Last activity"].map((h) => (
                    <th
                      key={h}
                      className="px-4 py-2 text-left font-mono text-[9px] font-medium uppercase tracking-[0.12em] text-muted-foreground first:pl-4"
                    >
                      {h}
                    </th>
                  ))}
                </tr>
              </thead>
              <tbody>
                {sortedTasks.length === 0 ? (
                  <tr>
                    <td colSpan={6} className="px-4 py-10 text-center">
                      <div className="flex flex-col items-center gap-1">
                        <span className="text-[11px] text-muted-foreground">No tasks yet.</span>
                        <Link
                          href="/function/tasks"
                          className="text-[10px] text-signal underline-offset-4 hover:underline"
                        >
                          Create the first task
                        </Link>
                      </div>
                    </td>
                  </tr>
                ) : (
                  sortedTasks.map((t) => {
                    const goalsPct = t.goals_total ? Math.round(((t.goals_met ?? 0) / t.goals_total) * 100) : null;
                    return (
                      <tr
                        key={t.id}
                        className="border-b border-border/60 transition-colors last:border-0 hover:bg-muted/30 focus-within:bg-muted/30"
                      >
                        <td className="max-w-xs px-4 py-3">
                          <Link href={`/function/tasks/detail?id=${t.id}`} className="group/link flex flex-col">
                            <span className="truncate font-medium transition-colors group-hover/link:text-signal group-hover/link:underline group-hover/link:underline-offset-4">
                              {t.description}
                            </span>
                            <span className="mt-0.5 truncate font-mono text-[9.5px] text-muted-foreground">{t.id}</span>
                          </Link>
                        </td>
                        <td className="px-4 py-3">
                          <StatusBadge domain="task" value={t.status} dot className="px-1.5 py-0 text-[10px]" />
                        </td>
                        <td className="px-4 py-3">
                          <StatusBadge
                            domain="engine"
                            value={t.engine_mode ?? "idle"}
                            className="px-1.5 py-0 text-[10px]"
                          />
                        </td>
                        <td className="px-4 py-3">
                          {goalsPct !== null ? (
                            <div className="flex items-center gap-2">
                              <Progress
                                value={goalsPct}
                                aria-label={`Goals ${goalsPct} percent`}
                                className="h-1 w-14"
                              />
                              <span className="font-mono text-[10px] tabular-nums text-muted-foreground">
                                {t.goals_met ?? 0}/{t.goals_total}
                              </span>
                            </div>
                          ) : (
                            <span className="text-muted-foreground">n/a</span>
                          )}
                        </td>
                        <td className="px-4 py-3 font-mono text-[10px] tabular-nums">
                          {(t.in_flight ?? 0) > 0 ? (
                            <span className="inline-flex items-center gap-1.5 font-semibold text-ion">
                              <LiveDot tone="ion" />
                              {t.in_flight}
                            </span>
                          ) : (
                            <span className="text-muted-foreground">n/a</span>
                          )}
                        </td>
                        <td className="px-4 py-3 font-mono text-[10px] tabular-nums text-muted-foreground">
                          {fmtRel(t.last_activity_unix ?? t.created_unix)}
                        </td>
                      </tr>
                    );
                  })
                )}
              </tbody>
            </table>
          </div>
        </Card>
      </Reveal>

      {/* ── Row 5: assets | traffic codes | system status ── */}
      <Reveal delay={280} className="grid grid-cols-1 gap-3 lg:grid-cols-2 xl:grid-cols-3">
        {/* Asset mix */}
        <Card className="p-4">
          <SectionTitle icon={NetworkIcon} sub={`${totalAssets} nodes`}>
            Asset mix
          </SectionTitle>

          {assetByType.length === 0 ? (
            <div className="flex flex-col items-center gap-1 py-8 text-center">
              <span className="text-[11px] text-muted-foreground">No assets linked yet.</span>
              <span className="text-[10px] text-muted-foreground">Assets appear when a task enumerates a target.</span>
            </div>
          ) : (
            <div className="flex flex-col gap-2.5">
              {assetByType.map(([type, count], index) => (
                <div key={type} className="flex items-center gap-2.5 text-xs">
                  <span className="w-[74px] shrink-0 truncate text-[10px] text-muted-foreground">
                    {ASSET_TYPE_LABELS[type] ?? type}
                  </span>
                  <div className="h-1.5 flex-1 overflow-hidden rounded-full bg-muted">
                    <div
                      className={cn("bar-fill-x h-full rounded-full", ASSET_COLORS[type] ?? "bg-slate-400")}
                      style={
                        {
                          "--bar-w": `${(count / assetMax) * 100}%`,
                          "--bar-delay": `${index * 50}ms`,
                        } as React.CSSProperties
                      }
                    />
                  </div>
                  <span className="w-6 text-right font-mono text-[10px] tabular-nums">{count}</span>
                  <span className="w-8 text-right font-mono text-[9px] tabular-nums text-muted-foreground">
                    {totalAssets ? Math.round((count / totalAssets) * 100) : 0}%
                  </span>
                </div>
              ))}
            </div>
          )}

          <div className="mt-auto border-t pt-3 font-mono text-[9px] uppercase tracking-[0.1em] text-muted-foreground">
            {assetByType.length} types · {totalAssets} nodes
          </div>
        </Card>

        {/* Traffic status codes */}
        <Card className="p-4">
          <SectionTitle icon={ActivityIcon} sub={`${traffic.length} recent`}>
            Traffic status
          </SectionTitle>

          {trafficByCodes.length === 0 ? (
            <div className="flex flex-col items-center gap-1 py-8 text-center">
              <span className="text-[11px] text-muted-foreground">No traffic captured yet.</span>
              <Link href="/system/settings" className="text-[10px] text-signal underline-offset-4 hover:underline">
                Turn on capture in Settings
              </Link>
            </div>
          ) : (
            <>
              <div className="mb-4 flex items-end gap-2" style={{ height: 64 }}>
                {trafficByCodes.map(({ code, n }, index) => (
                  <div key={code} className="flex h-full flex-1 flex-col items-center justify-end gap-1">
                    <span className="font-mono text-[9px] tabular-nums text-muted-foreground">{n}</span>
                    <div
                      className={cn("bar-fill-y w-full min-h-1 rounded-sm opacity-85", statusBg(code))}
                      style={
                        {
                          "--bar-h": `${Math.max(6, (n / trafficMax) * 100)}%`,
                          "--bar-delay": `${index * 70}ms`,
                        } as React.CSSProperties
                      }
                    />
                    <span className={cn("font-mono text-[9px]", statusColor(code))}>{code}</span>
                  </div>
                ))}
              </div>

              <div className="border-t pt-3">
                <div className="mb-2 font-mono text-[9px] uppercase tracking-[0.1em] text-muted-foreground">
                  Recent requests
                </div>
                <div className="flex flex-col gap-1.5">
                  {recentTraffic.length === 0 ? (
                    <div className="py-3 text-center text-[10px] text-muted-foreground">Waiting for traffic.</div>
                  ) : (
                    recentTraffic.map((e) => (
                      <div key={e.id} className="flex items-center gap-1.5 text-[10px]">
                        <span
                          className={cn(
                            "shrink-0 rounded-[4px] border px-1 py-0 font-mono text-[8.5px]",
                            e.method === "GET"
                              ? "border-emerald-500/25 bg-emerald-500/10 text-emerald-700 dark:text-emerald-400"
                              : "border-[var(--signal-line)] bg-[var(--signal-soft)] text-signal",
                          )}
                        >
                          {e.method}
                        </span>
                        <span
                          className="min-w-0 flex-1 truncate font-mono text-[9.5px] text-muted-foreground"
                          title={`${e.host}${e.url.replace(/^https?:\/\/[^/]+/, "")}`}
                        >
                          {e.host}
                          {e.url.replace(/^https?:\/\/[^/]+/, "").substring(0, 30)}
                        </span>
                        <span className={cn("shrink-0 font-mono text-[9px]", statusColor(e.status))}>{e.status}</span>
                      </div>
                    ))
                  )}
                </div>
              </div>
            </>
          )}
        </Card>

        {/* System status and pending approvals */}
        <Card className="p-4 lg:col-span-2 xl:col-span-1">
          <SectionTitle icon={ShieldCheckIcon} sub="Runtime">
            System status
          </SectionTitle>

          <div className="flex flex-col gap-2">
            <div className="flex items-center justify-between gap-2 rounded-lg border bg-muted/20 px-3 py-2">
              <span className="text-[10px] text-muted-foreground">LLM configuration</span>
              <Badge
                variant="outline"
                className={cn(
                  "gap-1.5 text-[10px]",
                  stats?.llm_configured
                    ? "border-emerald-500/25 bg-emerald-500/10 text-emerald-700 dark:text-emerald-400"
                    : "border-rose-500/25 bg-rose-500/10 text-rose-700 dark:text-rose-400",
                )}
              >
                {stats?.llm_configured ? "Configured" : "Not configured"}
              </Badge>
            </div>

            <div className="flex items-center justify-between gap-2 rounded-lg border bg-muted/20 px-3 py-2">
              <span className="text-[10px] text-muted-foreground">Traffic capture</span>
              <span
                className={cn(
                  "inline-flex items-center gap-1.5 font-mono text-[9px] uppercase tracking-[0.08em]",
                  settings?.traffic_capture ? "text-ion" : "text-muted-foreground",
                )}
              >
                {settings?.traffic_capture && <LiveDot tone="ion" />}
                {settings?.traffic_capture ? "Recording" : "Off"}
              </span>
            </div>

            {activeProfile && (
              <div className="flex items-center justify-between gap-2 rounded-lg border bg-muted/20 px-3 py-2">
                <span className="text-[10px] text-muted-foreground">Active model</span>
                <span className="max-w-[60%] truncate font-mono text-[10px]" title={activeProfile.model}>
                  {activeProfile.model}
                </span>
              </div>
            )}
          </div>

          {pendingCount > 0 ? (
            <div className="mt-3">
              <div className="mb-1.5 flex items-center gap-1.5 font-mono text-[9px] uppercase tracking-[0.1em] text-amber-800 dark:text-amber-400">
                <LiveDot tone="amber" />
                {pendingCount} pending approval{pendingCount === 1 ? "" : "s"}
              </div>
              <div className="flex flex-col gap-1.5">
                {pending.slice(0, 3).map((p) => (
                  <Link
                    key={p.id}
                    href="/system/intercept/approvals"
                    className="flex items-center justify-between rounded-lg border border-amber-500/20 bg-amber-500/5 px-2.5 py-2 transition-colors hover:bg-amber-500/10"
                  >
                    <div className="min-w-0">
                      <div className="truncate text-[10px] font-medium">{p.tool_name}</div>
                      <div className="truncate font-mono text-[9px] text-muted-foreground">{p.agent_name}</div>
                    </div>
                    <ArrowUpRightIcon className="size-3 shrink-0 text-amber-700 dark:text-amber-400" />
                  </Link>
                ))}
                {pendingCount > 3 && (
                  <Link
                    href="/system/intercept/approvals"
                    className="text-center text-[10px] text-muted-foreground hover:text-foreground"
                  >
                    {pendingCount - 3} more
                  </Link>
                )}
              </div>
            </div>
          ) : (
            <div className="mt-3 flex flex-col items-center gap-1 rounded-lg border bg-muted/10 px-3 py-4 text-center">
              <ShieldCheckIcon className="size-4 text-emerald-500/60" />
              <span className="text-[10px] text-muted-foreground">No approvals waiting.</span>
              <span className="text-[9px] text-muted-foreground">Intercepted tool calls land here.</span>
            </div>
          )}
        </Card>
      </Reveal>
    </div>
  );
}
