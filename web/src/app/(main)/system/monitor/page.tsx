"use client";

import * as React from "react";

import {
  Activity,
  Bug,
  Clock,
  Cpu,
  Database,
  FolderOpen,
  Gauge,
  HardDrive,
  Layers,
  MemoryStick,
  Pause,
  Play,
  RefreshCw,
  Target,
  Timer,
} from "lucide-react";
import { Area, AreaChart, CartesianGrid, XAxis, YAxis } from "recharts";

import { CountUp } from "@/components/fx/count-up";
import { LiveDot } from "@/components/fx/live-dot";
import { RadialGauge } from "@/components/fx/radial-gauge";
import { Reveal } from "@/components/fx/reveal";
import { StatCard } from "@/components/fx/stat-card";
import { PageHeader } from "@/components/page-header";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { type ChartConfig, ChartContainer, ChartTooltip, ChartTooltipContent } from "@/components/ui/chart";
import { usePolling } from "@/hooks/use-polling";
import { api } from "@/lib/api";
import type { SystemMetrics } from "@/lib/types";
import { cn } from "@/lib/utils";

const POLL_MS = 2000;
const HISTORY_MAX = 60;

const chartConfig = {
  cpu: { label: "CPU %", color: "var(--signal)" },
  mem: { label: "Memory %", color: "var(--ion)" },
} satisfies ChartConfig;

type Sample = { t: number; cpu: number; mem: number };

function fmtBytes(n: number | null | undefined): string {
  if (!n || n <= 0) return "—";
  const units = ["B", "KiB", "MiB", "GiB", "TiB"];
  let v = n;
  let i = 0;
  while (v >= 1024 && i < units.length - 1) {
    v /= 1024;
    i++;
  }
  return `${v >= 100 ? Math.round(v) : v.toFixed(v >= 10 ? 1 : 2).replace(/\.?0+$/, "")} ${units[i]}`;
}

function fmtDuration(sec: number | null | undefined): string {
  if (!sec || sec <= 0) return "—";
  const units: [string, number][] = [
    ["d", 86400],
    ["h", 3600],
    ["m", 60],
    ["s", 1],
  ];
  const parts: string[] = [];
  let rest = Math.floor(sec);
  for (const [label, size] of units) {
    const n = Math.floor(rest / size);
    if (n > 0) {
      parts.push(`${n}${label}`);
      rest -= n * size;
    }
    if (parts.length === 2) break;
  }
  return parts.join(" ") || "0s";
}

const fmtPct = (v: number) => `${v.toFixed(1)}%`;
const fmtPct0 = (v: number) => `${Math.round(v)}%`;

function levelColor(pct: number | null | undefined): string | undefined {
  if (pct == null) return undefined;
  if (pct >= 90) return "var(--destructive)";
  if (pct >= 75) return "var(--sunset)";
  return undefined;
}

function GaugeCard({
  title,
  icon: Icon,
  pct,
  sub,
  delay,
}: {
  title: string;
  icon: React.ComponentType<{ className?: string }>;
  pct: number | null | undefined;
  sub: string;
  delay: number;
}) {
  return (
    <Reveal delay={delay}>
      <Card className="transition-all duration-300 hover:-translate-y-0.5 hover:shadow-xl hover:shadow-black/25">
        <CardHeader className="flex-row items-center justify-between pb-0">
          <CardTitle className="flex items-center gap-2 text-sm font-medium text-muted-foreground">
            <Icon className="size-4 text-signal" aria-hidden="true" />
            {title}
          </CardTitle>
        </CardHeader>
        <CardContent className="flex flex-col items-center gap-2 pt-2 pb-5">
          <RadialGauge
            value={pct ?? 0}
            size={150}
            strokeWidth={10}
            color={levelColor(pct)}
            label={`${title} ${pct != null ? `${Math.round(pct)} percent` : "unavailable"}`}
          >
            <div className="flex flex-col items-center">
              <CountUp
                value={pct ?? null}
                format={fmtPct0}
                fallback="—"
                duration={700}
                className="text-3xl font-semibold tabular-nums tracking-tight"
              />
              <span className="text-[10px] font-medium tracking-widest text-muted-foreground uppercase">
                utilization
              </span>
            </div>
          </RadialGauge>
          <p className="max-w-full truncate text-xs text-muted-foreground" title={sub}>
            {sub}
          </p>
        </CardContent>
      </Card>
    </Reveal>
  );
}

function DetailRow({ label, value, mono = false }: { label: string; value: React.ReactNode; mono?: boolean }) {
  return (
    <div className="flex items-baseline justify-between gap-4 py-1.5">
      <dt className="text-xs text-muted-foreground">{label}</dt>
      <dd className={cn("truncate text-sm font-medium tabular-nums", mono && "font-mono text-[13px]")}>{value}</dd>
    </div>
  );
}

function AnimBar({ pct, className, title }: { pct: number; className?: string; title?: string }) {
  const w = Math.max(0, Math.min(100, Number.isFinite(pct) ? pct : 0));
  return (
    <div className="h-2.5 w-full overflow-hidden rounded-full bg-muted/70" title={title}>
      <div
        className={cn("h-full rounded-full transition-[width] duration-700 ease-out", className)}
        style={{ width: `${w}%` }}
      />
    </div>
  );
}

export default function SystemMonitorPage() {
  const [metrics, setMetrics] = React.useState<SystemMetrics | null>(null);
  const [history, setHistory] = React.useState<Sample[]>([]);
  const [live, setLive] = React.useState(true);
  const [error, setError] = React.useState<string | null>(null);
  const [loading, setLoading] = React.useState(true);

  const load = React.useCallback(async () => {
    try {
      const m = await api.systemMetrics();
      setMetrics(m);
      setError(null);
      setHistory((h) => [
        ...h.slice(-(HISTORY_MAX - 1)),
        { t: m.sampled_at * 1000, cpu: m.cpu_percent, mem: m.memory.used_percent },
      ]);
    } catch (e) {
      setError(e instanceof Error ? e.message : "Failed to load system metrics");
    } finally {
      setLoading(false);
    }
  }, []);

  React.useEffect(() => {
    void load();
  }, [load]);

  usePolling(
    async (signal) => {
      if (signal.aborted) return;
      await load();
    },
    { intervalMs: POLL_MS, immediate: false, enabled: live },
  );

  const m = metrics;
  const sampledAt = m
    ? new Date(m.sampled_at * 1000).toLocaleTimeString([], { hour: "2-digit", minute: "2-digit", second: "2-digit" })
    : "—";
  const loadBars = m
    ? [
        { label: "1 min", value: m.cpu.load1 },
        { label: "5 min", value: m.cpu.load5 },
        { label: "15 min", value: m.cpu.load15 },
      ]
    : [];

  return (
    <div className="mx-auto w-full max-w-6xl px-4 pb-10">
      <PageHeader
        title="System"
        accent="Monitor"
        eyebrow="ADMIN / LIVE TELEMETRY"
        description="Host and runtime vitals — CPU, memory, storage and the Go process — refreshed every two seconds."
        iconId="monitor"
        meta={[
          { label: "Sampled", value: sampledAt },
          { label: "Poll", value: live ? "2s live" : "paused" },
        ]}
        actions={
          <div className="flex items-center gap-2">
            <span className="flex items-center gap-1.5 text-xs text-muted-foreground">
              <LiveDot tone={live ? "ion" : "muted"} />
              {live ? "Live" : "Paused"}
            </span>
            <Button size="sm" variant="outline" onClick={() => void load()} aria-label="Refresh now">
              <RefreshCw className="size-3.5" aria-hidden="true" />
              Refresh
            </Button>
            <Button
              size="sm"
              variant={live ? "outline" : "default"}
              onClick={() => setLive((v) => !v)}
              aria-label={live ? "Pause live updates" : "Resume live updates"}
            >
              {live ? (
                <Pause className="size-3.5" aria-hidden="true" />
              ) : (
                <Play className="size-3.5" aria-hidden="true" />
              )}
              {live ? "Pause" : "Resume"}
            </Button>
          </div>
        }
      />

      {error && (
        <Reveal>
          <div
            className="mb-4 rounded-lg border border-rose-400/40 bg-rose-500/10 px-4 py-3 text-sm text-rose-300 shadow-[0_0_20px_-6px_rgb(255_56_96/0.55)]"
            role="alert"
          >
            Metrics unavailable: {error}
            {!m && " — the sampler may be warming up; retrying automatically while live."}
          </div>
        </Reveal>
      )}

      {/* Gauges */}
      <div className="grid gap-4 sm:grid-cols-3">
        <GaugeCard
          title="CPU"
          icon={Cpu}
          pct={m?.cpu_percent}
          sub={m ? `${m.cpu.model || "unknown"} · ${m.cpu.logical_cores} threads` : "warming up…"}
          delay={0}
        />
        <GaugeCard
          title="Memory"
          icon={MemoryStick}
          pct={m?.memory.used_percent}
          sub={m ? `${fmtBytes(m.memory.used_bytes)} of ${fmtBytes(m.memory.total_bytes)}` : "warming up…"}
          delay={90}
        />
        <GaugeCard
          title="Disk"
          icon={HardDrive}
          pct={m?.disk.used_percent}
          sub={m ? `${m.disk.path} · ${fmtBytes(m.disk.used_bytes)} of ${fmtBytes(m.disk.total_bytes)}` : "warming up…"}
          delay={180}
        />
      </div>

      {/* Live history */}
      <Reveal delay={120}>
        <Card className="mt-4 transition-all duration-300 hover:shadow-xl hover:shadow-black/25">
          <CardHeader className="flex-row flex-wrap items-center justify-between gap-3">
            <div>
              <CardTitle className="flex items-center gap-2">
                <Activity className="size-4 text-signal" aria-hidden="true" />
                Live utilization
              </CardTitle>
              <CardDescription>CPU and memory over the last {HISTORY_MAX * (POLL_MS / 1000)} seconds</CardDescription>
            </div>
            <div className="flex items-center gap-5 text-sm">
              <span className="flex items-center gap-2">
                <span className="size-2.5 rounded-full bg-[var(--signal)] shadow-[0_0_8px_var(--signal)]" />
                CPU
                <CountUp
                  value={m?.cpu_percent ?? null}
                  format={fmtPct}
                  fallback="—"
                  duration={600}
                  className="font-semibold tabular-nums"
                />
              </span>
              <span className="flex items-center gap-2">
                <span className="size-2.5 rounded-full bg-[var(--ion)] shadow-[0_0_8px_var(--ion)]" />
                Memory
                <CountUp
                  value={m?.memory.used_percent ?? null}
                  format={fmtPct}
                  fallback="—"
                  duration={600}
                  className="font-semibold tabular-nums"
                />
              </span>
            </div>
          </CardHeader>
          <CardContent>
            {history.length < 2 ? (
              <div className="flex h-[240px] flex-col items-center justify-center gap-1 text-sm text-muted-foreground">
                <span>{loading ? "Collecting first samples…" : "Waiting for samples…"}</span>
                <span className="text-[10px]">The CPU sampler needs one polling window to prime.</span>
              </div>
            ) : (
              <ChartContainer config={chartConfig} className="h-[240px] w-full">
                <AreaChart data={history} margin={{ top: 6, right: 4, bottom: 0, left: 0 }}>
                  <defs>
                    <linearGradient id="sysCpuFill" x1="0" y1="0" x2="0" y2="1">
                      <stop offset="0%" stopColor="var(--signal)" stopOpacity={0.45} />
                      <stop offset="100%" stopColor="var(--signal)" stopOpacity={0.02} />
                    </linearGradient>
                    <linearGradient id="sysMemFill" x1="0" y1="0" x2="0" y2="1">
                      <stop offset="0%" stopColor="var(--ion)" stopOpacity={0.4} />
                      <stop offset="100%" stopColor="var(--ion)" stopOpacity={0.02} />
                    </linearGradient>
                  </defs>
                  <CartesianGrid vertical={false} stroke="var(--border)" strokeDasharray="3 6" />
                  <XAxis
                    dataKey="t"
                    type="number"
                    scale="time"
                    domain={["dataMin", "dataMax"]}
                    tickLine={false}
                    axisLine={false}
                    tick={{ fontSize: 10 }}
                    tickMargin={6}
                    minTickGap={48}
                    tickFormatter={(v: number) =>
                      new Date(v).toLocaleTimeString([], { hour: "2-digit", minute: "2-digit", second: "2-digit" })
                    }
                  />
                  <YAxis
                    domain={[0, 100]}
                    tickLine={false}
                    axisLine={false}
                    tick={{ fontSize: 10 }}
                    width={40}
                    tickFormatter={(v: number) => `${v}%`}
                  />
                  <ChartTooltip
                    cursor={{ stroke: "var(--border)", strokeDasharray: "3 3" }}
                    content={
                      <ChartTooltipContent
                        indicator="dot"
                        formatter={(value, name) => (
                          <div className="flex w-full items-center justify-between gap-4">
                            <span>{name === "cpu" ? "CPU" : "Memory"}</span>
                            <span className="font-mono font-semibold tabular-nums">{Number(value).toFixed(1)}%</span>
                          </div>
                        )}
                        labelFormatter={(v) =>
                          new Date(Number(v)).toLocaleTimeString([], {
                            hour: "2-digit",
                            minute: "2-digit",
                            second: "2-digit",
                          })
                        }
                      />
                    }
                  />
                  <Area
                    dataKey="cpu"
                    type="monotone"
                    stroke="var(--signal)"
                    strokeWidth={2}
                    fill="url(#sysCpuFill)"
                    dot={false}
                    isAnimationActive
                    animationDuration={600}
                    animationEasing="ease-out"
                  />
                  <Area
                    dataKey="mem"
                    type="monotone"
                    stroke="var(--ion)"
                    strokeWidth={2}
                    fill="url(#sysMemFill)"
                    dot={false}
                    isAnimationActive
                    animationDuration={600}
                    animationEasing="ease-out"
                  />
                </AreaChart>
              </ChartContainer>
            )}
          </CardContent>
        </Card>
      </Reveal>

      {/* Stat cards */}
      <Reveal delay={160}>
        <div className="mt-4 grid grid-cols-2 gap-4 lg:grid-cols-4">
          <StatCard
            label="Goroutines"
            value={m?.go.goroutines ?? null}
            icon={Layers}
            tone="ion"
            hint="Go scheduler threads"
          />
          <StatCard
            label="Heap in use"
            value={m?.go.heap_alloc_bytes ?? null}
            icon={MemoryStick}
            tone="signal"
            format={(v) => fmtBytes(v)}
            hint="live Go heap"
          />
          <StatCard
            label="Process RSS"
            value={m?.process.rss_bytes ? m.process.rss_bytes : null}
            icon={Activity}
            tone="signal"
            format={(v) => fmtBytes(v)}
            hint={`pid ${m?.process.pid ?? "—"}`}
          />
          <StatCard
            label="Open files"
            value={m?.process.open_fds ? m.process.open_fds : null}
            icon={FolderOpen}
            tone="muted"
            hint="file descriptors"
          />
          <StatCard
            label="Process uptime"
            value={m?.process.uptime_seconds ? m.process.uptime_seconds : null}
            icon={Timer}
            tone="ion"
            format={(v) => fmtDuration(v)}
            hint="since server start"
          />
          <StatCard
            label="Host uptime"
            value={m?.host.uptime_seconds ? m.host.uptime_seconds : null}
            icon={Clock}
            tone="muted"
            format={(v) => fmtDuration(v)}
            hint={m?.host.hostname || "this machine"}
          />
          <StatCard
            label="Load (1m)"
            value={m?.cpu.load1 ?? null}
            icon={Gauge}
            tone="amber"
            format={(v) => v.toFixed(2)}
            hint={`across ${m?.cpu.logical_cores ?? "—"} threads`}
          />
          <StatCard
            label="Database size"
            value={m?.app.db_size_bytes ? m.app.db_size_bytes : null}
            icon={Database}
            tone="signal"
            format={(v) => fmtBytes(v)}
            hint={m ? `${m.app.task_count} tasks · ${m.app.finding_count} findings` : undefined}
          />
        </div>
      </Reveal>

      {/* Detail cards */}
      <div className="mt-4 grid gap-4 lg:grid-cols-2">
        <Reveal delay={200}>
          <Card className="h-full transition-all duration-300 hover:shadow-xl hover:shadow-black/25">
            <CardHeader>
              <CardTitle className="flex items-center gap-2 text-sm">
                <MemoryStick className="size-4 text-signal" aria-hidden="true" /> Memory breakdown
              </CardTitle>
            </CardHeader>
            <CardContent className="space-y-4">
              <AnimBar
                pct={m?.memory.used_percent ?? 0}
                className="bg-gradient-to-r from-[var(--signal)] via-[var(--signal-2)] to-[var(--ion)]"
                title="Memory used"
              />
              <dl className="divide-y divide-border/50">
                <DetailRow label="Used" value={fmtBytes(m?.memory.used_bytes)} />
                <DetailRow label="Available" value={fmtBytes(m?.memory.available_bytes)} />
                <DetailRow label="Free" value={fmtBytes(m?.memory.free_bytes)} />
                <DetailRow label="Total" value={fmtBytes(m?.memory.total_bytes)} />
              </dl>
              {m && m.memory.swap_total_bytes > 0 && (
                <div className="space-y-2">
                  <div className="flex items-baseline justify-between text-xs">
                    <span className="text-muted-foreground">Swap</span>
                    <span className="tabular-nums">
                      {fmtBytes(m.memory.swap_used_bytes)} / {fmtBytes(m.memory.swap_total_bytes)}
                    </span>
                  </div>
                  <AnimBar
                    pct={(m.memory.swap_used_bytes / m.memory.swap_total_bytes) * 100}
                    className="bg-[var(--sunset)] shadow-[0_0_10px_-2px_rgb(255_154_61/0.7)]"
                    title="Swap used"
                  />
                </div>
              )}
            </CardContent>
          </Card>
        </Reveal>

        <Reveal delay={260}>
          <Card className="h-full transition-all duration-300 hover:shadow-xl hover:shadow-black/25">
            <CardHeader>
              <CardTitle className="flex items-center gap-2 text-sm">
                <Cpu className="size-4 text-signal" aria-hidden="true" /> CPU &amp; load
              </CardTitle>
            </CardHeader>
            <CardContent className="space-y-4">
              <dl className="divide-y divide-border/50">
                <DetailRow label="Model" value={m?.cpu.model || "—"} />
                <DetailRow
                  label="Cores"
                  value={
                    m
                      ? `${m.cpu.logical_cores} logical${m.cpu.physical_cores ? ` · ${m.cpu.physical_cores} physical` : ""}`
                      : "—"
                  }
                />
              </dl>
              <div className="space-y-2.5">
                {loadBars.map((b) => {
                  const cores = m?.cpu.logical_cores || 1;
                  const pct = Math.min(100, (b.value / cores) * 100);
                  return (
                    <div key={b.label} className="space-y-1">
                      <div className="flex items-baseline justify-between text-xs">
                        <span className="text-muted-foreground">Load {b.label}</span>
                        <span className="font-mono tabular-nums">{b.value.toFixed(2)}</span>
                      </div>
                      <AnimBar
                        pct={pct}
                        className={
                          pct >= 90
                            ? "bg-[var(--destructive)] shadow-[0_0_10px_-2px_rgb(255_56_96/0.7)]"
                            : pct >= 60
                              ? "bg-[var(--sunset)] shadow-[0_0_10px_-2px_rgb(255_154_61/0.65)]"
                              : "bg-gradient-to-r from-[var(--signal)] via-[var(--signal-2)] to-[var(--ion)] shadow-[0_0_10px_-2px_rgb(168_85_247/0.5)]"
                        }
                        title={`Load ${b.label}`}
                      />
                    </div>
                  );
                })}
                {loadBars.length === 0 && <p className="text-xs text-muted-foreground">Collecting load averages…</p>}
              </div>
            </CardContent>
          </Card>
        </Reveal>

        <Reveal delay={320}>
          <Card className="h-full transition-all duration-300 hover:shadow-xl hover:shadow-black/25">
            <CardHeader>
              <CardTitle className="flex items-center gap-2 text-sm">
                <HardDrive className="size-4 text-signal" aria-hidden="true" /> Storage
              </CardTitle>
            </CardHeader>
            <CardContent className="space-y-4">
              {(m?.disks ?? []).map((d) => (
                <div key={d.path} className="space-y-1.5">
                  <div className="flex items-baseline justify-between gap-3 text-xs">
                    <span className="truncate font-mono text-[13px]">{d.path}</span>
                    <span className="shrink-0 tabular-nums text-muted-foreground">
                      {fmtBytes(d.used_bytes)} / {fmtBytes(d.total_bytes)} · {d.used_percent.toFixed(1)}%
                    </span>
                  </div>
                  <AnimBar
                    pct={d.used_percent}
                    className={
                      d.used_percent >= 90
                        ? "bg-[var(--destructive)] shadow-[0_0_10px_-2px_rgb(255_56_96/0.7)]"
                        : d.used_percent >= 75
                          ? "bg-[var(--sunset)] shadow-[0_0_10px_-2px_rgb(255_154_61/0.65)]"
                          : "bg-gradient-to-r from-[var(--signal)] via-[var(--signal-2)] to-[var(--ion)] shadow-[0_0_10px_-2px_rgb(168_85_247/0.5)]"
                    }
                    title={`${d.path} used`}
                  />
                  <p className="text-[11px] text-muted-foreground">{fmtBytes(d.free_bytes)} free</p>
                </div>
              ))}
              {!m && <p className="text-xs text-muted-foreground">Collecting…</p>}
            </CardContent>
          </Card>
        </Reveal>

        <Reveal delay={380}>
          <Card className="h-full transition-all duration-300 hover:shadow-xl hover:shadow-black/25">
            <CardHeader>
              <CardTitle className="flex items-center gap-2 text-sm">
                <Gauge className="size-4 text-signal" aria-hidden="true" /> Runtime &amp; host
              </CardTitle>
            </CardHeader>
            <CardContent>
              <dl className="grid grid-cols-1 divide-y divide-border/50 sm:grid-cols-2 sm:gap-x-6 sm:divide-y-0">
                <DetailRow label="Hostname" value={m?.host.hostname || "—"} />
                <DetailRow label="Platform" value={m?.host.platform || m?.host.os || "—"} />
                <DetailRow label="Kernel" value={m?.host.kernel || "—"} mono />
                <DetailRow label="Go version" value={m?.go.version || "—"} mono />
                <DetailRow label="Heap objects" value={m ? m.go.heap_objects.toLocaleString() : "—"} />
                <DetailRow label="Next GC target" value={fmtBytes(m?.go.next_gc_bytes)} />
                <DetailRow label="GC cycles" value={m ? m.go.num_gc.toLocaleString() : "—"} />
                <DetailRow label="Total GC pause" value={m ? `${m.go.pause_total_ms.toLocaleString()} ms` : "—"} />
                <DetailRow label="App version" value={m?.app.version || "—"} mono />
                <DetailRow
                  label="Work recorded"
                  value={
                    m ? (
                      <span className="inline-flex items-center gap-3">
                        <span className="inline-flex items-center gap-1">
                          <Target className="size-3.5 text-muted-foreground" aria-hidden="true" />
                          {m.app.task_count}
                        </span>
                        <span className="inline-flex items-center gap-1">
                          <Bug className="size-3.5 text-muted-foreground" aria-hidden="true" />
                          {m.app.finding_count}
                        </span>
                      </span>
                    ) : (
                      "—"
                    )
                  }
                />
              </dl>
            </CardContent>
          </Card>
        </Reveal>
      </div>
    </div>
  );
}
