"use client";

import * as React from "react";

import Link from "next/link";
import { useSearchParams } from "next/navigation";

import { ArrowLeftIcon, ArrowUpRightIcon, BuildingIcon, ShieldCheckIcon } from "lucide-react";
import { CartesianGrid, Line, LineChart, XAxis, YAxis } from "recharts";
import { toast } from "sonner";

import { CopyButton } from "@/components/copy-button";
import { CountUp } from "@/components/fx/count-up";
import { RadialGauge } from "@/components/fx/radial-gauge";
import { Reveal } from "@/components/fx/reveal";
import { Markdown } from "@/components/markdown";
import { PageHeader } from "@/components/page-header";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { type ChartConfig, ChartContainer, ChartTooltip, ChartTooltipContent } from "@/components/ui/chart";
import { Checkbox } from "@/components/ui/checkbox";
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from "@/components/ui/dialog";
import { Field, FieldDescription, FieldGroup, FieldLabel } from "@/components/ui/field";
import { Input } from "@/components/ui/input";
import { Select, SelectContent, SelectGroup, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { Skeleton } from "@/components/ui/skeleton";
import { Spinner } from "@/components/ui/spinner";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui/tabs";
import { api } from "@/lib/api";
import { programExternalUrl } from "@/lib/program-copy";
import { formatBountyAmount, formatRelative, pluralize, type ScopeView } from "@/lib/program-detail";
import { labelKey, labelText } from "@/lib/program-labels";
import type {
  Company,
  CompanyProgramDetail,
  HuntScore,
  Program,
  ProgramBountyTable,
  ProgramCompanyResult,
  ProgramDetail,
  ProgramScopeEntry,
  ProgramStatsPoint,
} from "@/lib/types";
import { cn } from "@/lib/utils";

import { HistoryTab } from "./_components/history-tab";
import { ScopeTab } from "./_components/scope-tab";
import { useSinceWindow } from "./_components/use-since-window";

const NO_SCOPE: ProgramScopeEntry[] = [];

const BAND_LABEL: Record<string, string> = { prime: "Prime", good: "Good", thin: "Thin", cold: "Cold" };

const BAND_TONES: Record<string, string> = {
  prime:
    "border-[var(--signal-line)] bg-[var(--signal-soft)] text-[var(--signal)] shadow-[0_0_14px_-2px_rgb(168_85_247/0.55)]",
  good: "border-emerald-400/40 bg-emerald-500/12 text-emerald-700 shadow-[0_0_12px_-2px_rgb(0_255_163/0.45)] dark:text-emerald-300",
  thin: "border-amber-400/45 bg-amber-500/12 text-amber-800 shadow-[0_0_12px_-2px_rgb(255_154_61/0.5)] dark:text-amber-300",
  cold: "border-slate-500/25 bg-slate-500/10 text-slate-700 dark:text-slate-300",
};

const MONEY = new Intl.NumberFormat("en-US", {
  style: "currency",
  currency: "USD",
  maximumFractionDigits: 0,
});

function fmtRel(iso?: string | null): string {
  return formatRelative(iso, Date.now());
}

function fmtShortDate(iso: string): string {
  const date = new Date(iso);
  if (Number.isNaN(date.getTime())) return iso;
  return date.toLocaleDateString("en-US", { month: "short", day: "numeric" });
}

function fmtNumber(value: number, digits = 0): string {
  return value.toLocaleString("en-US", { maximumFractionDigits: digits });
}

function fmtMoney(value?: number | null): string {
  if (typeof value !== "number" || !Number.isFinite(value) || value <= 0) return "n/a";
  return MONEY.format(value);
}

function fmtPoints(value: number): string {
  return Number.isInteger(value) ? String(value) : value.toFixed(1);
}

function barWidth(points: number, maxPoints: number): string {
  if (!Number.isFinite(points) || !Number.isFinite(maxPoints) || maxPoints <= 0) return "0%";
  return `${Math.min(100, Math.max(0, Math.round((points / maxPoints) * 100)))}%`;
}

// Factor strength bands: >= 70% of max reads as the signal tone, 30-70% amber,
// below slate. The earned points carry the colour, the denominator stays quiet.
type FactorTone = "high" | "mid" | "low";

function factorTone(points: number, maxPoints: number): FactorTone {
  if (!Number.isFinite(points) || !Number.isFinite(maxPoints) || maxPoints <= 0) return "low";
  const ratio = points / maxPoints;
  if (ratio >= 0.7) return "high";
  if (ratio >= 0.3) return "mid";
  return "low";
}

const FACTOR_TEXT: Record<FactorTone, string> = {
  high: "text-[var(--signal)]",
  mid: "text-amber-700 [text-shadow:0_0_10px_rgb(255_154_61/0.4)] dark:text-amber-300",
  low: "text-muted-foreground",
};

const FACTOR_BAR: Record<FactorTone, string> = {
  high: "bg-gradient-to-r from-[var(--signal)] to-[var(--signal-2)] shadow-[0_0_8px_rgb(168_85_247/0.6)]",
  mid: "bg-gradient-to-r from-amber-400 to-yellow-300 shadow-[0_0_8px_rgb(255_176_32/0.55)]",
  low: "bg-gradient-to-r from-cyan-400 to-cyan-300 shadow-[0_0_8px_rgb(34_211_238/0.5)]",
};

// Gauge arc colour follows the band: signal for the top bands, amber for thin,
// slate for cold.
function gaugeColor(band: string): string {
  if (band === "prime" || band === "good") return "var(--signal)";
  if (band === "thin") return "#ff9a3d";
  return "#22d3ee";
}

// Severity tones for the stats tab bars, matching the severity palette the
// findings pages use (critical rose, high orange, medium amber, low slate).
type SeverityTone = "critical" | "high" | "medium" | "low";

const SEVERITY_TEXT: Record<SeverityTone, string> = {
  critical: "text-rose-700 [text-shadow:0_0_10px_rgb(255_56_96/0.5)] dark:text-rose-300",
  high: "text-orange-700 [text-shadow:0_0_10px_rgb(255_122_24/0.5)] dark:text-orange-300",
  medium: "text-amber-700 [text-shadow:0_0_10px_rgb(255_154_61/0.45)] dark:text-amber-300",
  low: "text-cyan-700 [text-shadow:0_0_10px_rgb(34_211_238/0.45)] dark:text-cyan-300",
};

const SEVERITY_BAR: Record<SeverityTone, string> = {
  critical: "bg-gradient-to-r from-rose-500 to-orange-400 shadow-[0_0_8px_rgb(255_56_96/0.6)]",
  high: "bg-gradient-to-r from-orange-500 to-amber-400 shadow-[0_0_8px_rgb(255_122_24/0.55)]",
  medium: "bg-gradient-to-r from-amber-400 to-yellow-300 shadow-[0_0_8px_rgb(255_176_32/0.5)]",
  low: "bg-slate-400",
};

function severityTone(severity?: string | null): SeverityTone {
  const normalized = labelKey(severity);
  if (normalized === "critical") return "critical";
  if (normalized === "high") return "high";
  if (normalized === "medium") return "medium";
  if (normalized === "low") return "low";
  return "low";
}

function submissionTone(state?: string | null): string {
  const key = labelKey(state);
  if (key === "open") return "border-emerald-500/25 bg-emerald-500/10 text-emerald-700 dark:text-emerald-400";
  if (key === "paused") return "border-amber-500/25 bg-amber-500/10 text-amber-800 dark:text-amber-400";
  if (key === "closed") return "border-slate-500/25 bg-slate-500/10 text-slate-700 dark:text-slate-300";
  return "border-border bg-muted/40 text-muted-foreground";
}

function SubmissionBadge({ state }: { state?: string | null }) {
  return (
    <span
      className={cn(
        "inline-flex items-center rounded-md border px-1.5 py-0.5 font-mono text-[10px] uppercase tracking-[0.06em]",
        submissionTone(state),
      )}
    >
      {labelText(state)}
    </span>
  );
}

function BandBadge({ band }: { band: string }) {
  if (!band) {
    return (
      <span className="inline-flex items-center rounded-md border border-border bg-muted/40 px-1.5 py-0.5 font-mono text-[10px] text-muted-foreground">
        unrated
      </span>
    );
  }
  return (
    <span
      className={cn(
        "inline-flex items-center rounded-md border px-1.5 py-0.5 font-mono text-[10px] uppercase tracking-[0.06em]",
        BAND_TONES[band] ?? BAND_TONES.cold,
      )}
    >
      {BAND_LABEL[band] ?? band}
    </span>
  );
}

function ScoreTab({ score }: { score: HuntScore | null }) {
  if (!score) {
    return (
      <Card>
        <CardContent className="py-8 text-center text-muted-foreground text-xs">
          No HuntScore yet. It is computed from the first scope poll and refreshed whenever scope changes.
        </CardContent>
      </Card>
    );
  }
  return (
    <div className="space-y-3">
      <div className="rounded-xl border bg-card p-4">
        <div className="flex flex-wrap items-center gap-3">
          <CountUp value={score.value} duration={900} className="plasma-text font-semibold text-[34px] leading-none" />
          <span className="pb-1 font-mono text-[10px] text-muted-foreground">/ 100</span>
          <BandBadge band={score.band} />
        </div>
        <p className="mt-3 max-w-2xl text-muted-foreground text-xs leading-relaxed">
          The score runs 0 to 100 and is compared with the other programs on the same platform. Each factor carries a
          weight, earns the points explained below, and the total is rounded. Fresh scope counts assets really added in
          the last 7 days; assets that existed when tracking began never count.
        </p>
      </div>
      <div className="overflow-x-auto rounded-lg border">
        <Table>
          <TableHeader>
            <TableRow>
              <TableHead>Factor</TableHead>
              <TableHead>Points</TableHead>
              <TableHead>Weight</TableHead>
              <TableHead>Reason</TableHead>
            </TableRow>
          </TableHeader>
          <TableBody>
            {score.factors.map((factor, index) => {
              const tone = factorTone(factor.points, factor.max_points);
              return (
                <TableRow key={factor.name}>
                  <TableCell className="whitespace-nowrap font-medium">{factor.name}</TableCell>
                  <TableCell className={cn("font-mono text-[11px] tabular-nums", FACTOR_TEXT[tone])}>
                    {fmtPoints(factor.points)}
                  </TableCell>
                  <TableCell className="min-w-24 font-mono text-[11px] text-muted-foreground tabular-nums">
                    {fmtPoints(factor.max_points)}
                    <span
                      className="mt-1 block h-1.5 w-full overflow-hidden rounded-full bg-muted"
                      title={`${fmtPoints(factor.points)} of ${fmtPoints(factor.max_points)} points`}
                    >
                      <span
                        className={cn("bar-fill-x block h-full rounded-full", FACTOR_BAR[tone])}
                        style={
                          {
                            "--bar-w": barWidth(factor.points, factor.max_points),
                            "--bar-delay": `${Math.min(index, 6) * 60}ms`,
                          } as React.CSSProperties
                        }
                      />
                    </span>
                  </TableCell>
                  <TableCell className="text-muted-foreground text-xs leading-relaxed">{factor.reason}</TableCell>
                </TableRow>
              );
            })}
          </TableBody>
        </Table>
      </div>
    </div>
  );
}

const ACTIVITY_CONFIG = {
  reports: { label: "Reports received (90d)", color: "var(--signal)" },
  resolved: { label: "Resolved reports", color: "var(--ion)" },
} satisfies ChartConfig;

const RESPONSE_CONFIG = {
  bounty: { label: "Average bounty (upper)", color: "var(--signal-2)" },
  response: { label: "First response (days)", color: "var(--chart-5)" },
} satisfies ChartConfig;

function ChartLegend({ config }: { config: ChartConfig }) {
  return (
    <div className="flex flex-wrap items-center gap-x-4 gap-y-1">
      {Object.entries(config).map(([key, item]) => (
        <span key={key} className="flex items-center gap-1.5 text-[10px] text-muted-foreground">
          <span className="size-2 rounded-sm" style={{ background: item.color }} aria-hidden="true" />
          {item.label}
        </span>
      ))}
    </div>
  );
}

// Each series draws with a vertical gradient of its own tone, so the line
// reads as instrumentation rather than a flat stroke.
function ChartDefs({ config, prefix }: { config: ChartConfig; prefix: string }) {
  return (
    <defs>
      {Object.entries(config).map(([key, item]) => (
        <linearGradient key={key} id={`grad-${prefix}-${key}`} x1="0" y1="0" x2="0" y2="1">
          <stop offset="0%" stopColor={item.color} stopOpacity={1} />
          <stop offset="100%" stopColor={item.color} stopOpacity={0.55} />
        </linearGradient>
      ))}
    </defs>
  );
}

function BountyTableCard({ table }: { table: ProgramBountyTable }) {
  const rows = table.rows ?? [];
  if (rows.length === 0) return null;
  return (
    <Card>
      <CardHeader>
        <CardTitle className="text-sm">Bounty table</CardTitle>
        <CardDescription>Platform payouts by severity{table.currency ? `, in ${table.currency}` : ""}.</CardDescription>
      </CardHeader>
      <CardContent>
        <ul className="divide-y divide-border/60">
          {rows.map((row) => {
            const tone = severityTone(row.severity);
            return (
              <li
                key={`${row.severity}-${row.label ?? ""}`}
                className="flex flex-wrap items-baseline justify-between gap-2 py-1.5"
              >
                <span className={cn("font-mono text-[10px] uppercase tracking-[0.08em]", SEVERITY_TEXT[tone])}>
                  {row.severity}
                </span>
                <span className="font-mono text-foreground text-xs tabular-nums">
                  {formatBountyAmount(row, table.currency)}
                </span>
              </li>
            );
          })}
        </ul>
      </CardContent>
    </Card>
  );
}

function StatsTab({ programId, bountyTable }: { programId: number; bountyTable?: ProgramBountyTable | null }) {
  const [series, setSeries] = React.useState<ProgramStatsPoint[]>([]);
  const [loading, setLoading] = React.useState(true);

  React.useEffect(() => {
    let cancelled = false;
    api.programs
      .stats(programId, 90)
      .then((result) => {
        if (!cancelled) setSeries(result.series ?? []);
      })
      .catch((e) => {
        if (!cancelled) toast.error(`Failed to load stats: ${(e as Error).message}`);
      })
      .finally(() => {
        if (!cancelled) setLoading(false);
      });
    return () => {
      cancelled = true;
    };
  }, [programId]);

  const ordered = React.useMemo(
    () => [...series].sort((a, b) => new Date(a.captured_at).getTime() - new Date(b.captured_at).getTime()),
    [series],
  );

  const chartData = ordered.map((point) => ({
    label: fmtShortDate(point.captured_at),
    reports: point.payload?.reports_received_90d ?? 0,
    resolved: point.payload?.resolved_report_count ?? 0,
    bounty: point.payload?.average_bounty_upper ?? 0,
    response: point.payload?.first_response_days ?? 0,
  }));

  const latest = ordered.at(-1);
  const severityMix = latest?.payload?.severity_mix ?? [];
  const maxSeverityReports = severityMix.reduce((max, row) => Math.max(max, row.reports), 0);

  if (loading) {
    return (
      <div className="space-y-2">
        <Skeleton className="h-48 w-full" />
        <Skeleton className="h-40 w-full" />
      </div>
    );
  }

  if (ordered.length === 0) {
    return (
      <Card>
        <CardContent className="space-y-1.5 py-8 text-center">
          <p className="font-medium text-sm">No stats captured yet</p>
          <p className="mx-auto max-w-lg text-muted-foreground text-xs leading-relaxed">
            HackerOne public stats are read on each full program poll, so this chart fills in after the next poll of
            this program completes.
          </p>
        </CardContent>
      </Card>
    );
  }

  return (
    <div className="space-y-3">
      <Card>
        <CardHeader>
          <CardTitle className="text-sm">Reports</CardTitle>
          <CardDescription>Report volume and resolutions, one point per capture.</CardDescription>
        </CardHeader>
        <CardContent className="space-y-2">
          <ChartLegend config={ACTIVITY_CONFIG} />
          <ChartContainer config={ACTIVITY_CONFIG} className="h-[220px] w-full">
            <LineChart data={chartData} margin={{ top: 4, right: 8, bottom: 0, left: 0 }}>
              <ChartDefs config={ACTIVITY_CONFIG} prefix="reports" />
              <CartesianGrid vertical={false} stroke="var(--border)" />
              <XAxis
                dataKey="label"
                tickLine={false}
                axisLine={false}
                tick={{ fill: "currentColor", className: "text-muted-foreground text-[10px]" }}
                tickMargin={6}
                interval="preserveStartEnd"
              />
              <YAxis
                tickLine={false}
                axisLine={false}
                tick={{ fill: "currentColor", className: "text-muted-foreground text-[10px]" }}
                width={40}
                allowDecimals={false}
              />
              <ChartTooltip cursor={false} content={<ChartTooltipContent indicator="line" />} />
              <Line
                type="monotone"
                dataKey="reports"
                stroke="url(#grad-reports-reports)"
                strokeWidth={2}
                dot={false}
                activeDot={{ r: 3 }}
              />
              <Line
                type="monotone"
                dataKey="resolved"
                stroke="url(#grad-reports-resolved)"
                strokeWidth={2}
                dot={false}
                activeDot={{ r: 3 }}
              />
            </LineChart>
          </ChartContainer>
        </CardContent>
      </Card>

      <Card>
        <CardHeader>
          <CardTitle className="text-sm">Bounty and response time</CardTitle>
          <CardDescription>Average bounty upper bound and first response in days.</CardDescription>
        </CardHeader>
        <CardContent className="space-y-2">
          <ChartLegend config={RESPONSE_CONFIG} />
          <ChartContainer config={RESPONSE_CONFIG} className="h-[220px] w-full">
            <LineChart data={chartData} margin={{ top: 4, right: 8, bottom: 0, left: 0 }}>
              <ChartDefs config={RESPONSE_CONFIG} prefix="response" />
              <CartesianGrid vertical={false} stroke="var(--border)" />
              <XAxis
                dataKey="label"
                tickLine={false}
                axisLine={false}
                tick={{ fill: "currentColor", className: "text-muted-foreground text-[10px]" }}
                tickMargin={6}
                interval="preserveStartEnd"
              />
              <YAxis
                tickLine={false}
                axisLine={false}
                tick={{ fill: "currentColor", className: "text-muted-foreground text-[10px]" }}
                width={48}
              />
              <ChartTooltip
                cursor={false}
                content={
                  <ChartTooltipContent
                    indicator="line"
                    formatter={(value, name) => (
                      <div className="flex w-full items-center justify-between gap-4">
                        <span>{RESPONSE_CONFIG[name as keyof typeof RESPONSE_CONFIG]?.label ?? String(name)}</span>
                        <span className="font-mono font-semibold tabular-nums">
                          {name === "bounty" ? fmtMoney(Number(value)) : fmtNumber(Number(value), 1)}
                        </span>
                      </div>
                    )}
                  />
                }
              />
              <Line
                type="monotone"
                dataKey="bounty"
                stroke="url(#grad-response-bounty)"
                strokeWidth={2}
                dot={false}
                activeDot={{ r: 3 }}
              />
              <Line
                type="monotone"
                dataKey="response"
                stroke="url(#grad-response-response)"
                strokeWidth={2}
                dot={false}
                activeDot={{ r: 3 }}
              />
            </LineChart>
          </ChartContainer>
        </CardContent>
      </Card>

      <Card>
        <CardHeader>
          <CardTitle className="text-sm">Severity mix</CardTitle>
          <CardDescription>From the latest capture.</CardDescription>
        </CardHeader>
        <CardContent>
          {severityMix.length === 0 ? (
            <p className="text-muted-foreground text-xs">The latest capture has no severity breakdown.</p>
          ) : (
            <div className="space-y-2.5">
              {severityMix.map((row, index) => {
                const tone = severityTone(row.severity);
                const share = maxSeverityReports > 0 ? Math.round((row.reports / maxSeverityReports) * 100) : 0;
                return (
                  <div key={row.severity}>
                    <div className="flex flex-wrap items-baseline justify-between gap-2">
                      <span className={cn("font-mono text-[10px] uppercase tracking-[0.08em]", SEVERITY_TEXT[tone])}>
                        {row.severity}
                      </span>
                      <span className="font-mono text-[10px] text-foreground/85 tabular-nums">
                        {fmtNumber(row.reports)} reports
                        {typeof row.average_bounty === "number" && row.average_bounty > 0
                          ? `, avg ${fmtMoney(row.average_bounty)}`
                          : ""}
                      </span>
                    </div>
                    <div className="mt-1 h-1.5 overflow-hidden rounded-full bg-muted">
                      <div
                        className={cn("bar-fill-x h-full rounded-full", SEVERITY_BAR[tone])}
                        style={
                          {
                            "--bar-w": `${share}%`,
                            "--bar-delay": `${Math.min(index, 6) * 60}ms`,
                          } as React.CSSProperties
                        }
                      />
                    </div>
                  </div>
                );
              })}
            </div>
          )}
        </CardContent>
      </Card>

      <BountyTableCard table={bountyTable ?? {}} />
    </div>
  );
}

function PolicyTab({ reportPolicy }: { reportPolicy: string }) {
  if (!labelKey(reportPolicy)) {
    return (
      <Card>
        <CardContent className="space-y-1.5 py-8 text-center">
          <p className="font-medium text-sm">No policy text captured yet</p>
          <p className="mx-auto max-w-lg text-muted-foreground text-xs leading-relaxed">
            The program&apos;s public policy appears here after the next full poll reads it.
          </p>
        </CardContent>
      </Card>
    );
  }
  return (
    <Card>
      <CardContent className="max-h-[70vh] overflow-y-auto py-4">
        <div className="mb-3 flex justify-end">
          <CopyButton text={reportPolicy} label="Copy policy" successMessage="Policy Markdown copied" />
        </div>
        <Markdown text={reportPolicy} />
      </CardContent>
    </Card>
  );
}

function HuntScoreCard({ score }: { score: HuntScore | null }) {
  const topFactors = React.useMemo(
    () =>
      [...(score?.factors ?? [])]
        .filter((factor) => factor.points > 0)
        .sort((a, b) => b.points - a.points)
        .slice(0, 3),
    [score],
  );
  return (
    <Card className="h-fit">
      <CardHeader>
        <CardTitle className="text-sm">HuntScore</CardTitle>
        <CardDescription>Fresh scope, payout, competition, responsiveness and access shape.</CardDescription>
      </CardHeader>
      <CardContent>
        {!score ? (
          <p className="text-muted-foreground text-xs leading-relaxed">
            Score will appear after the first poll, once scope has been read at least once.
          </p>
        ) : (
          <div className="space-y-3">
            <div className="flex items-center gap-4">
              <RadialGauge
                value={score.value}
                size={96}
                strokeWidth={8}
                color={gaugeColor(score.band)}
                label={`HuntScore ${score.value} out of 100`}
              >
                <span className="font-semibold text-[22px] tabular-nums leading-none">{score.value}</span>
                <span className="mt-1 font-mono text-[8px] text-muted-foreground uppercase tracking-[0.1em]">
                  {BAND_LABEL[score.band] ?? score.band}
                </span>
              </RadialGauge>
              <div className="min-w-0 flex-1">
                <div className="flex flex-wrap items-baseline gap-2">
                  <span className="font-mono text-[10px] text-muted-foreground">/ 100</span>
                  <BandBadge band={score.band} />
                </div>
                {topFactors.length > 0 ? (
                  <ul className="mt-2 space-y-1.5">
                    {topFactors.map((factor) => {
                      const tone = factorTone(factor.points, factor.max_points);
                      return (
                        <li key={factor.name}>
                          <div className="flex items-baseline justify-between gap-2">
                            <span className="font-medium text-[11px]">{factor.name}</span>
                            <span className="font-mono text-[10px] tabular-nums">
                              <span className={FACTOR_TEXT[tone]}>{fmtPoints(factor.points)}</span>
                              <span className="text-muted-foreground"> / {fmtPoints(factor.max_points)}</span>
                            </span>
                          </div>
                          <p className="mt-0.5 text-[10px] text-muted-foreground leading-snug">{factor.reason}</p>
                        </li>
                      );
                    })}
                  </ul>
                ) : (
                  <p className="mt-2 text-[11px] text-muted-foreground leading-relaxed">
                    No scoring factor earned points in the current window.
                  </p>
                )}
              </div>
            </div>
            <ul className="space-y-2 border-t pt-3">
              {score.factors.map((factor, index) => {
                const tone = factorTone(factor.points, factor.max_points);
                return (
                  <li key={factor.name}>
                    <div className="flex items-baseline justify-between gap-2">
                      <span className="font-medium text-[11px]">{factor.name}</span>
                      <span className="font-mono text-[10px] tabular-nums">
                        <span className={FACTOR_TEXT[tone]}>{fmtPoints(factor.points)}</span>
                        <span className="text-muted-foreground"> / {fmtPoints(factor.max_points)}</span>
                      </span>
                    </div>
                    <div className="mt-1 h-1.5 w-full overflow-hidden rounded-full bg-muted">
                      <div
                        className={cn("bar-fill-x h-full rounded-full", FACTOR_BAR[tone])}
                        style={
                          {
                            "--bar-w": barWidth(factor.points, factor.max_points),
                            "--bar-delay": `${Math.min(index, 6) * 60}ms`,
                          } as React.CSSProperties
                        }
                      />
                    </div>
                    <p className="mt-1 text-[10px] text-muted-foreground leading-snug">{factor.reason}</p>
                  </li>
                );
              })}
            </ul>
          </div>
        )}
      </CardContent>
    </Card>
  );
}

function CompanyCard({
  company,
  companyId,
  programId,
  onOpen,
}: {
  company: { id: number; name: string } | null;
  companyId?: number | null;
  programId: number;
  onOpen: () => void;
}) {
  const [snapshot, setSnapshot] = React.useState<CompanyProgramDetail | null>(null);
  const [snapshotError, setSnapshotError] = React.useState<string | null>(null);
  const [refreshing, setRefreshing] = React.useState(false);

  const loadSnapshot = React.useCallback(() => {
    if (!company) {
      setSnapshot(null);
      return;
    }
    setSnapshotError(null);
    api
      .companyProgramDetail(company.id, programId)
      .then((detail) => {
        setSnapshot(detail);
      })
      .catch((e) => {
        setSnapshot(null);
        setSnapshotError((e as Error).message);
      });
  }, [company, programId]);

  React.useEffect(loadSnapshot, [loadSnapshot]);

  async function refresh() {
    setRefreshing(true);
    try {
      const result = await api.refreshCompanyProgram(programId);
      toast.success(
        `Snapshot refreshed: +${result.added} −${result.removed}, ${result.eligibility_changed} eligibility change(s)`,
      );
      loadSnapshot();
    } catch (e) {
      toast.error(`Failed to refresh the snapshot: ${(e as Error).message}`);
    } finally {
      setRefreshing(false);
    }
  }
  let body: React.ReactNode;
  if (company) {
    body = (
      <p className="text-xs leading-relaxed">
        Linked to{" "}
        <Link href="/function/assets" className="text-primary hover:underline">
          {company.name}
        </Link>
        .{" "}
        <Button variant="link" size="xs" className="h-auto p-0 align-baseline" onClick={onOpen}>
          Change link
        </Button>
      </p>
    );
  } else if (companyId) {
    body = (
      <p className="text-muted-foreground text-xs leading-relaxed">
        Linked to company #{companyId}, which is not readable here.{" "}
        <Link href="/function/assets" className="text-primary hover:underline">
          Open assets
        </Link>
      </p>
    );
  } else {
    body = (
      <>
        <p className="text-muted-foreground text-xs leading-relaxed">
          No company linked. Linking imports this program's scope as company scope rules.
        </p>
        <Button size="sm" variant="outline" onClick={onOpen}>
          <BuildingIcon aria-hidden="true" />
          Link to company
        </Button>
      </>
    );
  }
  return (
    <Card className="h-fit">
      <CardHeader>
        <CardTitle className="text-sm">Company</CardTitle>
        <CardDescription>Links this program to a company so its scope can seed asset ownership.</CardDescription>
      </CardHeader>
      <CardContent className="space-y-2">
        {body}
        {company && (
          <div className="space-y-1 border-t pt-2">
            <p className="text-muted-foreground text-xs">
              {snapshot
                ? `Program snapshot: ${snapshot.scope_total} scope rows, policy ${snapshot.program.policy_hash.slice(0, 8)}${snapshot.program.refreshed_at ? `, refreshed ${new Date(snapshot.program.refreshed_at).toLocaleString()}` : ""}`
                : snapshotError
                  ? `Could not read the snapshot: ${snapshotError}`
                  : "No program snapshot stored for this company yet."}
            </p>
            <Button size="sm" variant="outline" disabled={refreshing} onClick={() => void refresh()}>
              {refreshing ? "Refreshing..." : "Refresh snapshot"}
            </Button>
          </div>
        )}
      </CardContent>
    </Card>
  );
}

function CompanyDialog({
  open,
  onOpenChange,
  programId,
  programName,
  onLinked,
}: {
  open: boolean;
  programName?: string;
  onOpenChange: (open: boolean) => void;
  programId: number;
  onLinked: (result: ProgramCompanyResult) => void;
}) {
  const companySelectId = React.useId();
  const createNameId = React.useId();
  const importScopeId = React.useId();
  const [companies, setCompanies] = React.useState<Company[] | null>(null);
  const [companiesError, setCompaniesError] = React.useState<string | null>(null);
  const [selected, setSelected] = React.useState<string>("");
  // Pre-fill the new-company field with the program's own name: it is already the
  // obvious company name, and retyping it was pure friction.
  const [createName, setCreateName] = React.useState(programName ?? "");
  React.useEffect(() => {
    if (open) setCreateName(programName ?? "");
  }, [open, programName]);
  const [importScope, setImportScope] = React.useState(true);
  const [saving, setSaving] = React.useState(false);

  const loadCompanies = React.useCallback(() => {
    setCompaniesError(null);
    api
      .companies()
      .then((rows) => setCompanies(rows))
      .catch((e) => {
        setCompaniesError((e as Error).message);
        toast.error(`Failed to load companies: ${(e as Error).message}`);
      });
  }, []);

  React.useEffect(() => {
    if (open) loadCompanies();
  }, [open, loadCompanies]);

  async function submit() {
    const name = createName.trim();
    if (!name && !selected) {
      toast.error("Select a company or enter a new company name");
      return;
    }
    setSaving(true);
    try {
      const result = await api.programs.linkCompany(programId, {
        company_id: name ? undefined : Number(selected),
        create_name: name || undefined,
        import_scope: importScope,
      });
      const skipped = result.skipped?.length ?? 0;
      const errors = result.errors?.length ?? 0;
      const summary = `${result.imported} imported, ${skipped} skipped, ${result.invalid} invalid`;
      if (result.invalid > 0 || errors > 0) toast.warning(`Linked to company. ${summary}`);
      else toast.success(`Linked to company. ${summary}`);
      onLinked(result);
      onOpenChange(false);
    } catch (e) {
      toast.error(`Failed to link the company: ${(e as Error).message}`);
    } finally {
      setSaving(false);
    }
  }

  return (
    <Dialog open={open} onOpenChange={onOpenChange}>
      <DialogContent>
        <DialogHeader>
          <DialogTitle>Link program to a company</DialogTitle>
          <DialogDescription>
            Pick an existing company or create one. Scope import copies this program's current scope as company scope
            rules; duplicates are skipped.
          </DialogDescription>
        </DialogHeader>
        <FieldGroup>
          <Field>
            <FieldLabel htmlFor={companySelectId}>Existing company</FieldLabel>
            <Select value={selected || undefined} onValueChange={setSelected} disabled={saving || companies === null}>
              <SelectTrigger id={companySelectId} aria-label="Existing company">
                <SelectValue placeholder={companies === null ? "Loading companies..." : "Select a company"} />
              </SelectTrigger>
              <SelectContent>
                <SelectGroup>
                  {(companies ?? []).map((company) => (
                    <SelectItem key={company.id} value={String(company.id)}>
                      {company.name}
                    </SelectItem>
                  ))}
                </SelectGroup>
              </SelectContent>
            </Select>
            {companiesError && (
              <FieldDescription className="text-amber-800 dark:text-amber-300">
                Companies could not be read ({companiesError}).{" "}
                <Button variant="link" size="xs" className="h-auto p-0" onClick={loadCompanies}>
                  Retry
                </Button>
              </FieldDescription>
            )}
            {companies && companies.length === 0 && !companiesError && (
              <FieldDescription>No company exists yet. Create one below.</FieldDescription>
            )}
          </Field>
          <Field>
            <FieldLabel htmlFor={createNameId}>Or create a company</FieldLabel>
            <Input
              id={createNameId}
              value={createName}
              disabled={saving}
              placeholder="New company name"
              onChange={(e) => setCreateName(e.target.value)}
            />
            <FieldDescription>A new company is created and linked in one step when this is filled in.</FieldDescription>
          </Field>
          <Field orientation="horizontal">
            <Checkbox
              id={importScopeId}
              checked={importScope}
              onCheckedChange={(value) => setImportScope(value === true)}
              disabled={saving}
            />
            <FieldLabel htmlFor={importScopeId} className="font-normal">
              Import this program's scope as company scope rules
            </FieldLabel>
          </Field>
        </FieldGroup>
        <DialogFooter>
          <Button variant="outline" disabled={saving} onClick={() => onOpenChange(false)}>
            Cancel
          </Button>
          <Button disabled={saving} onClick={() => void submit()}>
            {saving ? <Spinner data-icon="inline-start" /> : null}
            {saving ? "Linking..." : "Link company"}
          </Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  );
}

function DetailSkeleton() {
  return (
    <div className="flex flex-1 flex-col gap-4">
      <Skeleton className="h-8 w-32" />
      <Skeleton className="h-24 w-full" />
      <div className="grid gap-4 lg:grid-cols-[minmax(0,1fr)_320px]">
        <Skeleton className="h-80 w-full" />
        <Skeleton className="h-80 w-full" />
      </div>
    </div>
  );
}

function ProgramDetailInner() {
  const searchParams = useSearchParams();
  const rawId = searchParams.get("id") ?? "";
  const programId = Number(rawId);
  const validId = rawId.trim() !== "" && Number.isInteger(programId) && programId > 0;

  const [data, setData] = React.useState<ProgramDetail | null>(null);
  const [loading, setLoading] = React.useState(validId);
  const [notFound, setNotFound] = React.useState(!validId);
  const [error, setError] = React.useState<string | null>(null);
  const [tab, setTab] = React.useState("scope");
  // The scope view and window live here so the header chip can open the Scope tab already filtered.
  const [scopeView, setScopeView] = React.useState<ScopeView>("all");
  const { since, setSince, ready: sinceReady } = useSinceWindow();
  const [companyOpen, setCompanyOpen] = React.useState(false);
  const [lastLink, setLastLink] = React.useState<ProgramCompanyResult | null>(null);
  const requestRef = React.useRef(0);
  const tabsRef = React.useRef<HTMLDivElement>(null);

  const load = React.useCallback(() => {
    if (!validId) {
      setNotFound(true);
      setLoading(false);
      return;
    }
    const request = ++requestRef.current;
    setLoading(true);
    api.programs
      .detail(programId)
      .then((result) => {
        if (request !== requestRef.current) return;
        setData(result);
        setNotFound(false);
        setError(null);
      })
      .catch((e: unknown) => {
        if (request !== requestRef.current) return;
        const message = (e as Error).message || "request failed";
        if (/not found|404/i.test(message)) {
          setNotFound(true);
        } else {
          setError(message);
          toast.error(`Failed to load the program: ${message}`);
        }
      })
      .finally(() => {
        if (request === requestRef.current) setLoading(false);
      });
  }, [programId, validId]);

  React.useEffect(() => {
    load();
  }, [load]);

  if (loading && !data) return <DetailSkeleton />;

  if (notFound) {
    return (
      <div className="flex flex-1 items-center justify-center p-6">
        <Card className="w-full max-w-md">
          <CardContent className="flex flex-col items-start gap-3 py-8 sm:items-center sm:text-center">
            <p className="font-medium text-sm">Program not found</p>
            <p className="text-muted-foreground text-xs leading-relaxed">
              {validId
                ? `No tracked program has id ${programId}. It may never have been polled, or it was removed on the platform.`
                : "The URL has no usable program id. Open a program from the list."}
            </p>
            <Button asChild size="sm" variant="outline">
              <Link href="/function/programs">
                <ArrowLeftIcon aria-hidden="true" />
                Back to programs
              </Link>
            </Button>
          </CardContent>
        </Card>
      </div>
    );
  }

  if (!data) {
    return (
      <div className="flex flex-1 items-center justify-center p-6">
        <Card className="w-full max-w-md">
          <CardContent className="flex flex-col items-start gap-3 py-8 sm:items-center sm:text-center">
            <p className="font-medium text-sm">Could not load the program</p>
            <p className="text-muted-foreground text-xs leading-relaxed">{error ?? "The request failed."}</p>
            <div className="flex flex-wrap gap-2">
              <Button size="sm" variant="outline" onClick={load}>
                Retry
              </Button>
              <Button asChild size="sm" variant="ghost">
                <Link href="/function/programs">Back to programs</Link>
              </Button>
            </div>
          </CardContent>
        </Card>
      </div>
    );
  }

  const program: Program = data.program;
  const score = program.score?.band ? program.score : null;
  const scope = data.scope ?? NO_SCOPE;
  const removedScope = data.removed_scope ?? NO_SCOPE;
  const freshScope = program.fresh_scope ?? 0;
  // A missing flag says nothing about how the program was found, so it keeps the neutral wording.
  let startedLabel = "First seen";
  if (program.baseline === true) startedLabel = "Tracking began";
  else if (program.baseline === false) startedLabel = "Discovered";

  function showNewAssets() {
    setSince("7d");
    setScopeView("new");
    setTab("scope");
    tabsRef.current?.scrollIntoView({ block: "nearest" });
  }

  return (
    <div className="flex flex-1 flex-col gap-4 md:gap-6">
      <div>
        <Button asChild variant="ghost" size="sm" className="-ml-2 text-muted-foreground">
          <Link href="/function/programs">
            <ArrowLeftIcon aria-hidden="true" />
            Programs
          </Link>
        </Button>
      </div>

      <Reveal delay={0}>
        <PageHeader
          size="compact"
          eyebrow="Assets / Program"
          title={program.name}
          status={
            <div className="flex flex-wrap items-center gap-2">
              <SubmissionBadge state={program.submission_state} />
              {program.private && (
                <span className="rounded-md border border-border bg-muted/40 px-1.5 py-0.5 font-mono text-[10px] text-muted-foreground uppercase tracking-[0.06em]">
                  private
                </span>
              )}
              {program.open_scope && (
                <span className="rounded-md border border-border bg-muted/40 px-1.5 py-0.5 font-mono text-[10px] text-muted-foreground uppercase tracking-[0.06em]">
                  open scope
                </span>
              )}
              {program.offers_bounties && (
                <span className="rounded-md border border-emerald-500/25 bg-emerald-500/10 px-1.5 py-0.5 font-mono text-[10px] text-emerald-700 uppercase tracking-[0.06em] dark:text-emerald-400">
                  bounties
                </span>
              )}
              {freshScope > 0 && (
                <button
                  type="button"
                  title="Show the assets added in the last 7 days"
                  onClick={showNewAssets}
                  className="inline-flex pointer-coarse:min-h-11 items-center rounded-md border border-emerald-500/25 bg-emerald-500/10 pointer-coarse:px-3 px-1.5 py-0.5 font-mono text-[10px] text-emerald-700 transition-colors hover:bg-emerald-500/20 active:bg-emerald-500/25 dark:text-emerald-400"
                >
                  {freshScope} new {pluralize(freshScope, "asset")} (7d)
                </button>
              )}
              <span className="font-mono text-[10px] text-muted-foreground">
                {program.handle} on <span className="text-[var(--ion)]">{data.platform_label}</span>
              </span>
            </div>
          }
          description={
            <span className="font-mono text-[11px]">
              {startedLabel} {fmtRel(program.first_seen_at)}
              {program.scopes_synced_at ? `, scope synced ${fmtRel(program.scopes_synced_at)}` : ""}
              {program.last_change_at ? `, last change ${fmtRel(program.last_change_at)}` : ""}
            </span>
          }
          actions={
            <Button asChild size="sm" variant="outline">
              <a href={programExternalUrl(program)} target="_blank" rel="noreferrer">
                View on {data.platform_label}
                <ArrowUpRightIcon aria-hidden="true" />
              </a>
            </Button>
          }
        />
      </Reveal>

      <Reveal delay={60} className="grid gap-4 lg:grid-cols-[minmax(0,1fr)_320px]">
        <Tabs ref={tabsRef} value={tab} onValueChange={setTab} className="min-w-0">
          <div className="overflow-x-auto">
            <TabsList>
              <TabsTrigger value="scope">Scope</TabsTrigger>
              <TabsTrigger value="history">History</TabsTrigger>
              <TabsTrigger value="score">HuntScore</TabsTrigger>
              <TabsTrigger value="stats">Stats</TabsTrigger>
              <TabsTrigger value="policy">Policy</TabsTrigger>
            </TabsList>
          </div>
          <TabsContent value="scope">
            <ScopeTab
              key={program.id}
              programId={program.id}
              programName={program.name}
              scope={scope}
              removedScope={removedScope}
              view={scopeView}
              onViewChange={setScopeView}
              since={since}
              onSinceChange={setSince}
              sinceReady={sinceReady}
            />
          </TabsContent>
          <TabsContent value="history">
            <HistoryTab key={program.id} programId={program.id} trackingStartedAt={program.first_seen_at} />
          </TabsContent>
          <TabsContent value="score">
            <ScoreTab score={score} />
          </TabsContent>
          <TabsContent value="stats">
            <StatsTab programId={program.id} bountyTable={program.bounty_table} />
          </TabsContent>
          <TabsContent value="policy">
            <PolicyTab reportPolicy={data.report_policy} />
          </TabsContent>
        </Tabs>

        <div className="flex flex-col gap-4 lg:sticky lg:top-16 lg:h-fit">
          <HuntScoreCard score={score} />
          <CompanyCard
            company={data.company}
            companyId={program.company_id}
            programId={program.id}
            onOpen={() => setCompanyOpen(true)}
          />
          {lastLink && (
            <Card>
              <CardContent className="space-y-1 py-3 text-[11px] text-muted-foreground">
                <p className="flex items-center gap-1.5 font-medium text-foreground">
                  <ShieldCheckIcon className="size-3.5" aria-hidden="true" />
                  Last company link
                </p>
                <p>
                  {lastLink.imported} imported, {lastLink.skipped?.length ?? 0} skipped, {lastLink.invalid} invalid.
                </p>
                {lastLink.errors?.[0] && (
                  <p className="break-words text-amber-800 dark:text-amber-300">
                    {lastLink.errors[0]}
                    {lastLink.errors.length > 1 ? ` and ${lastLink.errors.length - 1} more errors` : ""}
                  </p>
                )}
              </CardContent>
            </Card>
          )}
        </div>
      </Reveal>

      <CompanyDialog
        open={companyOpen}
        onOpenChange={setCompanyOpen}
        programId={program.id}
        programName={program.name}
        onLinked={(result) => {
          setLastLink(result);
          load();
        }}
      />
    </div>
  );
}

// useSearchParams must sit under a Suspense boundary for static export.
export default function ProgramDetailPage() {
  return (
    <React.Suspense fallback={null}>
      <ProgramDetailInner />
    </React.Suspense>
  );
}
