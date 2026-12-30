"use client";

import * as React from "react";

import { BarChart3Icon, ChevronLeftIcon, ChevronRightIcon, Loader2Icon, SearchIcon, TerminalIcon } from "lucide-react";

import { ContentValue } from "@/components/content/content-value";
import { CountUp } from "@/components/fx/count-up";
import { PageHeader } from "@/components/page-header";
import { RecordsWorkspaceTabs } from "@/components/records-workspace-tabs";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card } from "@/components/ui/card";
import { Dialog, DialogContent, DialogDescription, DialogHeader, DialogTitle } from "@/components/ui/dialog";
import { Input } from "@/components/ui/input";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { Sheet, SheetContent, SheetDescription, SheetHeader, SheetTitle } from "@/components/ui/sheet";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { api } from "@/lib/api";
import type { CommandRecord, ToolStat } from "@/lib/types";
import { cn } from "@/lib/utils";

function fmtTime(ts: string) {
  return new Date(ts).toLocaleString("en-US", {
    month: "2-digit",
    day: "2-digit",
    hour: "2-digit",
    minute: "2-digit",
    second: "2-digit",
  });
}

// toolInput renders a tool's raw input for display. Bash's {"command":"..."} is
// unwrapped to the bare command; other tools show their pretty-printed JSON args.
function toolInput(raw: string): string {
  try {
    const obj = JSON.parse(raw);
    if (obj && typeof obj.command === "string") return obj.command;
    return JSON.stringify(obj, null, 2);
  } catch {
    /* not JSON */
  }
  return raw;
}

// truncate clips a string to maxLen characters.
function truncate(s: string, maxLen: number): string {
  const first = s.split("\n")[0]; // single-line preview
  if (first.length <= maxLen) return first;
  return first.slice(0, maxLen) + "...";
}

const PAGE_SIZES = [25, 50, 100];
const CMD_MAX_LEN = 80;

function RunStatusBadge({ failed }: { failed: boolean }) {
  return (
    <span
      className={cn(
        "inline-flex items-center gap-1.5 rounded-md border px-1.5 py-0.5 text-[10px] font-medium leading-none",
        failed
          ? "border-rose-400/40 bg-rose-500/12 text-rose-700 shadow-[0_0_12px_-2px_rgb(255_56_96/0.55)] dark:text-rose-300"
          : "border-emerald-400/40 bg-emerald-500/12 text-emerald-800 shadow-[0_0_12px_-2px_rgb(0_255_163/0.45)] dark:text-emerald-300",
      )}
    >
      <span
        aria-hidden="true"
        className={cn(
          "size-1.5 rounded-full",
          failed
            ? "bg-rose-500 shadow-[0_0_7px_rgb(255_56_96/0.9)]"
            : "bg-emerald-400 shadow-[0_0_7px_rgb(0_255_163/0.85)]",
        )}
      />
      {failed ? "Failed" : "OK"}
    </span>
  );
}

function StripMetric({
  label,
  dot,
  value,
  hint,
  tone,
}: {
  label: string;
  dot?: string;
  value: React.ReactNode;
  hint?: React.ReactNode;
  tone?: string;
}) {
  return (
    <div className="flex min-w-0 flex-col gap-1.5 bg-card px-3 py-2.5 sm:px-4">
      <span className="flex items-center gap-1.5 font-mono text-[9px] uppercase leading-none tracking-[0.14em] text-muted-foreground">
        {dot ? <span aria-hidden="true" className={cn("size-1.5 rounded-full", dot)} /> : null}
        {label}
      </span>
      <span
        className={cn(
          "flex min-w-0 items-baseline gap-1.5 text-[18px] font-semibold leading-none tracking-[-0.01em] tabular-nums",
          tone,
        )}
      >
        {value}
      </span>
      {hint ? <span className="truncate text-[10px] leading-none text-muted-foreground">{hint}</span> : null}
    </div>
  );
}

export default function CommandsPage() {
  const [page, setPage] = React.useState(0);
  const [size, setSize] = React.useState(50);
  const [query, setQuery] = React.useState("");
  const [queryQ, setQueryQ] = React.useState("");
  const [taskFilter, setTaskFilter] = React.useState("");

  const [commands, setCommands] = React.useState<CommandRecord[]>([]);
  const [total, setTotal] = React.useState(0);
  const [loading, setLoading] = React.useState(false);

  // Per-tool call counts, fetched only when the dialog opens (one extra aggregate query, not per page).
  const [statsOpen, setStatsOpen] = React.useState(false);
  const [stats, setStats] = React.useState<ToolStat[]>([]);
  const [statsLoading, setStatsLoading] = React.useState(false);

  // Selected execution is rendered in a right-side detail sheet.
  const [selected, setSelected] = React.useState<CommandRecord | null>(null);

  // Debounce search input.
  React.useEffect(() => {
    const t = setTimeout(() => setQueryQ(query.trim()), 300);
    return () => clearTimeout(t);
  }, [query]);

  // Reset page on filter change.
  // biome-ignore lint/correctness/useExhaustiveDependencies: every filter change intentionally resets pagination.
  React.useEffect(() => {
    setPage(0);
  }, [queryQ, taskFilter, size]);

  // Load data.
  React.useEffect(() => {
    let alive = true;
    setLoading(true);
    api
      .commands({ task: taskFilter || undefined, q: queryQ || undefined, page, size })
      .then((r) => {
        if (!alive) return;
        setCommands(r.commands ?? []);
        setTotal(r.total ?? 0);
      })
      .catch(() => {
        if (!alive) return;
        setCommands([]);
        setTotal(0);
      })
      .finally(() => alive && setLoading(false));
    return () => {
      alive = false;
    };
  }, [page, size, queryQ, taskFilter]);

  // Stats follow the filters and describe the same records as the table (without paging).
  React.useEffect(() => {
    if (!statsOpen) return;
    let alive = true;
    setStatsLoading(true);
    api
      .commandStats({ task: taskFilter || undefined, q: queryQ || undefined })
      .then((r) => alive && setStats(r.stats ?? []))
      .catch(() => alive && setStats([]))
      .finally(() => alive && setStatsLoading(false));
    return () => {
      alive = false;
    };
  }, [statsOpen, queryQ, taskFilter]);

  const statsTotal = stats.reduce((n, s) => n + s.total, 0);
  const statsErrors = stats.reduce((n, s) => n + s.errors, 0);
  const statsMax = stats.reduce((n, s) => Math.max(n, s.total), 0);
  const totalPages = Math.max(1, Math.ceil(total / size));
  const rangeStart = total === 0 ? 0 : page * size + 1;
  const rangeEnd = page * size + commands.length;

  // Summary describes the rows actually on screen; the overall total stays the
  // header hint so the two numbers cannot be mistaken for each other.
  const loaded = commands.length;
  const okCount = commands.reduce((n, cmd) => n + (cmd.is_error ? 0 : 1), 0);
  const failedCount = loaded - okCount;
  const errorRate = loaded > 0 ? (failedCount / loaded) * 100 : null;
  const hasRunFilter = Boolean(queryQ || taskFilter);

  return (
    <div className="flex min-h-0 flex-1 flex-col gap-4">
      {/* Header */}
      <PageHeader
        size="compact"
        eyebrow="Records / Tool runs"
        title="Tool runs"
        description="Every tool an agent invoked, with its input and terminal status."
      />

      <RecordsWorkspaceTabs />

      <Card className="gap-0 overflow-hidden py-0">
        <div className="grid grid-cols-2 gap-px bg-border/70 sm:grid-cols-4">
          <StripMetric
            label="Loaded"
            value={<CountUp value={loading && loaded === 0 ? null : loaded} />}
            hint={total > 0 ? `${total.toLocaleString()} total` : undefined}
          />
          <StripMetric
            label="OK"
            dot="bg-emerald-400 shadow-[0_0_7px_rgb(0_255_163/0.85)]"
            value={<CountUp value={loading && loaded === 0 ? null : okCount} />}
            tone={
              okCount > 0
                ? "text-emerald-800 [text-shadow:0_0_10px_rgb(0_255_163/0.4)] dark:text-emerald-300"
                : undefined
            }
          />
          <StripMetric
            label="Failed"
            dot="bg-rose-500"
            value={<CountUp value={loading && loaded === 0 ? null : failedCount} />}
            tone={failedCount > 0 ? "text-rose-700 dark:text-rose-400" : undefined}
          />
          <StripMetric
            label="Error rate"
            value={
              <CountUp
                value={loading && loaded === 0 ? null : errorRate}
                format={(n) => `${n.toFixed(1)}%`}
                fallback="n/a"
              />
            }
            tone={errorRate !== null && errorRate > 0 ? "text-rose-700 dark:text-rose-400" : undefined}
          />
        </div>
        <div className="flex h-1 w-full gap-px bg-muted" aria-hidden="true">
          {loaded > 0 ? (
            <>
              <div className="bg-emerald-500" style={{ width: `${(okCount / loaded) * 100}%` }} />
              <div className="bg-rose-500" style={{ width: `${(failedCount / loaded) * 100}%` }} />
            </>
          ) : null}
        </div>
      </Card>

      {/* Filters */}
      <Card className="gap-0 py-0">
        <div className="grid grid-cols-2 items-center gap-2 p-3 md:grid-cols-[minmax(0,1fr)_8rem_8rem_auto] md:p-4">
          <div className="relative col-span-2 md:col-span-1">
            <SearchIcon className="pointer-events-none absolute top-1/2 left-2.5 size-4 -translate-y-1/2 text-muted-foreground" />
            <Input
              placeholder="Search tool / params..."
              aria-label="Search tool runs"
              value={query}
              onChange={(e) => setQuery(e.target.value)}
              className="h-8 pl-8"
            />
          </div>
          <Input
            placeholder="Hunt ID"
            aria-label="Filter by hunt ID"
            className="h-8"
            value={taskFilter}
            onChange={(e) => setTaskFilter(e.target.value.replace(/\D/g, ""))}
          />
          <Select value={String(size)} onValueChange={(v) => setSize(Number(v))}>
            <SelectTrigger size="sm" className="h-8 w-full" aria-label="Rows per page">
              <SelectValue />
            </SelectTrigger>
            <SelectContent>
              {PAGE_SIZES.map((n) => (
                <SelectItem key={n} value={String(n)}>
                  {n} / page
                </SelectItem>
              ))}
            </SelectContent>
          </Select>

          <Button
            variant="outline"
            size="sm"
            className="col-span-2 h-8 w-full md:col-span-1 md:w-auto"
            onClick={() => setStatsOpen(true)}
          >
            <BarChart3Icon className="size-4" />
            Stats
          </Button>
        </div>
      </Card>

      {/* History table */}
      <div className="flex min-h-0 flex-col">
        <Card className="flex min-h-0 flex-col overflow-hidden py-0">
          <section
            className="max-h-[calc(100dvh-24rem)] min-h-[16rem] flex-1 overflow-auto"
            // biome-ignore lint/a11y/noNoninteractiveTabindex: the scroll region must be keyboard-focusable
            tabIndex={0}
            aria-label="Command history"
          >
            <Table
              className="min-w-[46rem]"
              containerProps={{ role: "region", tabIndex: 0, "aria-label": "Tool runs" }}
            >
              <TableHeader className="sticky top-0 z-10 bg-card [&_th]:font-mono [&_th]:text-[10px] [&_th]:uppercase [&_th]:tracking-[0.1em] [&_th]:text-muted-foreground">
                <TableRow>
                  <TableHead className="w-[130px]">Time</TableHead>
                  <TableHead className="w-[60px]">Hunt</TableHead>
                  <TableHead className="w-[90px]">Worker</TableHead>
                  <TableHead className="w-[110px]">Tool</TableHead>
                  <TableHead>Input</TableHead>
                  <TableHead className="w-[60px]">Status</TableHead>
                </TableRow>
              </TableHeader>
              <TableBody>
                {loading && commands.length === 0 ? (
                  <TableRow>
                    <TableCell colSpan={6} className="py-14 text-center">
                      <Loader2Icon className="mx-auto h-5 w-5 animate-spin text-muted-foreground" />
                    </TableCell>
                  </TableRow>
                ) : commands.length === 0 ? (
                  <TableRow className="hover:bg-transparent">
                    <TableCell colSpan={6} className="whitespace-normal py-0">
                      <div className="mx-auto flex max-w-md flex-col items-center gap-2.5 px-4 py-12 text-center">
                        <span className="flex size-10 items-center justify-center rounded-xl bg-muted text-muted-foreground">
                          <TerminalIcon className="size-4" aria-hidden="true" />
                        </span>
                        <p className="text-sm font-medium text-foreground">
                          {hasRunFilter ? "No tool runs match these filters" : "No tool runs yet"}
                        </p>
                        <p className="text-xs leading-relaxed text-muted-foreground">
                          {hasRunFilter
                            ? "Widen the search or clear the hunt ID to see runs outside the current filter."
                            : "Every tool call an agent makes is recorded here with its input and terminal status."}
                        </p>
                      </div>
                    </TableCell>
                  </TableRow>
                ) : (
                  commands.map((cmd) => (
                    <TableRow
                      key={cmd.id}
                      className={cn(
                        "cursor-pointer transition-colors hover:bg-muted/40",
                        selected?.id === cmd.id && "bg-[var(--signal-soft)] hover:bg-[var(--signal-soft)]",
                      )}
                      onClick={() => setSelected(cmd)}
                    >
                      <TableCell className="text-xs text-muted-foreground tabular-nums">
                        {fmtTime(cmd.created_at)}
                      </TableCell>
                      <TableCell className="text-xs font-mono text-muted-foreground">#{cmd.exploration_id}</TableCell>
                      <TableCell>
                        <Badge variant="outline" className="text-xs font-mono">
                          {cmd.worker || "-"}
                        </Badge>
                      </TableCell>
                      <TableCell>
                        <Badge variant="secondary" className="text-xs font-mono">
                          {cmd.tool || "-"}
                        </Badge>
                      </TableCell>
                      <TableCell className="max-w-0">
                        <code className="block truncate font-mono text-xs">
                          {truncate(toolInput(cmd.command), CMD_MAX_LEN)}
                        </code>
                      </TableCell>
                      <TableCell>
                        <RunStatusBadge failed={cmd.is_error} />
                      </TableCell>
                    </TableRow>
                  ))
                )}
              </TableBody>
            </Table>
          </section>
          <div className="flex flex-wrap items-center justify-between gap-2 border-t px-3 py-2 text-xs text-muted-foreground md:px-4">
            <span>
              <span className="font-mono tabular-nums text-foreground/80">
                {rangeStart}–{rangeEnd}
              </span>{" "}
              of <span className="font-mono tabular-nums text-foreground/80">{total}</span>
            </span>
            <div className="flex items-center gap-1.5">
              <Button
                variant="outline"
                size="icon"
                className="size-7"
                disabled={page <= 0}
                aria-label="Previous page"
                onClick={() => setPage((p) => Math.max(0, p - 1))}
              >
                <ChevronLeftIcon />
              </Button>
              <span className="px-1 font-mono text-[10px] tabular-nums">
                {page + 1} / {totalPages}
              </span>
              <Button
                variant="outline"
                size="icon"
                className="size-7"
                disabled={page + 1 >= totalPages}
                aria-label="Next page"
                onClick={() => setPage((p) => Math.min(totalPages - 1, p + 1))}
              >
                <ChevronRightIcon />
              </Button>
            </div>
          </div>
        </Card>
      </div>

      {/* Tool call stats: same records as the table (same filters, no paging) */}
      <Dialog open={statsOpen} onOpenChange={setStatsOpen}>
        <DialogContent className="sm:max-w-lg">
          <DialogHeader>
            <DialogTitle>Tool call stats</DialogTitle>
            <DialogDescription>
              {taskFilter || queryQ ? "All records under the current filters" : "All tool run records"}
              {stats.length > 0 && (
                <>
                  {" · "}
                  <span className="tabular-nums">{stats.length}</span> tools ·{" "}
                  <span className="tabular-nums">{statsTotal}</span> calls
                  {statsErrors > 0 && (
                    <>
                      {" · failed "}
                      <span className="tabular-nums text-red-600 dark:text-red-400">{statsErrors}</span>
                    </>
                  )}
                </>
              )}
            </DialogDescription>
          </DialogHeader>

          {statsLoading && stats.length === 0 ? (
            <div className="py-10 text-center">
              <Loader2Icon className="mx-auto h-5 w-5 animate-spin text-muted-foreground" />
            </div>
          ) : stats.length === 0 ? (
            <div className="py-10 text-center text-sm text-muted-foreground">No stats yet</div>
          ) : (
            <div className="-mr-2 max-h-[55vh] space-y-1 overflow-auto pr-2">
              {stats.map((s) => (
                <div key={s.tool} className="grid grid-cols-[minmax(0,1fr)_auto] items-center gap-3 rounded-md p-2">
                  <div className="min-w-0">
                    <div className="flex items-center gap-2">
                      <span className="truncate font-mono text-xs font-medium">{s.tool}</span>
                      {s.errors > 0 && (
                        <span className="text-[11px] tabular-nums text-red-600 dark:text-red-400">
                          Failed {s.errors}
                        </span>
                      )}
                    </div>
                    <div className="mt-1.5 h-1.5 overflow-hidden rounded-full bg-muted">
                      <div
                        className="h-full rounded-full bg-primary"
                        style={{ width: `${statsMax > 0 ? (s.total / statsMax) * 100 : 0}%` }}
                      />
                    </div>
                  </div>
                  <div className="text-right">
                    <div className="text-xs font-semibold tabular-nums">{s.total}</div>
                    <div className="text-[11px] tabular-nums text-muted-foreground">
                      {statsTotal > 0 ? ((s.total / statsTotal) * 100).toFixed(1) : "0.0"}%
                    </div>
                  </div>
                </div>
              ))}
            </div>
          )}
        </DialogContent>
      </Dialog>

      <Sheet open={selected !== null} onOpenChange={(open) => !open && setSelected(null)}>
        <SheetContent className="w-full! max-w-none! gap-0 p-0 sm:w-[46rem]! sm:max-w-[46rem]!">
          {selected && (
            <>
              <SheetHeader className="border-b px-5 py-4">
                <SheetTitle className="pr-8">Tool run details</SheetTitle>
                <SheetDescription>{fmtTime(selected.created_at)}</SheetDescription>
                <div className="flex flex-wrap items-center gap-2 pt-2">
                  <Badge variant="outline" className="text-xs font-mono">
                    #{selected.exploration_id}
                  </Badge>
                  <Badge variant="outline" className="text-xs font-mono">
                    {selected.worker || "-"}
                  </Badge>
                  <Badge variant="secondary" className="text-xs font-mono">
                    {selected.tool || "-"}
                  </Badge>
                  <RunStatusBadge failed={selected.is_error} />
                </div>
              </SheetHeader>
              <div className="grid min-h-0 flex-1 gap-4 overflow-y-auto px-5 py-4 lg:grid-rows-2 lg:gap-0 lg:divide-y lg:overflow-hidden">
                <div className="flex min-h-0 min-w-0 flex-col gap-2">
                  <div className="text-xs font-medium text-muted-foreground">Input</div>
                  <ContentValue text={toolInput(selected.command)} label="Command input" />
                </div>
                <div className="flex min-h-0 min-w-0 flex-col gap-2">
                  <div className="text-xs font-medium text-muted-foreground">Output</div>
                  <ContentValue text={selected.output || ""} label="Command output" />
                </div>
              </div>
            </>
          )}
        </SheetContent>
      </Sheet>
    </div>
  );
}
