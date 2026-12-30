"use client";

import * as React from "react";

import Link from "next/link";

import {
  ArrowDownWideNarrowIcon,
  ArrowRightIcon,
  ArrowUpNarrowWideIcon,
  CameraIcon,
  ChevronDownIcon,
  ChevronLeftIcon,
  ChevronRightIcon,
  EraserIcon,
  FilterXIcon,
  ListChecksIcon,
  Loader2Icon,
  RadioTowerIcon,
  SearchIcon,
  Trash2Icon,
} from "lucide-react";
import { toast } from "sonner";

import { ContentValue } from "@/components/content/content-value";
import { EvidenceScreenshotDialog, type EvidenceScreenshotTarget } from "@/components/evidence-screenshot-dialog";
import { WorkerWaveGlyph } from "@/components/fx/animated-icons";
import { CountUp } from "@/components/fx/count-up";
import { LinkTrafficDialog } from "@/components/link-traffic-dialog";
import { PageHeader } from "@/components/page-header";
import { RecordsWorkspaceTabs } from "@/components/records-workspace-tabs";
import {
  AlertDialog,
  AlertDialogAction,
  AlertDialogCancel,
  AlertDialogContent,
  AlertDialogDescription,
  AlertDialogFooter,
  AlertDialogHeader,
  AlertDialogTitle,
} from "@/components/ui/alert-dialog";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card } from "@/components/ui/card";
import { Checkbox } from "@/components/ui/checkbox";
import { Input } from "@/components/ui/input";
import { Popover, PopoverContent, PopoverTrigger } from "@/components/ui/popover";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { Sheet, SheetContent, SheetDescription, SheetHeader, SheetTitle } from "@/components/ui/sheet";
import { SortableHead } from "@/components/ui/sortable-head";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui/tabs";
import { Tooltip, TooltipContent, TooltipTrigger } from "@/components/ui/tooltip";
import { usePolling } from "@/hooks/use-polling";
import { api } from "@/lib/api";
import { useStoredSortPreference } from "@/lib/sort-preference";
import type { TrafficDetail, TrafficExchange, TrafficHost, TrafficResp } from "@/lib/types";
import { cn } from "@/lib/utils";

import { ImportExchangeDialog } from "./_components/import-exchange-dialog";

function fmtTime(ts: string) {
  return new Date(ts).toLocaleString("en-US", {
    month: "2-digit",
    day: "2-digit",
    hour: "2-digit",
    minute: "2-digit",
    second: "2-digit",
  });
}

function fmtBytes(n: number) {
  if (n <= 0) return "0 B";
  // GB matters for the reclaimed-space figure a full purge reports; a capture-heavy
  // instance can hand back several.
  const units = ["B", "KB", "MB", "GB"];
  const i = Math.min(Math.floor(Math.log(n) / Math.log(1024)), units.length - 1);
  const v = n / 1024 ** i;
  return `${i === 0 ? v : v.toFixed(1)} ${units[i]}`;
}

function statusTone(status: number) {
  if (status >= 500) return "text-rose-700 [text-shadow:0_0_10px_rgb(255_56_96/0.5)] dark:text-rose-300";
  if (status >= 400) return "text-amber-700 [text-shadow:0_0_10px_rgb(255_154_61/0.45)] dark:text-amber-300";
  if (status >= 300) return "text-cyan-700 [text-shadow:0_0_10px_rgb(34_211_238/0.45)] dark:text-cyan-300";
  if (status >= 200) return "text-emerald-700 [text-shadow:0_0_10px_rgb(0_255_163/0.4)] dark:text-emerald-300";
  return "text-muted-foreground";
}

// Method chips share one shape and only vary by hue, so a column of them scans
// as a single instrument rather than a string of unrelated badges.
const METHOD_TONE: Record<string, string> = {
  GET: "border-emerald-400/40 bg-emerald-500/12 text-emerald-700 shadow-[0_0_10px_-2px_rgb(0_255_163/0.45)] dark:text-emerald-300",
  POST: "border-cyan-400/40 bg-cyan-500/12 text-cyan-700 shadow-[0_0_10px_-2px_rgb(34_211_238/0.5)] dark:text-cyan-300",
  PUT: "border-amber-400/45 bg-amber-500/12 text-amber-700 shadow-[0_0_10px_-2px_rgb(255_154_61/0.5)] dark:text-amber-300",
  PATCH:
    "border-violet-400/40 bg-violet-500/12 text-violet-700 shadow-[0_0_10px_-2px_rgb(168_85_247/0.5)] dark:text-violet-300",
  DELETE:
    "border-rose-400/40 bg-rose-500/12 text-rose-700 shadow-[0_0_10px_-2px_rgb(255_56_96/0.55)] dark:text-rose-300",
  HEAD: "border-fuchsia-400/40 bg-fuchsia-500/12 text-fuchsia-700 shadow-[0_0_10px_-2px_rgb(255_77_255/0.45)] dark:text-fuchsia-300",
  OPTIONS: "border-slate-500/25 bg-slate-500/10 text-slate-700 dark:text-slate-300",
};

function MethodBadge({ method }: { method: string }) {
  const value = method.toUpperCase();
  return (
    <span
      className={cn(
        "inline-flex shrink-0 items-center rounded-md border px-1.5 py-0.5 font-mono text-[10px] font-semibold leading-none tracking-[0.04em]",
        METHOD_TONE[value] ?? "border-border bg-muted text-muted-foreground",
      )}
    >
      {value || "n/a"}
    </span>
  );
}

// Status bands drive both the dots and the value colour in the summary strip.
const STATUS_SUMMARY = [
  {
    key: "2xx",
    dot: "bg-emerald-400 shadow-[0_0_6px_rgb(0_255_163/0.85)]",
    tone: "text-emerald-700 [text-shadow:0_0_10px_rgb(0_255_163/0.4)] dark:text-emerald-300",
  },
  {
    key: "3xx",
    dot: "bg-cyan-400 shadow-[0_0_6px_rgb(34_211_238/0.85)]",
    tone: "text-cyan-700 [text-shadow:0_0_10px_rgb(34_211_238/0.4)] dark:text-cyan-300",
  },
  {
    key: "4xx",
    dot: "bg-amber-400 shadow-[0_0_6px_rgb(255_154_61/0.85)]",
    tone: "text-amber-700 [text-shadow:0_0_10px_rgb(255_154_61/0.45)] dark:text-amber-300",
  },
  {
    key: "5xx",
    dot: "bg-rose-500 shadow-[0_0_6px_rgb(255_56_96/0.9)]",
    tone: "text-rose-700 [text-shadow:0_0_10px_rgb(255_56_96/0.5)] dark:text-rose-300",
  },
] as const;

function StripMetric({
  label,
  dot,
  value,
  hint,
  tone,
  active = false,
  onClick,
}: {
  label: string;
  dot?: string;
  value: React.ReactNode;
  hint?: React.ReactNode;
  tone?: string;
  active?: boolean;
  onClick?: () => void;
}) {
  const inner = (
    <>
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
    </>
  );

  if (onClick) {
    return (
      <button
        type="button"
        onClick={onClick}
        aria-pressed={active}
        className={cn(
          "flex min-w-0 cursor-pointer flex-col gap-1.5 bg-card px-3 py-2.5 text-left transition-colors hover:bg-muted/45 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-inset focus-visible:ring-ring sm:px-4",
          active && "bg-[var(--signal-soft)] shadow-[inset_0_-2px_0_var(--signal)]",
        )}
      >
        {inner}
      </button>
    );
  }

  return <div className="flex min-w-0 flex-col gap-1.5 bg-card px-3 py-2.5 sm:px-4">{inner}</div>;
}

// Older captures may predate Host persistence because net/http keeps Host
// outside Request.Header. Fill it for display while newly recorded traffic is
// fixed at the recorder layer as well.
function requestWithHost(raw: string, exchange: TrafficExchange): string {
  if (!raw.trim() || /^host\s*:/im.test(raw)) return raw;
  let host = exchange.host;
  try {
    host = new URL(exchange.url).host || host;
  } catch {
    // Relative or legacy URLs fall back to the indexed host.
  }
  const newline = raw.includes("\r\n") ? "\r\n" : "\n";
  const firstLineEnd = raw.indexOf(newline);
  if (firstLineEnd < 0) return `${raw}${newline}Host: ${host}`;
  return `${raw.slice(0, firstLineEnd + newline.length)}Host: ${host}${newline}${raw.slice(firstLineEnd + newline.length)}`;
}

// Fixed method set (server filters exact-match); avoids deriving options from a
// single page, which would only ever list the methods on that page.
const METHODS = ["GET", "POST", "PUT", "DELETE", "PATCH", "HEAD", "OPTIONS"];
const PAGE_SIZES = [25, 50, 100, 200];
type HostCountSortDirection = "asc" | "desc";

// Server-sortable columns. The list is sent to the backend verbatim as `sort`,
// which whitelists these same names, so keep them in sync with traffic.Page.
const SORT_FIELDS = ["ts", "status", "resp_len"] as const;
type SortField = (typeof SORT_FIELDS)[number];
const SORT_STORAGE_KEY = "traffic-sort";

// Status-class buckets for the filter dropdown; the value is sent as `status`,
// which the backend reads as either an exact code or an "Nxx" class band.
const STATUS_BUCKETS = ["2xx", "3xx", "4xx", "5xx"];

export default function TrafficPage() {
  const [selectedFlows, setSelectedFlows] = React.useState<Set<string>>(() => new Set());
  const [linking, setLinking] = React.useState(false);
  const [screenshotTarget, setScreenshotTarget] = React.useState<EvidenceScreenshotTarget | null>(null);
  const [page, setPage] = React.useState(0);
  const [size, setSize] = React.useState(50);
  const [host, setHost] = React.useState(""); // raw host input
  const [hostQ, setHostQ] = React.useState(""); // debounced → server
  const [query, setQuery] = React.useState(""); // raw free-text input
  const [queryQ, setQueryQ] = React.useState(""); // debounced → server
  const [method, setMethod] = React.useState("all");

  // Advanced filters (issue #177): response-body content, path, status class and
  // response-size range. Text inputs are debounced like host/query; the status
  // select applies immediately.
  const [body, setBody] = React.useState("");
  const [bodyQ, setBodyQ] = React.useState("");
  const [path, setPath] = React.useState("");
  const [pathQ, setPathQ] = React.useState("");
  const [statusFilter, setStatusFilter] = React.useState("all");
  const [respMin, setRespMin] = React.useState("");
  const [respMinQ, setRespMinQ] = React.useState("");
  const [respMax, setRespMax] = React.useState("");
  const [respMaxQ, setRespMaxQ] = React.useState("");
  const [sort, setSort] = useStoredSortPreference<SortField>(SORT_STORAGE_KEY, SORT_FIELDS, "ts", "desc");
  const [advancedOpen, setAdvancedOpen] = React.useState(false);

  const [traffic, setTraffic] = React.useState<TrafficResp | null>(null);
  const [selected, setSelected] = React.useState<TrafficExchange | null>(null);
  const [detail, setDetail] = React.useState<TrafficDetail | null>(null);
  const [detailLoading, setDetailLoading] = React.useState(false);

  const [hosts, setHosts] = React.useState<TrafficHost[]>([]); // target picker
  const [selectedHosts, setSelectedHosts] = React.useState<string[]>([]); // checked in picker
  const [pickerOpen, setPickerOpen] = React.useState(false);
  const [hostCountSortDirection, setHostCountSortDirection] = React.useState<HostCountSortDirection>("desc");

  const [deleteMode, setDeleteMode] = React.useState<"filter" | "selected" | "all" | null>(null); // null = dialog closed
  const [deleting, setDeleting] = React.useState(false);
  const [reloadTick, setReloadTick] = React.useState(0); // manual refetch trigger

  // Debounce both filters so we don't refetch on every keystroke.
  React.useEffect(() => {
    const t = setTimeout(() => setHostQ(host.trim()), 300);
    return () => clearTimeout(t);
  }, [host]);
  React.useEffect(() => {
    const t = setTimeout(() => setQueryQ(query.trim()), 300);
    return () => clearTimeout(t);
  }, [query]);
  React.useEffect(() => {
    const t = setTimeout(() => setBodyQ(body.trim()), 300);
    return () => clearTimeout(t);
  }, [body]);
  React.useEffect(() => {
    const t = setTimeout(() => setPathQ(path.trim()), 300);
    return () => clearTimeout(t);
  }, [path]);
  React.useEffect(() => {
    const t = setTimeout(() => setRespMinQ(respMin.trim()), 300);
    return () => clearTimeout(t);
  }, [respMin]);
  React.useEffect(() => {
    const t = setTimeout(() => setRespMaxQ(respMax.trim()), 300);
    return () => clearTimeout(t);
  }, [respMax]);

  const hasAdvancedFilter = Boolean(bodyQ || pathQ || respMinQ || respMaxQ) || statusFilter !== "all";
  const activeAdvancedCount =
    Number(Boolean(bodyQ)) +
    Number(Boolean(pathQ)) +
    Number(Boolean(respMinQ)) +
    Number(Boolean(respMaxQ)) +
    Number(statusFilter !== "all");
  const resetAdvancedFilters = () => {
    setBody("");
    setBodyQ("");
    setPath("");
    setPathQ("");
    setStatusFilter("all");
    setRespMin("");
    setRespMinQ("");
    setRespMax("");
    setRespMaxQ("");
  };

  // Any filter/size/sort change resets to the first page.
  // biome-ignore lint/correctness/useExhaustiveDependencies: these values intentionally trigger a page reset.
  React.useEffect(() => {
    setPage(0);
  }, [hostQ, queryQ, method, size, bodyQ, pathQ, statusFilter, respMinQ, respMaxQ, sort]);

  // Load the current page. Auto-refresh only on page 0 (newest) so paging back
  // through history isn't yanked out from under the user. The one-shot effect
  // preserves immediate loads on filter/page/reloadTick changes; the 5s
  // auto-refresh runs on the shared usePolling engine (FE-6).
  const loadPage = React.useCallback(() => {
    api
      .traffic(page, size, hostQ, method, queryQ, {
        body: bodyQ,
        path: pathQ,
        status: statusFilter,
        respMin: respMinQ,
        respMax: respMaxQ,
        sort: sort.field,
        order: sort.direction,
      })
      .then((r) => {
        setTraffic(r);
      })
      .catch(() => {
        // Keep the last successful snapshot during transient refresh failures.
      });
    api
      .trafficHosts()
      .then((r) => {
        setHosts(r.hosts ?? []);
      })
      .catch(() => {
        // Keep the last successful host list during transient refresh failures.
      });
  }, [page, size, hostQ, method, queryQ, bodyQ, pathQ, statusFilter, respMinQ, respMaxQ, sort]);

  // biome-ignore lint/correctness/useExhaustiveDependencies: reloadTick is an explicit manual-refetch trigger.
  React.useEffect(() => {
    loadPage();
  }, [loadPage, reloadTick]);

  usePolling(
    async (signal) => {
      if (signal.aborted || page !== 0) return; // only auto-refresh the newest page
      loadPage();
    },
    { intervalMs: 5000, immediate: false, enabled: page === 0 },
  );

  // Delete traffic for the current host filter (substring) or the checked
  // hosts (exact batch), then refetch.
  const allSelected = hosts.length > 0 && hosts.every((h) => selectedHosts.includes(h.host));
  const sortedHosts = React.useMemo(
    () =>
      [...hosts].sort((a, b) => {
        const countOrder = hostCountSortDirection === "asc" ? a.count - b.count : b.count - a.count;
        return countOrder || a.host.localeCompare(b.host);
      }),
    [hosts, hostCountSortDirection],
  );

  // "Clear" for the unfiltered purge, "Delete" for the host-scoped ones — the dialog's
  // title and its confirm button both follow from which is in play.
  const deleteVerb = deleteMode === "all" ? "Clear" : "Delete";
  const deleteTitle = deleteMode
    ? {
        all: "Clear all traffic records?",
        selected: `Delete all traffic for the ${selectedHosts.length} selected hosts?`,
        filter: "Delete all traffic for this host?",
      }[deleteMode]
    : "";

  // `reclaimed` only comes back from the full purge; the host-scoped deletions
  // report the row count alone.
  const requestDelete = (mode: "filter" | "selected" | "all"): Promise<{ deleted: number; reclaimed?: number }> => {
    if (mode === "all") return api.trafficDeleteAll();
    if (mode === "selected") return api.trafficDeleteHosts(selectedHosts);
    return api.trafficDeleteHost(hostQ);
  };

  const confirmDelete = () => {
    if (!deleteMode) return;
    setDeleting(true);
    const mode = deleteMode;
    requestDelete(mode)
      .then((r) => {
        setDeleteMode(null);
        setSelected(null);
        setDetail(null);
        if (mode !== "filter") {
          setSelectedHosts([]);
          setPickerOpen(false);
        }
        if (mode === "all") {
          // Reclaimed space is the whole point of compacting an emptied index, so say so.
          const reclaimed = r.reclaimed ?? 0;
          const freed = reclaimed > 0 ? `, freed ${fmtBytes(reclaimed)} of storage` : "";
          toast.success(`Cleared ${r.deleted} traffic records${freed}`);
        }
        setPage(0);
        setReloadTick((t) => t + 1);
      })
      .catch((e) => {
        // Keep the confirmation open so the user can retry a failed deletion.
        const verb = mode === "all" ? "Clear" : "Delete";
        toast.error(`${verb} failed: ${(e as Error).message}`);
      })
      .finally(() => setDeleting(false));
  };

  // Lazy-load the raw request/response for the selected exchange.
  React.useEffect(() => {
    if (!selected) {
      setDetail(null);
      return;
    }
    let alive = true;
    setDetailLoading(true);
    setDetail(null);
    api
      .trafficExchange(selected.id)
      .then((d) => {
        if (alive) setDetail(d);
      })
      .catch(() => {
        if (alive) setDetail({ req: "(could not load message)", resp: "" });
      })
      .finally(() => {
        if (alive) setDetailLoading(false);
      });
    return () => {
      alive = false;
    };
  }, [selected]);

  // Toggle direction when re-clicking the active column, else sort the new column
  // newest/largest-first.
  const toggleSort = (field: SortField) =>
    setSort((prev) =>
      prev.field === field
        ? { field, direction: prev.direction === "asc" ? "desc" : "asc" }
        : { field, direction: "desc" },
    );

  const exchanges = React.useMemo(() => traffic?.exchanges ?? [], [traffic]);
  const total = traffic?.total ?? exchanges.length;
  const pageCount = Math.max(1, Math.ceil(total / size));
  const rangeStart = total === 0 ? 0 : page * size + 1;
  const rangeEnd = page * size + exchanges.length;

  // Counts describe this loaded page only: the strip stays honest about what is
  // on screen instead of implying numbers the server has not returned.
  const statusCounts = React.useMemo(() => {
    const counts: Record<string, number> = {};
    for (const meta of STATUS_SUMMARY) counts[meta.key] = 0;
    for (const exchange of exchanges) {
      if (exchange.status >= 500) counts["5xx"] += 1;
      else if (exchange.status >= 400) counts["4xx"] += 1;
      else if (exchange.status >= 300) counts["3xx"] += 1;
      else if (exchange.status >= 200) counts["2xx"] += 1;
    }
    return counts;
  }, [exchanges]);

  return (
    <div className="flex min-h-0 flex-1 flex-col gap-4">
      <PageHeader
        size="compact"
        eyebrow="Records / Traffic"
        title="Traffic"
        accent="capture"
        description="Every request captured across your hunts."
        actions={
          <div className="flex flex-wrap items-center gap-x-4 gap-y-2 text-xs text-muted-foreground">
            <ImportExchangeDialog onImported={() => setReloadTick((n) => n + 1)} />
            {traffic?.proxy && <span className="font-mono text-[11px]">{traffic.proxy}</span>}
            <span>
              <span className="tabular-nums text-foreground/80">{traffic?.count ?? 0}</span> records stored
            </span>
          </div>
        }
      />

      <RecordsWorkspaceTabs />

      {/* Summary strip: loaded-page counts only, so nothing here outruns the response. */}
      <Card className="gap-0 overflow-hidden py-0">
        <div className="grid grid-cols-3 gap-px bg-border/70 lg:grid-cols-6">
          <StripMetric
            label="Loaded"
            value={<CountUp value={traffic ? exchanges.length : null} />}
            hint={traffic ? `${total.toLocaleString()} matching` : undefined}
            active={statusFilter === "all"}
            onClick={statusFilter !== "all" ? () => setStatusFilter("all") : undefined}
          />
          {STATUS_SUMMARY.map((bucket) => {
            const count = statusCounts[bucket.key];
            const pct = exchanges.length > 0 ? Math.round((count / exchanges.length) * 100) : 0;
            const isSelected = statusFilter === bucket.key;
            return (
              <StripMetric
                key={bucket.key}
                label={bucket.key}
                dot={bucket.dot}
                value={<CountUp value={traffic ? count : null} />}
                hint={exchanges.length > 0 ? `${pct}% · click to filter` : undefined}
                tone={count > 0 ? bucket.tone : undefined}
                active={isSelected}
                onClick={() => setStatusFilter(isSelected ? "all" : bucket.key)}
              />
            );
          })}
          <StripMetric
            label="Capture"
            value={
              traffic === null ? (
                <span className="text-sm text-muted-foreground">n/a</span>
              ) : traffic.enabled ? (
                <span className="inline-flex items-center gap-1.5 text-sm text-ion">
                  <WorkerWaveGlyph active />
                  Recording
                </span>
              ) : (
                <span className="inline-flex items-center gap-1.5 text-sm text-muted-foreground">
                  <span aria-hidden="true" className="size-1.5 rounded-full bg-muted-foreground/60" />
                  Stopped
                </span>
              )
            }
            hint={traffic?.enabled ? "proxy live" : "proxy idle"}
          />
        </div>
        <div className="flex h-1.5 w-full gap-px bg-muted">
          {exchanges.length > 0
            ? STATUS_SUMMARY.map((bucket) => {
                const count = statusCounts[bucket.key];
                const pct = (count / exchanges.length) * 100;
                if (count === 0) return null;
                return (
                  <button
                    key={bucket.key}
                    type="button"
                    onClick={() => setStatusFilter(statusFilter === bucket.key ? "all" : bucket.key)}
                    title={`${bucket.key}: ${count} (${Math.round(pct)}%) — click to filter`}
                    className={cn(
                      bucket.dot,
                      "h-full cursor-pointer transition-[width,opacity] duration-300 hover:opacity-80",
                      statusFilter !== "all" && statusFilter !== bucket.key && "opacity-35",
                    )}
                    style={{ width: `${pct}%` }}
                    aria-label={`Filter ${bucket.key}: ${count} requests`}
                  />
                );
              })
            : null}
        </div>
      </Card>

      {/* Filter panel: one surface, a primary row that never wraps a control past the edge,
          and advanced filters that stay open on desktop but fold away on phones. */}
      <Card className="gap-0 py-0">
        <div className="grid grid-cols-2 items-center gap-2 p-3 md:grid-cols-[minmax(0,1fr)_10rem_8.5rem_8.5rem_7.5rem] md:p-4">
          <div className="relative col-span-2 md:col-span-1">
            <SearchIcon className="pointer-events-none absolute top-1/2 left-2.5 size-4 -translate-y-1/2 text-muted-foreground" />
            <Input
              placeholder="Search all (URL / method / type / status...)"
              aria-label="Search traffic"
              value={query}
              onChange={(e) => setQuery(e.target.value)}
              className="h-8 pl-8"
            />
          </div>
          <Input
            placeholder="host filter..."
            aria-label="Filter by host"
            value={host}
            onChange={(e) => setHost(e.target.value)}
            className="col-span-2 h-8 md:col-span-1"
          />
          <Select value={method} onValueChange={setMethod}>
            <SelectTrigger size="sm" className="h-8 w-full" aria-label="Filter by HTTP method">
              <SelectValue placeholder="Method" />
            </SelectTrigger>
            <SelectContent>
              <SelectItem value="all">All methods</SelectItem>
              {METHODS.map((m) => (
                <SelectItem key={m} value={m}>
                  {m}
                </SelectItem>
              ))}
            </SelectContent>
          </Select>
          <Select value={statusFilter} onValueChange={setStatusFilter}>
            <SelectTrigger size="sm" className="h-8 w-full" aria-label="Filter by status class">
              <SelectValue placeholder="Status" />
            </SelectTrigger>
            <SelectContent>
              <SelectItem value="all">All statuses</SelectItem>
              {STATUS_BUCKETS.map((s) => (
                <SelectItem key={s} value={s}>
                  {s}
                </SelectItem>
              ))}
            </SelectContent>
          </Select>
          <Select value={String(size)} onValueChange={(v) => setSize(Number(v))}>
            <SelectTrigger size="sm" className="col-span-2 h-8 w-full md:col-span-1" aria-label="Rows per page">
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
        </div>

        <div className="border-t">
          <div className="flex items-center justify-between gap-2 px-3 py-2 md:hidden">
            <Button
              variant="ghost"
              size="sm"
              className="h-8 px-2"
              aria-expanded={advancedOpen}
              aria-controls="traffic-advanced-filters"
              onClick={() => setAdvancedOpen((open) => !open)}
            >
              <ChevronDownIcon
                className={cn("size-3.5 transition-transform", advancedOpen && "rotate-180")}
                aria-hidden="true"
              />
              Advanced filters
              {activeAdvancedCount > 0 ? (
                <span className="ml-1 rounded bg-[var(--signal-soft)] px-1.5 py-0.5 font-mono text-[10px] tabular-nums text-signal">
                  {activeAdvancedCount}
                </span>
              ) : null}
            </Button>
            {hasAdvancedFilter ? (
              <Button variant="ghost" size="sm" className="h-8 px-2 text-xs" onClick={resetAdvancedFilters}>
                Clear
              </Button>
            ) : null}
          </div>

          <div
            id="traffic-advanced-filters"
            className={cn(
              "flex flex-wrap items-center gap-2 border-t px-3 py-2.5 md:border-t-0 md:px-4 md:py-3",
              !advancedOpen && "hidden md:flex",
            )}
          >
            <span className="hidden font-mono text-[9px] uppercase tracking-[0.14em] text-muted-foreground md:inline">
              Advanced filters
            </span>
            <div className="relative w-full sm:w-56">
              <Input
                placeholder="Response body (keyword, 3+ chars)"
                aria-label="Response body contains"
                value={body}
                onChange={(e) => setBody(e.target.value)}
                className="h-8"
              />
            </div>
            <div className="relative w-full sm:w-52">
              <Input
                placeholder="Path (e.g. /api/user/...)"
                aria-label="Path contains"
                value={path}
                onChange={(e) => setPath(e.target.value)}
                className="h-8"
              />
            </div>
            <div className="flex w-full items-center gap-1 text-xs text-muted-foreground sm:w-auto">
              <span className="shrink-0">Response length</span>
              <Input
                type="number"
                min={0}
                placeholder="Min (B)"
                aria-label="Minimum response length in bytes"
                value={respMin}
                onChange={(e) => setRespMin(e.target.value)}
                className="h-8 w-24"
              />
              <span aria-hidden="true">–</span>
              <Input
                type="number"
                min={0}
                placeholder="Max (B)"
                aria-label="Maximum response length in bytes"
                value={respMax}
                onChange={(e) => setRespMax(e.target.value)}
                className="h-8 w-24"
              />
            </div>
            {hasAdvancedFilter ? (
              <Button
                variant="ghost"
                size="sm"
                className="ml-auto hidden h-8 md:inline-flex"
                onClick={resetAdvancedFilters}
              >
                <FilterXIcon className="size-3.5" />
                Clear filters
              </Button>
            ) : null}
          </div>
        </div>
      </Card>

      {/* Selection and destructive actions sit apart from the filters they ignore. */}
      <div className="flex flex-wrap items-center gap-2">
        <Popover open={pickerOpen} onOpenChange={setPickerOpen}>
          <PopoverTrigger asChild>
            <Button variant="outline" size="sm" className="h-8">
              <ListChecksIcon className="size-3.5" />
              {selectedHosts.length > 0 ? `Select hosts (${selectedHosts.length})` : "Select hosts..."}
            </Button>
          </PopoverTrigger>
          <PopoverContent
            className="w-[calc(100vw-2rem)] p-0 data-open:animate-none data-closed:animate-none sm:w-80"
            align="start"
            collisionPadding={16}
          >
            <div className="flex items-center justify-between border-b px-3 py-2">
              <span className="text-xs font-medium text-muted-foreground">Bulk delete by host</span>
              <div className="flex items-center gap-1">
                {hosts.length > 0 && (
                  <Tooltip>
                    <TooltipTrigger asChild>
                      <Button
                        variant="ghost"
                        size="icon-xs"
                        onClick={() => setHostCountSortDirection((current) => (current === "desc" ? "asc" : "desc"))}
                        aria-label={
                          hostCountSortDirection === "desc"
                            ? "Packet count descending; click for ascending"
                            : "Packet count ascending; click for descending"
                        }
                      >
                        {hostCountSortDirection === "desc" ? <ArrowDownWideNarrowIcon /> : <ArrowUpNarrowWideIcon />}
                      </Button>
                    </TooltipTrigger>
                    <TooltipContent>
                      By packet count {hostCountSortDirection === "desc" ? "descending" : "ascending"}
                    </TooltipContent>
                  </Tooltip>
                )}
                {hosts.length > 0 && (
                  <Button
                    variant="ghost"
                    size="sm"
                    className="h-6 px-2 text-xs"
                    onClick={() => setSelectedHosts(allSelected ? [] : hosts.map((h) => h.host))}
                  >
                    {allSelected ? "Deselect all" : "Select all"}
                  </Button>
                )}
              </div>
            </div>
            <div className="max-h-64 overflow-y-auto">
              {hosts.length === 0 ? (
                <div className="px-3 py-6 text-center text-xs text-muted-foreground">No traffic records yet</div>
              ) : (
                sortedHosts.map((h, index) => (
                  <label
                    key={h.host}
                    htmlFor={`traffic-host-${index}`}
                    className="flex cursor-pointer items-center gap-2 px-3 py-1.5 text-xs hover:bg-accent"
                  >
                    <Checkbox
                      id={`traffic-host-${index}`}
                      checked={selectedHosts.includes(h.host)}
                      onCheckedChange={() =>
                        setSelectedHosts((prev) =>
                          prev.includes(h.host) ? prev.filter((x) => x !== h.host) : [...prev, h.host],
                        )
                      }
                    />
                    <span className="truncate font-mono">{h.host}</span>
                    <span className="ml-auto shrink-0 tabular-nums text-muted-foreground">{h.count}</span>
                  </label>
                ))
              )}
            </div>
            <div className="border-t p-2">
              <Button
                variant="destructive"
                size="sm"
                className="w-full"
                disabled={selectedHosts.length === 0}
                onClick={() => {
                  setDeleteMode("selected");
                  setPickerOpen(false);
                }}
              >
                Delete selected ({selectedHosts.length})
              </Button>
            </div>
          </PopoverContent>
        </Popover>
        <Button
          variant="destructive"
          size="sm"
          className="h-8"
          disabled={!hostQ || deleting}
          title={hostQ ? undefined : "Select a host on the left or type a host first"}
          onClick={() => setDeleteMode("filter")}
        >
          <Trash2Icon className="size-3.5" />
          Delete this host
        </Button>
        {/* Outline rather than a second destructive button: this one ignores every
            filter, so it must not look one mis-click away from "Delete this host". */}
        <Button
          variant="outline"
          size="sm"
          className="h-8 text-destructive hover:bg-destructive/10 hover:text-destructive"
          disabled={!traffic?.count || deleting}
          title={traffic?.count ? "Delete all traffic and compact storage" : "No traffic records right now"}
          onClick={() => setDeleteMode("all")}
        >
          <EraserIcon className="size-3.5" />
          Clear all
        </Button>
        <div className="ml-auto flex flex-wrap items-center gap-2">
          <span className="text-xs tabular-nums text-muted-foreground">{selectedFlows.size} selected</span>
          <Button
            variant="outline"
            size="sm"
            className="h-8"
            disabled={selectedFlows.size === 0}
            onClick={() => setLinking(true)}
          >
            Link to finding
          </Button>
          {selectedFlows.size > 0 ? (
            <Button variant="ghost" size="sm" className="h-8" onClick={() => setSelectedFlows(new Set())}>
              Clear selection
            </Button>
          ) : null}
        </div>
      </div>

      {/* History table */}
      <div className="flex min-h-0 flex-1 flex-col">
        <Card className="flex min-h-0 flex-1 flex-col overflow-hidden py-0">
          <div className="max-h-[calc(100dvh-26rem)] min-h-[16rem] flex-1 overflow-auto">
            <Table className="min-w-[64rem]">
              <TableHeader className="sticky top-0 z-10 bg-card [&_button]:font-mono [&_button]:text-[10px] [&_button]:uppercase [&_button]:tracking-[0.1em] [&_th]:font-mono [&_th]:text-[10px] [&_th]:uppercase [&_th]:tracking-[0.1em] [&_th]:text-muted-foreground">
                <TableRow>
                  <TableHead className="w-10">
                    <Checkbox
                      aria-label="Select traffic on this page"
                      checked={exchanges.length > 0 && exchanges.every((e) => selectedFlows.has(e.id))}
                      onCheckedChange={(checked) =>
                        setSelectedFlows((previous) => {
                          const next = new Set(previous);
                          for (const e of exchanges) {
                            if (checked === true) next.add(e.id);
                            else next.delete(e.id);
                          }
                          return next;
                        })
                      }
                    />
                  </TableHead>
                  <SortableHead
                    field="ts"
                    label="Time"
                    activeField={sort.field}
                    direction={sort.direction}
                    onSort={toggleSort}
                    className="w-36"
                  />
                  <TableHead className="w-44">host</TableHead>
                  <TableHead className="w-20">Method</TableHead>
                  <TableHead>URL</TableHead>
                  <SortableHead
                    field="status"
                    label="Status"
                    activeField={sort.field}
                    direction={sort.direction}
                    onSort={toggleSort}
                    className="w-20"
                  />
                  <TableHead className="w-36">content-type</TableHead>
                  <SortableHead
                    field="resp_len"
                    label="Response length"
                    activeField={sort.field}
                    direction={sort.direction}
                    onSort={toggleSort}
                    align="right"
                    className="w-24 text-right"
                  />
                </TableRow>
              </TableHeader>
              <TableBody>
                {exchanges.map((e) => (
                  <TableRow
                    key={e.id}
                    className={cn(
                      "cursor-pointer transition-colors hover:bg-muted/40",
                      selected?.id === e.id && "bg-[var(--signal-soft)] hover:bg-[var(--signal-soft)]",
                    )}
                    onClick={() => setSelected(e)}
                  >
                    <TableCell>
                      <Checkbox
                        aria-label={`Select traffic ${e.id}`}
                        checked={selectedFlows.has(e.id)}
                        onClick={(event) => event.stopPropagation()}
                        onCheckedChange={(checked) =>
                          setSelectedFlows((previous) => {
                            const next = new Set(previous);
                            if (checked === true) next.add(e.id);
                            else next.delete(e.id);
                            return next;
                          })
                        }
                      />
                    </TableCell>
                    <TableCell className="text-xs text-muted-foreground tabular-nums">{fmtTime(e.ts)}</TableCell>
                    <TableCell className="font-mono text-xs">{e.host}</TableCell>
                    <TableCell>
                      <MethodBadge method={e.method} />
                    </TableCell>
                    <TableCell className="max-w-0">
                      <span className="block truncate font-mono text-xs">{e.url}</span>
                    </TableCell>
                    <TableCell>
                      <span
                        className={cn(
                          "inline-flex items-center gap-1.5 font-mono text-xs font-semibold tabular-nums",
                          statusTone(e.status),
                        )}
                      >
                        <span aria-hidden="true" className="size-1.5 rounded-full bg-current" />
                        {e.status}
                      </span>
                    </TableCell>
                    <TableCell className="text-xs text-muted-foreground">{e.content_type}</TableCell>
                    <TableCell className="text-right text-xs tabular-nums">{fmtBytes(e.resp_len)}</TableCell>
                  </TableRow>
                ))}
                {exchanges.length === 0 && (
                  <TableRow className="hover:bg-transparent">
                    <TableCell colSpan={8} className="whitespace-normal py-0">
                      {traffic === null ? (
                        <div className="flex items-center justify-center gap-2 py-14 text-xs text-muted-foreground">
                          <Loader2Icon className="size-4 animate-spin" aria-hidden="true" />
                          Loading traffic...
                        </div>
                      ) : (
                        <div className="mx-auto flex max-w-md flex-col items-center gap-2.5 px-4 py-12 text-center">
                          <span className="flex size-10 items-center justify-center rounded-xl bg-muted text-muted-foreground">
                            {traffic.enabled ? (
                              <FilterXIcon className="size-4" aria-hidden="true" />
                            ) : (
                              <RadioTowerIcon className="size-4" aria-hidden="true" />
                            )}
                          </span>
                          <p className="text-sm font-medium text-foreground">
                            {!traffic.enabled
                              ? "Capture is off"
                              : (traffic.count ?? 0) === 0
                                ? "Waiting for traffic"
                                : "No requests match these filters"}
                          </p>
                          <p className="text-xs leading-relaxed text-muted-foreground">
                            {!traffic.enabled
                              ? "The capture proxy is stopped, so nothing new is recorded. Turn it on in Settings and requests will land here within seconds."
                              : (traffic.count ?? 0) === 0
                                ? "The proxy is recording. New requests appear here as soon as a hunt or tool sends one."
                                : "Widen the search, host, method, status, or response length filters to see more of the loaded capture."}
                          </p>
                          {!traffic.enabled ? (
                            <Button asChild variant="outline" size="sm" className="mt-1">
                              <Link href="/system/settings">
                                Open capture settings
                                <ArrowRightIcon className="size-3.5" aria-hidden="true" />
                              </Link>
                            </Button>
                          ) : null}
                        </div>
                      )}
                    </TableCell>
                  </TableRow>
                )}
              </TableBody>
            </Table>
          </div>
          <div className="flex flex-wrap items-center justify-between gap-2 border-t px-3 py-2 text-xs text-muted-foreground md:px-4">
            <span>
              <span className="font-mono tabular-nums text-foreground/80">
                {rangeStart}–{rangeEnd}
              </span>{" "}
              of <span className="font-mono tabular-nums text-foreground/80">{total}</span> matching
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
                {page + 1} / {pageCount}
              </span>
              <Button
                variant="outline"
                size="icon"
                className="size-7"
                disabled={page + 1 >= pageCount}
                aria-label="Next page"
                onClick={() => setPage((p) => Math.min(pageCount - 1, p + 1))}
              >
                <ChevronRightIcon />
              </Button>
            </div>
          </div>
        </Card>
      </div>

      {linking ? (
        <LinkTrafficDialog
          trafficIds={[...selectedFlows]}
          onClose={() => setLinking(false)}
          onBound={() => setSelectedFlows(new Set())}
        />
      ) : null}
      <EvidenceScreenshotDialog target={screenshotTarget} onClose={() => setScreenshotTarget(null)} />
      <Sheet open={selected !== null} onOpenChange={(open) => !open && setSelected(null)}>
        <SheetContent className="w-full! max-w-none! gap-0 p-0 sm:w-[48rem]! sm:max-w-[48rem]!">
          {selected && (
            <>
              <SheetHeader className="border-b px-5 py-4">
                <div className="flex items-center gap-2 pr-8">
                  <MethodBadge method={selected.method} />
                  <Badge variant="secondary" className={cn("font-mono tabular-nums", statusTone(selected.status))}>
                    {selected.status}
                  </Badge>
                  <Button
                    variant="outline"
                    size="sm"
                    className="h-7 gap-1.5 text-xs"
                    onClick={() =>
                      setScreenshotTarget({
                        kind: "traffic",
                        trafficId: selected.id,
                        label: `${selected.method} ${selected.url} (${selected.status})`,
                      })
                    }
                  >
                    <CameraIcon className="size-3.5" />
                    Screenshot
                  </Button>
                  <span className="ml-auto text-xs text-muted-foreground tabular-nums">{fmtTime(selected.ts)}</span>
                </div>
                <SheetTitle className="break-all font-mono">{selected.host}</SheetTitle>
                <SheetDescription className="break-all font-mono">{selected.url}</SheetDescription>
              </SheetHeader>
              <Tabs defaultValue="request" className="min-h-0 flex-1 gap-0">
                <TabsList className="mx-5 mt-4 grid w-auto grid-cols-2">
                  <TabsTrigger value="request">Request</TabsTrigger>
                  <TabsTrigger value="response">Response</TabsTrigger>
                </TabsList>
                <TabsContent value="request" className="min-h-0 overflow-auto">
                  {detailLoading ? (
                    <div className="flex items-center gap-2 p-5 text-xs text-muted-foreground">
                      <Loader2Icon className="size-3.5 animate-spin" />
                      Loading message...
                    </div>
                  ) : (
                    <ContentValue text={requestWithHost(detail?.req ?? "", selected)} label="Captured request" />
                  )}
                </TabsContent>
                <TabsContent value="response" className="min-h-0 overflow-auto">
                  {detailLoading ? (
                    <div className="flex items-center gap-2 p-5 text-xs text-muted-foreground">
                      <Loader2Icon className="size-3.5 animate-spin" />
                      Loading message...
                    </div>
                  ) : (
                    <ContentValue text={detail?.resp ?? ""} label="Captured response" />
                  )}
                </TabsContent>
              </Tabs>
            </>
          )}
        </SheetContent>
      </Sheet>

      <AlertDialog
        open={deleteMode !== null}
        onOpenChange={(o) => {
          if (!o) setDeleteMode(null);
        }}
      >
        <AlertDialogContent>
          <AlertDialogHeader>
            <AlertDialogTitle>{deleteTitle}</AlertDialogTitle>
            <AlertDialogDescription>
              {deleteMode === "all" && (
                <>
                  Permanently deletes all <span className="font-semibold tabular-nums">{traffic?.count ?? 0}</span>{" "}
                  traffic records (raw requests/responses), ignoring the current filters. This cannot be undone. Traffic
                  evidence already linked to findings lives in a separate evidence store and is unaffected.
                  <br />
                  <span className="text-muted-foreground">
                    Clearing also compacts storage, returning index disk space to the system; traffic recording pauses
                    briefly meanwhile.
                  </span>
                </>
              )}
              {deleteMode === "selected" && (
                <>
                  Permanently deletes all traffic for{" "}
                  <span className="font-semibold tabular-nums">{selectedHosts.length}</span> hosts (
                  <span className="font-mono">
                    {selectedHosts.slice(0, 3).join(", ")}
                    {selectedHosts.length > 3 ? "..." : ""}
                  </span>
                  ), including raw requests and responses. This cannot be undone.
                </>
              )}
              {deleteMode === "filter" && (
                <>
                  Permanently deletes all traffic for hosts containing{" "}
                  <span className="font-mono font-semibold">{hostQ}</span> including raw requests and responses. This
                  cannot be undone.
                </>
              )}
            </AlertDialogDescription>
          </AlertDialogHeader>
          <AlertDialogFooter>
            <AlertDialogCancel disabled={deleting}>Cancel</AlertDialogCancel>
            <AlertDialogAction
              onClick={(e) => {
                e.preventDefault();
                confirmDelete();
              }}
              disabled={deleting}
              className="bg-destructive text-destructive-foreground hover:bg-destructive/90"
            >
              {deleting ? `${deleteVerb}...` : `Confirm ${deleteVerb}`}
            </AlertDialogAction>
          </AlertDialogFooter>
        </AlertDialogContent>
      </AlertDialog>
    </div>
  );
}
