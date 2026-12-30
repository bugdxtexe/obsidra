"use client";

import * as React from "react";

import {
  ChevronDownIcon,
  ChevronRightIcon,
  FingerprintIcon,
  KeyRoundIcon,
  LayersIcon,
  RefreshCwIcon,
  SearchIcon,
  SparklesIcon,
  XIcon,
} from "lucide-react";

import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Input } from "@/components/ui/input";
import { usePolling } from "@/hooks/use-polling";
import { api } from "@/lib/api";
import type { CanonicalHypothesis, CanonicalInput, CanonicalRoute, CanonicalSurfaceData } from "@/lib/types";
import { cn } from "@/lib/utils";

const METHOD_STYLES: Record<string, string> = {
  GET: "bg-emerald-500/15 text-emerald-700 shadow-[0_0_10px_-2px_rgb(0_255_163/0.5)] dark:text-emerald-300 border-emerald-400/40",
  POST: "bg-blue-500/15 text-blue-700 shadow-[0_0_10px_-2px_rgb(59_130_246/0.55)] dark:text-blue-300 border-blue-400/40",
  PUT: "bg-amber-500/15 text-amber-700 shadow-[0_0_10px_-2px_rgb(255_154_61/0.55)] dark:text-amber-300 border-amber-400/40",
  PATCH:
    "bg-violet-500/15 text-violet-700 shadow-[0_0_10px_-2px_rgb(168_85_247/0.55)] dark:text-violet-300 border-violet-400/40",
  DELETE:
    "bg-rose-500/15 text-rose-700 shadow-[0_0_10px_-2px_rgb(255_56_96/0.6)] dark:text-rose-300 border-rose-400/40",
  OPTIONS: "bg-slate-500/15 text-slate-700 dark:text-slate-300 border-slate-500/30",
};

const LOCATION_META: Record<string, { label: string; color: string; bar: string }> = {
  path: {
    label: "Path",
    color: "bg-violet-500/15 text-violet-700 dark:text-violet-300 border-violet-500/30",
    bar: "bg-gradient-to-r from-violet-500 to-fuchsia-400 shadow-[0_0_8px_rgb(168_85_247/0.55)]",
  },
  query: {
    label: "Query",
    color: "bg-cyan-500/15 text-cyan-700 dark:text-cyan-300 border-cyan-500/30",
    bar: "bg-gradient-to-r from-cyan-400 to-sky-500 shadow-[0_0_8px_rgb(34_211_238/0.55)]",
  },
  json_path: {
    label: "JSON body",
    color: "bg-blue-500/15 text-blue-700 dark:text-blue-300 border-blue-500/30",
    bar: "bg-gradient-to-r from-blue-500 to-violet-400 shadow-[0_0_8px_rgb(59_130_246/0.55)]",
  },
  form: {
    label: "Form",
    color: "bg-emerald-500/15 text-emerald-700 dark:text-emerald-300 border-emerald-500/30",
    bar: "bg-gradient-to-r from-emerald-400 to-teal-300 shadow-[0_0_8px_rgb(0_255_163/0.5)]",
  },
  header: {
    label: "Header",
    color: "bg-amber-500/15 text-amber-700 dark:text-amber-300 border-amber-500/30",
    bar: "bg-gradient-to-r from-amber-400 to-yellow-300 shadow-[0_0_8px_rgb(255_176_32/0.55)]",
  },
  cookie: {
    label: "Cookie",
    color: "bg-rose-500/15 text-rose-700 dark:text-rose-300 border-rose-500/30",
    bar: "bg-gradient-to-r from-rose-500 to-orange-400 shadow-[0_0_8px_rgb(255_56_96/0.6)]",
  },
  multipart: {
    label: "Multipart",
    color: "bg-teal-500/15 text-teal-700 dark:text-teal-300 border-teal-500/30",
    bar: "bg-gradient-to-r from-teal-300 to-cyan-400 shadow-[0_0_8px_rgb(45_212_191/0.55)]",
  },
  graphql_arg: {
    label: "GraphQL",
    color: "bg-fuchsia-500/15 text-fuchsia-700 dark:text-fuchsia-300 border-fuchsia-500/30",
    bar: "bg-gradient-to-r from-fuchsia-500 to-pink-400 shadow-[0_0_8px_rgb(255_77_255/0.55)]",
  },
  xml_path: {
    label: "XML",
    color: "bg-orange-500/15 text-orange-700 dark:text-orange-300 border-orange-500/30",
    bar: "bg-orange-500",
  },
};

type VectorFocus = "all" | "object_id" | "state_token" | "with_hypotheses";

export function CanonicalSurfaceCard({ taskId }: { taskId: string }) {
  const [data, setData] = React.useState<CanonicalSurfaceData | null>(null);
  const [loading, setLoading] = React.useState(false);
  const [methodFilter, setMethodFilter] = React.useState<string>("ALL");
  const [locationFilter, setLocationFilter] = React.useState<string | null>(null);
  const [vectorFocus, setVectorFocus] = React.useState<VectorFocus>("all");
  const [query, setQuery] = React.useState("");
  const [expandedRoutes, setExpandedRoutes] = React.useState<Set<number>>(new Set());

  const load = React.useCallback(
    async (manual = false) => {
      if (manual) setLoading(true);
      try {
        const res = await api.taskCanonicalSurface(taskId);
        setData(res);
      } catch {
        // Best-effort; retried on the next interval.
      } finally {
        if (manual) setLoading(false);
      }
    },
    [taskId],
  );

  usePolling(
    async (signal) => {
      if (signal.aborted) return;
      await load(false);
    },
    { intervalMs: 6000 },
  );

  const inputsByRoute = React.useMemo(() => {
    const map = new Map<number, CanonicalInput[]>();
    for (const inp of data?.inputs ?? []) {
      const list = map.get(inp.route_id);
      if (list) list.push(inp);
      else map.set(inp.route_id, [inp]);
    }
    return map;
  }, [data?.inputs]);

  const hypsByRoute = React.useMemo(() => {
    const map = new Map<number, CanonicalHypothesis[]>();
    for (const h of data?.hypotheses ?? []) {
      if (!h.route_id) continue;
      const list = map.get(h.route_id);
      if (list) list.push(h);
      else map.set(h.route_id, [h]);
    }
    return map;
  }, [data?.hypotheses]);

  const filteredRoutes = React.useMemo(() => {
    const routes = data?.routes ?? [];
    const q = query.trim().toLowerCase();
    return routes.filter((rt) => {
      const m = (rt.method || "GET").toUpperCase();
      if (methodFilter !== "ALL" && m !== methodFilter) return false;
      const rInputs = inputsByRoute.get(rt.id) ?? [];
      const rHyps = hypsByRoute.get(rt.id) ?? [];
      if (locationFilter && !rInputs.some((i) => i.location === locationFilter)) return false;
      if (vectorFocus === "object_id" && !rInputs.some((i) => i.is_object_id)) return false;
      if (vectorFocus === "state_token" && !rInputs.some((i) => i.is_state_token)) return false;
      if (vectorFocus === "with_hypotheses" && rHyps.length === 0) return false;
      if (!q) return true;
      if (
        rt.authority.toLowerCase().includes(q) ||
        rt.path_template.toLowerCase().includes(q) ||
        m.toLowerCase().includes(q)
      ) {
        return true;
      }
      if (rInputs.some((i) => i.param_name.toLowerCase().includes(q) || i.location.toLowerCase().includes(q))) {
        return true;
      }
      if (rHyps.some((h) => h.claim_summary.toLowerCase().includes(q) || h.vuln_class.toLowerCase().includes(q))) {
        return true;
      }
      return false;
    });
  }, [data?.routes, methodFilter, locationFilter, vectorFocus, query, inputsByRoute, hypsByRoute]);

  const summary = data?.summary;
  const totalRoutes = summary?.total_routes ?? 0;
  const routesTotal = summary?.routes_total ?? totalRoutes;
  const routesShown = summary?.routes_shown ?? totalRoutes;
  const totalInputs = summary?.total_inputs ?? 0;
  const objectIDs = summary?.object_id_inputs ?? 0;
  const stateTokens = summary?.state_token_inputs ?? 0;
  const openHyps = summary?.open_hypotheses ?? 0;
  const byLocation = summary?.by_location ?? {};
  const byMethod = summary?.by_method ?? {};

  const toggleExpand = (routeId: number) => {
    setExpandedRoutes((prev) => {
      const next = new Set(prev);
      if (next.has(routeId)) next.delete(routeId);
      else next.add(routeId);
      return next;
    });
  };

  const methods = ["ALL", ...Object.keys(byMethod).sort()];

  return (
    <Card>
      <CardHeader className="pb-3">
        <div className="flex flex-wrap items-start justify-between gap-2">
          <div>
            <CardTitle className="flex items-center gap-2 text-base">
              <LayersIcon className="size-4 text-primary" />
              Canonical Attack-Surface & Input Matrix
            </CardTitle>
            <CardDescription className="mt-0.5 text-xs">
              Normalized route templates (authority × method × path), typed input vectors across 9 parameter locations,
              and structured hypotheses.
            </CardDescription>
          </div>
          <div className="flex flex-wrap items-center gap-1.5 text-xs">
            <span className="rounded-md border bg-muted/40 px-2 py-0.5 font-mono tabular-nums">
              <strong>{routesTotal}</strong> routes
              {routesShown < routesTotal ? ` (${routesShown} shown)` : ""}
            </span>
            <span className="rounded-md border bg-muted/40 px-2 py-0.5 font-mono tabular-nums">
              <strong>{totalInputs}</strong> inputs
            </span>
            <Button
              size="sm"
              variant="ghost"
              className="h-6 px-2 text-xs"
              disabled={loading}
              onClick={() => void load(true)}
            >
              <RefreshCwIcon className={cn("size-3", loading && "animate-spin")} />
              Sync
            </Button>
          </div>
        </div>
      </CardHeader>

      <CardContent className="flex flex-col gap-3">
        {/* Proportional 9-location distribution bar */}
        {totalInputs > 0 && (
          <div className="flex flex-col gap-1.5">
            <div className="flex h-2 w-full overflow-hidden rounded-full bg-muted">
              {Object.entries(byLocation)
                .filter(([, count]) => count > 0)
                .sort((a, b) => b[1] - a[1])
                .map(([loc, count]) => {
                  const pct = Math.max(2, Math.round((count / totalInputs) * 100));
                  const meta = LOCATION_META[loc] ?? { label: loc, bar: "bg-primary", color: "" };
                  return (
                    <button
                      type="button"
                      key={loc}
                      onClick={() => setLocationFilter((cur) => (cur === loc ? null : loc))}
                      style={{ width: `${pct}%` }}
                      className={cn(
                        "h-full transition-all duration-300 hover:opacity-90",
                        meta.bar,
                        locationFilter && locationFilter !== loc && "opacity-25",
                      )}
                      title={`${meta.label}: ${count} input vectors (${pct}%) — click to filter`}
                    />
                  );
                })}
            </div>
            <div className="flex flex-wrap items-center gap-1.5">
              {Object.entries(byLocation)
                .filter(([, count]) => count > 0)
                .sort((a, b) => b[1] - a[1])
                .map(([loc, count]) => {
                  const meta = LOCATION_META[loc] ?? {
                    label: loc,
                    color: "bg-muted text-foreground border-border",
                    bar: "bg-primary",
                  };
                  const active = locationFilter === loc;
                  return (
                    <button
                      type="button"
                      key={loc}
                      onClick={() => setLocationFilter((cur) => (cur === loc ? null : loc))}
                      className={cn(
                        "inline-flex items-center gap-1.5 rounded-md border px-2 py-0.5 text-[11px] transition-all",
                        active
                          ? meta.color + " font-semibold ring-1 ring-primary/40"
                          : "bg-background hover:bg-accent/50",
                      )}
                    >
                      <span className={cn("size-2 rounded-full", meta.bar)} />
                      <span>{meta.label}</span>
                      <span className="text-muted-foreground font-mono text-[10px] tabular-nums">{count}</span>
                    </button>
                  );
                })}
            </div>
          </div>
        )}

        {/* Filter toolbar: Method chips + High-value vector focus + Search */}
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div className="flex flex-wrap items-center gap-1">
            {methods.map((m) => {
              const active = methodFilter === m;
              const count = m === "ALL" ? routesTotal : (byMethod[m] ?? 0);
              return (
                <button
                  type="button"
                  key={m}
                  onClick={() => setMethodFilter(m)}
                  className={cn(
                    "inline-flex h-6 items-center gap-1 rounded-md border px-2 font-mono text-[11px] transition-colors",
                    active
                      ? "border-primary bg-primary/15 text-primary font-semibold"
                      : "border-border bg-background text-muted-foreground hover:text-foreground",
                  )}
                >
                  <span>{m}</span>
                  <span className="text-[10px] opacity-75">{count}</span>
                </button>
              );
            })}
          </div>

          <div className="flex flex-wrap items-center gap-1.5">
            <button
              type="button"
              onClick={() => setVectorFocus((cur) => (cur === "object_id" ? "all" : "object_id"))}
              className={cn(
                "inline-flex h-6 items-center gap-1 rounded-md border px-2 text-[11px] font-medium transition-colors",
                vectorFocus === "object_id"
                  ? "border-amber-500/50 bg-amber-500/15 text-amber-700 dark:text-amber-300"
                  : "border-border bg-background text-muted-foreground hover:text-foreground",
              )}
              title="Filter routes carrying Object-ID parameters (IDOR / BOLA candidates)"
            >
              <FingerprintIcon className="size-3" />
              Object IDs ({objectIDs})
            </button>
            <button
              type="button"
              onClick={() => setVectorFocus((cur) => (cur === "state_token" ? "all" : "state_token"))}
              className={cn(
                "inline-flex h-6 items-center gap-1 rounded-md border px-2 text-[11px] font-medium transition-colors",
                vectorFocus === "state_token"
                  ? "border-violet-500/50 bg-violet-500/15 text-violet-700 dark:text-violet-300"
                  : "border-border bg-background text-muted-foreground hover:text-foreground",
              )}
              title="Filter routes carrying state/signature/session tokens"
            >
              <KeyRoundIcon className="size-3" />
              State Tokens ({stateTokens})
            </button>
            {openHyps > 0 && (
              <button
                type="button"
                onClick={() => setVectorFocus((cur) => (cur === "with_hypotheses" ? "all" : "with_hypotheses"))}
                className={cn(
                  "inline-flex h-6 items-center gap-1 rounded-md border px-2 text-[11px] font-medium transition-colors",
                  vectorFocus === "with_hypotheses"
                    ? "border-rose-500/50 bg-rose-500/15 text-rose-700 dark:text-rose-300"
                    : "border-border bg-background text-muted-foreground hover:text-foreground",
                )}
              >
                <SparklesIcon className="size-3" />
                Hypotheses ({openHyps})
              </button>
            )}
          </div>
        </div>

        {/* Search input */}
        <div className="relative">
          <SearchIcon className="text-muted-foreground pointer-events-none absolute top-1/2 left-2.5 size-3.5 -translate-y-1/2" />
          <Input
            className="h-7 pr-7 pl-8 text-xs"
            placeholder="Filter routes by host, path template, parameter name, or hypothesis..."
            value={query}
            onChange={(e) => setQuery(e.target.value)}
          />
          {query && (
            <button
              type="button"
              onClick={() => setQuery("")}
              className="text-muted-foreground hover:text-foreground absolute top-1/2 right-2 -translate-y-1/2"
              aria-label="Clear filter"
            >
              <XIcon className="size-3.5" />
            </button>
          )}
        </div>

        {/* Route & Input Vector Matrix List */}
        {filteredRoutes.length > 0 ? (
          <div className="max-h-[420px] divide-y overflow-y-auto rounded-lg border">
            {filteredRoutes.slice(0, 120).map((rt) => {
              const m = (rt.method || "GET").toUpperCase();
              const rInputs = inputsByRoute.get(rt.id) ?? [];
              const rHyps = hypsByRoute.get(rt.id) ?? [];
              const isExpanded = expandedRoutes.has(rt.id);
              const objCount = rInputs.filter((i) => i.is_object_id).length;
              const tokCount = rInputs.filter((i) => i.is_state_token).length;

              return (
                <div key={rt.id} className="bg-card/50 transition-colors hover:bg-accent/25">
                  <div
                    role="button"
                    tabIndex={0}
                    onClick={() => toggleExpand(rt.id)}
                    onKeyDown={(e) => {
                      if (e.key === "Enter" || e.key === " ") {
                        e.preventDefault();
                        toggleExpand(rt.id);
                      }
                    }}
                    className="flex cursor-pointer flex-wrap items-center gap-2 px-3 py-2 text-xs"
                  >
                    {rInputs.length > 0 || rHyps.length > 0 ? (
                      isExpanded ? (
                        <ChevronDownIcon className="size-3.5 shrink-0 text-muted-foreground" />
                      ) : (
                        <ChevronRightIcon className="size-3.5 shrink-0 text-muted-foreground" />
                      )
                    ) : (
                      <span className="size-3.5 shrink-0" />
                    )}
                    <span
                      className={cn(
                        "inline-flex w-14 shrink-0 items-center justify-center rounded border px-1.5 py-0.5 font-mono text-[10px] font-semibold",
                        METHOD_STYLES[m] ?? METHOD_STYLES.OPTIONS,
                      )}
                    >
                      {m}
                    </span>
                    <span className="text-muted-foreground shrink-0 font-mono text-[11px]">{rt.authority}</span>
                    <span className="min-w-0 flex-1 truncate font-mono text-xs font-medium text-foreground">
                      {rt.path_template}
                    </span>

                    {/* Inline parameter badges */}
                    <div className="flex flex-wrap items-center gap-1">
                      {objCount > 0 && (
                        <span className="inline-flex items-center gap-1 rounded border border-amber-500/30 bg-amber-500/10 px-1.5 py-0.5 font-mono text-[10px] text-amber-700 dark:text-amber-300">
                          <FingerprintIcon className="size-2.5" />
                          {objCount} ID
                        </span>
                      )}
                      {tokCount > 0 && (
                        <span className="inline-flex items-center gap-1 rounded border border-violet-500/30 bg-violet-500/10 px-1.5 py-0.5 font-mono text-[10px] text-violet-700 dark:text-violet-300">
                          <KeyRoundIcon className="size-2.5" />
                          {tokCount} token
                        </span>
                      )}
                      {rInputs.length > 0 && (
                        <span className="rounded bg-muted px-1.5 py-0.5 font-mono text-[10px] tabular-nums text-muted-foreground">
                          {rInputs.length} {rInputs.length === 1 ? "param" : "params"}
                        </span>
                      )}
                      {rHyps.length > 0 && (
                        <span className="rounded border border-rose-500/30 bg-rose-500/10 px-1.5 py-0.5 font-mono text-[10px] text-rose-600 dark:text-rose-400">
                          {rHyps.length} {rHyps.length === 1 ? "hypothesis" : "hypotheses"}
                        </span>
                      )}
                      <span
                        className="text-muted-foreground/70 font-mono text-[10px] tabular-nums"
                        title={`Observed ${rt.seen_count} time(s)`}
                      >
                        ×{rt.seen_count}
                      </span>
                    </div>
                  </div>

                  {/* Expanded drawer: all parameter vectors + linked hypotheses */}
                  {isExpanded && (rInputs.length > 0 || rHyps.length > 0) && (
                    <div className="border-t bg-muted/20 px-8 py-2.5 text-xs">
                      {rInputs.length > 0 && (
                        <div className="flex flex-wrap gap-1.5">
                          {rInputs.map((inp) => {
                            const locMeta = LOCATION_META[inp.location] ?? {
                              label: inp.location,
                              color: "bg-muted text-foreground border-border",
                              bar: "bg-primary",
                            };
                            return (
                              <span
                                key={inp.id}
                                className={cn(
                                  "inline-flex items-center gap-1.5 rounded-md border px-2 py-0.5 font-mono text-[11px]",
                                  locMeta.color,
                                )}
                              >
                                <span className="text-[10px] uppercase opacity-75">{locMeta.label}:</span>
                                <strong className="font-semibold">{inp.param_name}</strong>
                                <span className="text-[10px] opacity-70">({inp.inferred_type})</span>
                                {inp.is_object_id && (
                                  <Badge variant="outline" className="h-4 px-1 text-[9px]">
                                    OBJECT-ID
                                  </Badge>
                                )}
                                {inp.is_state_token && (
                                  <Badge variant="outline" className="h-4 px-1 text-[9px]">
                                    TOKEN
                                  </Badge>
                                )}
                              </span>
                            );
                          })}
                        </div>
                      )}
                      {rHyps.length > 0 && (
                        <div className="mt-2 flex flex-col gap-1 border-t pt-2">
                          {rHyps.map((h) => (
                            <div key={h.id} className="flex items-start gap-2 text-[11px]">
                              <Badge variant="outline" className="shrink-0 font-mono text-[10px]">
                                {h.vuln_class} · {h.state}
                              </Badge>
                              <span className="text-foreground/90">{h.claim_summary}</span>
                            </div>
                          ))}
                        </div>
                      )}
                    </div>
                  )}
                </div>
              );
            })}
            {filteredRoutes.length > 120 && (
              <p className="text-muted-foreground px-3 py-2 text-center text-[11px]">
                Showing the first 120 of {filteredRoutes.length} matching routes
                {routesShown < routesTotal ? ` (the list is capped at ${routesShown} of ${routesTotal})` : ""}.
              </p>
            )}
          </div>
        ) : (
          <p className="text-muted-foreground py-3 text-center text-xs">
            {totalRoutes === 0
              ? "No canonical routes ingested yet. As traffic capture, JS bundle analysis, and recon run, routes and 9-location parameter vectors populate here automatically."
              : "No routes match the current filter."}
          </p>
        )}
      </CardContent>
    </Card>
  );
}
