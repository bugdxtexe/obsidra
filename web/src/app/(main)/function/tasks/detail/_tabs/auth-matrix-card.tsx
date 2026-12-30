"use client";

import * as React from "react";

import {
  ChevronDownIcon,
  ChevronRightIcon,
  FingerprintIcon,
  ListChecksIcon,
  RefreshCwIcon,
  ShieldCheckIcon,
  UsersIcon,
} from "lucide-react";

import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { api } from "@/lib/api";
import type { TaskAuthMatrixData } from "@/lib/types";
import { cn } from "@/lib/utils";

import { METHOD_STYLES } from "./http-method-styles";

const RELATION_META: Record<string, { label: string; bar: string; chip: string }> = {
  cross_tenant: {
    label: "cross-tenant",
    bar: "bg-rose-400",
    chip: "border-rose-500/30 bg-rose-500/10 text-rose-700 dark:text-rose-300",
  },
  same_tenant_peer: {
    label: "same-tenant peer",
    bar: "bg-amber-400",
    chip: "border-amber-500/30 bg-amber-500/10 text-amber-700 dark:text-amber-300",
  },
  unauthenticated: {
    label: "unauthenticated",
    bar: "bg-slate-400",
    chip: "border-slate-500/30 bg-slate-500/10 text-slate-700 dark:text-slate-300",
  },
  lower_role: {
    label: "lower role",
    bar: "bg-sky-400",
    chip: "border-sky-500/30 bg-sky-500/10 text-sky-700 dark:text-sky-300",
  },
  higher_role: {
    label: "higher role",
    bar: "bg-fuchsia-400",
    chip: "border-fuchsia-500/30 bg-fuchsia-500/10 text-fuchsia-700 dark:text-fuchsia-300",
  },
  owner: {
    label: "owner",
    bar: "bg-emerald-400",
    chip: "border-emerald-500/30 bg-emerald-500/10 text-emerald-700 dark:text-emerald-300",
  },
};

function relationMeta(relation: string) {
  return (
    RELATION_META[relation] ?? {
      label: relation.replace(/_/g, " "),
      bar: "bg-primary",
      chip: "border-border bg-muted text-foreground",
    }
  );
}

function fmtCount(n: number): string {
  return n.toLocaleString("en-US");
}

export function AuthMatrixCard({ taskId }: { taskId: string }) {
  const [data, setData] = React.useState<TaskAuthMatrixData | null>(null);
  const [loading, setLoading] = React.useState(true);
  const [error, setError] = React.useState("");
  const [loadedTaskId, setLoadedTaskId] = React.useState<string | null>(null);
  const [expandedCells, setExpandedCells] = React.useState<Set<number>>(() => new Set());
  const requestSeq = React.useRef(0);

  const load = React.useCallback(async () => {
    const seq = ++requestSeq.current;
    setLoading(true);
    try {
      const next = await api.taskAuthMatrix(taskId);
      if (seq !== requestSeq.current) return;
      setData(next);
      setError("");
      setLoadedTaskId(taskId);
    } catch (cause) {
      if (seq !== requestSeq.current) return;
      setData(null);
      setLoadedTaskId(null);
      setError(cause instanceof Error ? cause.message : "Could not load the authorization matrix.");
    } finally {
      if (seq === requestSeq.current) setLoading(false);
    }
  }, [taskId]);

  React.useEffect(() => {
    setData(null);
    setLoadedTaskId(null);
    setError("");
    setExpandedCells(new Set());
    void load();
    return () => {
      requestSeq.current += 1;
    };
  }, [load]);

  const matrix = data?.matrix;
  const requestedRoles = data?.requested_roles ?? [];
  const observed = data?.observed_principals ?? [];
  const cells = data?.untested_cells ?? [];
  const missingRoles = data?.missing_roles ?? [];
  const ready = loadedTaskId === taskId && data !== null;
  const testedCells = matrix ? Math.max(0, matrix.total - matrix.untested) : 0;
  // Principals carrying a vault_account_ref are linked to a vault account; the
  // rest are anonymous traffic fingerprints (role_label member/device).
  const linked = React.useMemo(
    () => observed.filter((p) => (p.vault_account_ref ?? "").trim() !== ""),
    [observed],
  );
  const observedByRole = React.useMemo(() => {
    const groups = new Map<string, typeof observed>();
    for (const principal of observed) {
      const role = principal.role_label || "unknown";
      const list = groups.get(role) ?? [];
      list.push(principal);
      groups.set(role, list);
    }
    return Array.from(groups.entries()).sort((a, b) => b[1].length - a[1].length);
  }, [observed]);
  const relations = React.useMemo(
    () =>
      matrix?.by_relation
        ? Object.entries(matrix.by_relation)
            .filter(([, count]) => count > 0)
            .sort((a, b) => b[1] - a[1])
        : [],
    [matrix],
  );
  const requestedAccountCount = requestedRoles.reduce((sum, group) => sum + group.count, 0);

  const toggleCell = (cellId: number) => {
    setExpandedCells((prev) => {
      const next = new Set(prev);
      if (next.has(cellId)) next.delete(cellId);
      else next.add(cellId);
      return next;
    });
  };

  return (
    <Card>
      <CardHeader className="pb-3">
        <div className="flex flex-wrap items-start justify-between gap-2">
          <div>
            <CardTitle className="flex items-center gap-2 text-base">
              <ShieldCheckIcon className="size-4 text-primary" />
              Role & Authorization Matrix
            </CardTitle>
            <CardDescription className="mt-0.5 text-xs">
              Vault roles, traffic-observed principals, and authorization checks recorded against them.
            </CardDescription>
          </div>
          <div className="flex flex-wrap items-center gap-1.5 text-xs">
            <span className="rounded-md border bg-muted/40 px-2 py-0.5 font-mono tabular-nums">
              <strong>{ready ? requestedRoles.length : "—"}</strong> vault roles
            </span>
            <span className="rounded-md border bg-muted/40 px-2 py-0.5 font-mono tabular-nums">
              <strong>{ready ? fmtCount(observed.length) : "—"}</strong> observed
            </span>
            <span className="rounded-md border bg-muted/40 px-2 py-0.5 font-mono tabular-nums">
              <strong>{ready ? fmtCount(testedCells) : "—"}</strong> tested
            </span>
            <Button
              size="sm"
              variant="ghost"
              className="h-6 px-2 text-xs"
              disabled={loading}
              onClick={() => void load()}
            >
              <RefreshCwIcon className={cn("size-3", loading && "animate-spin")} />
              Refresh
            </Button>
          </div>
        </div>
      </CardHeader>
      <CardContent className="flex flex-col gap-3 text-xs">
        {error && <p className="text-rose-600 dark:text-rose-400">{error}</p>}
        {loading && !data && <p className="text-muted-foreground">Loading authorization matrix…</p>}
        {!loading && error && !data && (
          <Button size="sm" variant="outline" className="h-7 w-fit" onClick={() => void load()}>
            Retry
          </Button>
        )}
        {ready && data && (
          <>
            {data.note && <p className="text-muted-foreground">{data.note}</p>}

            {matrix && matrix.total > 0 && (
              <div className="flex flex-col gap-1.5">
                <div className="flex flex-wrap items-baseline justify-between gap-2 text-xs">
                  <span>
                    {testedCells === 0 ? (
                      <>
                        <strong className="tabular-nums">{fmtCount(matrix.total)}</strong> candidate checks queued —{" "}
                        <strong>none tested yet</strong>
                      </>
                    ) : (
                      <>
                        <strong className="tabular-nums">{fmtCount(testedCells)}</strong> tested ·{" "}
                        <strong className="tabular-nums">{fmtCount(matrix.untested)}</strong> queued
                      </>
                    )}
                  </span>
                  {(matrix.routes ?? 0) > 0 && (matrix.objects ?? 0) > 0 && (matrix.actors ?? 0) > 0 && (
                    <span className="text-muted-foreground font-mono text-[11px] tabular-nums">
                      {fmtCount(matrix.routes ?? 0)} routes × {fmtCount(matrix.objects ?? 0)} objects ×{" "}
                      {fmtCount(matrix.actors ?? 0)} principals
                    </span>
                  )}
                </div>
                {relations.length > 0 && (
                  <>
                    <div className="flex h-2 w-full overflow-hidden rounded-full bg-muted">
                      {relations.map(([rel, count]) => {
                        const meta = relationMeta(rel);
                        const pct = Math.max(2, Math.round((count / Math.max(1, matrix.total)) * 100));
                        return (
                          <span
                            key={rel}
                            className={cn("h-full", meta.bar)}
                            style={{ width: `${pct}%` }}
                            title={`${meta.label}: ${fmtCount(count)} (${Math.round((count / matrix.total) * 100)}%)`}
                          />
                        );
                      })}
                    </div>
                    <div className="flex flex-wrap items-center gap-1.5">
                      {relations.map(([rel, count]) => {
                        const meta = relationMeta(rel);
                        return (
                          <span
                            key={rel}
                            className={cn(
                              "inline-flex items-center gap-1.5 rounded-md border px-2 py-0.5 text-[11px]",
                              meta.chip,
                            )}
                          >
                            <span className={cn("size-2 rounded-full", meta.bar)} />
                            <span>{meta.label}</span>
                            <span className="font-mono text-[10px] tabular-nums opacity-80">{fmtCount(count)}</span>
                          </span>
                        );
                      })}
                    </div>
                  </>
                )}
                {testedCells > 0 && (
                  <div className="flex flex-wrap items-center gap-1.5">
                    <Badge variant="outline" className="font-mono tabular-nums">
                      enforced {fmtCount(matrix.enforced)}
                    </Badge>
                    <Badge
                      variant={matrix.anomaly_candidate > 0 ? "destructive" : "outline"}
                      className="font-mono tabular-nums"
                    >
                      anomaly candidates {fmtCount(matrix.anomaly_candidate)}
                    </Badge>
                    {matrix.confirmed_bypass > 0 && (
                      <Badge variant="destructive" className="font-mono tabular-nums">
                        confirmed {fmtCount(matrix.confirmed_bypass)}
                      </Badge>
                    )}
                    {matrix.blocked_env > 0 && (
                      <Badge variant="outline" className="font-mono tabular-nums">
                        blocked env {fmtCount(matrix.blocked_env)}
                      </Badge>
                    )}
                  </div>
                )}
              </div>
            )}

            <div className="flex flex-col gap-1.5">
              <div className="flex flex-wrap items-baseline justify-between gap-2 text-xs">
                <span className="flex items-center gap-1.5 font-medium">
                  <UsersIcon className="size-3.5 text-muted-foreground" />
                  Vault roles
                </span>
                <span className="text-muted-foreground font-mono text-[11px] tabular-nums">
                  {requestedRoles.length} roles · {requestedAccountCount}{" "}
                  {requestedAccountCount === 1 ? "account" : "accounts"}
                </span>
              </div>
              {requestedRoles.length === 0 ? (
                <p className="text-muted-foreground py-2 text-center text-xs">No task-linked vault accounts yet.</p>
              ) : (
                <div className="divide-y rounded-lg border">
                  {requestedRoles.map((group) => {
                    const missing = missingRoles.includes(group.role);
                    return (
                      <div
                        key={group.role}
                        className="flex flex-wrap items-center gap-2 bg-card/50 px-3 py-2 text-xs transition-colors hover:bg-accent/25"
                      >
                        <Badge variant="secondary" className="shrink-0 font-mono">
                          {group.role}
                        </Badge>
                        <span className="text-muted-foreground shrink-0 font-mono text-[11px] tabular-nums">
                          {group.count} {group.count === 1 ? "account" : "accounts"}
                        </span>
                        <div className="flex min-w-0 flex-1 flex-wrap items-center gap-1.5">
                          {group.accounts.map((account) => (
                            <span
                              key={account.id}
                              title={account.id}
                              className="inline-flex items-center gap-1 font-mono text-[11px]"
                            >
                              <span className="text-foreground/90 break-all">{account.email || account.id}</span>
                              {account.has_live_session && (
                                <span className="inline-flex items-center rounded border border-emerald-500/30 bg-emerald-500/10 px-1.5 py-0.5 font-mono text-[10px] text-emerald-700 dark:text-emerald-300">
                                  live session
                                </span>
                              )}
                            </span>
                          ))}
                        </div>
                        {missing ? (
                          <span className="text-muted-foreground inline-flex shrink-0 items-center rounded border border-border bg-muted/40 px-1.5 py-0.5 font-mono text-[10px]">
                            no traffic link
                          </span>
                        ) : (
                          <span className="inline-flex shrink-0 items-center rounded border border-emerald-500/30 bg-emerald-500/10 px-1.5 py-0.5 font-mono text-[10px] text-emerald-700 dark:text-emerald-300">
                            linked
                          </span>
                        )}
                      </div>
                    );
                  })}
                </div>
              )}
            </div>

            <div className="flex flex-col gap-1.5">
              <div className="flex flex-wrap items-baseline justify-between gap-2 text-xs">
                <span className="flex items-center gap-1.5 font-medium">
                  <ShieldCheckIcon className="size-3.5 text-muted-foreground" />
                  Traffic-observed principals
                </span>
                <span className="text-muted-foreground font-mono text-[11px] tabular-nums">
                  {fmtCount(observed.length)} observed
                </span>
              </div>
              {observed.length === 0 ? (
                <p className="text-muted-foreground py-2 text-center text-xs">No traffic-observed principals yet.</p>
              ) : (
                <div className="divide-y rounded-lg border">
                  <div className="flex flex-wrap items-center gap-2 bg-card/50 px-3 py-2 text-xs">
                    {observedByRole.map(([role, list]) => (
                      <span
                        key={role}
                        className="inline-flex items-center gap-1.5 rounded-md border border-border bg-background px-2 py-0.5 font-mono text-[11px]"
                      >
                        <span>{role}</span>
                        <span className="text-muted-foreground tabular-nums">×{fmtCount(list.length)}</span>
                      </span>
                    ))}
                    <span className="text-muted-foreground ml-auto font-mono text-[10px]">
                      {linked.length === 0
                        ? "none linked to a vault account"
                        : `${fmtCount(linked.length)} linked to a vault account`}
                    </span>
                  </div>
                  {linked.map((principal) => (
                    <div
                      key={principal.id}
                      className="flex flex-wrap items-center gap-2 bg-card/50 px-3 py-2 text-xs transition-colors hover:bg-accent/25"
                    >
                      <Badge variant="secondary" className="shrink-0 font-mono">
                        {principal.role_label}
                      </Badge>
                      {principal.tenant_label && !/^principal_[0-9a-f]+$/i.test(principal.tenant_label) && (
                        <span className="font-mono text-[11px]">{principal.tenant_label}</span>
                      )}
                      {principal.host && (
                        <span className="text-muted-foreground font-mono text-[11px]">{principal.host}</span>
                      )}
                      <span className="text-muted-foreground ml-auto font-mono text-[10px]">
                        vault:{principal.vault_account_ref}
                      </span>
                      <Badge variant={principal.session_status === "active" ? "outline" : "destructive"}>
                        {principal.session_status}
                      </Badge>
                    </div>
                  ))}
                </div>
              )}
            </div>

            {cells.length > 0 && (
              <div className="flex flex-col gap-1.5">
                <div className="flex flex-wrap items-baseline justify-between gap-2 text-xs">
                  <span className="flex items-center gap-1.5 font-medium">
                    <ListChecksIcon className="size-3.5 text-muted-foreground" />
                    Queued checks
                  </span>
                  <span className="text-muted-foreground font-mono text-[11px] tabular-nums">
                    first {cells.length} of {fmtCount(matrix?.untested ?? cells.length)}
                  </span>
                </div>
                <div className="max-h-[420px] divide-y overflow-y-auto rounded-lg border">
                  {cells.map((cell) => {
                    const m = (cell.method || "GET").toUpperCase();
                    const meta = relationMeta(cell.relation);
                    const isExpanded = expandedCells.has(cell.cell_id);
                    return (
                      <div key={cell.cell_id} className="bg-card/50 transition-colors hover:bg-accent/25">
                        <div
                          role="button"
                          tabIndex={0}
                          onClick={() => toggleCell(cell.cell_id)}
                          onKeyDown={(e) => {
                            if (e.key === "Enter" || e.key === " ") {
                              e.preventDefault();
                              toggleCell(cell.cell_id);
                            }
                          }}
                          className="flex cursor-pointer flex-wrap items-center gap-2 px-3 py-2 text-xs"
                        >
                          {isExpanded ? (
                            <ChevronDownIcon className="size-3.5 shrink-0 text-muted-foreground" />
                          ) : (
                            <ChevronRightIcon className="size-3.5 shrink-0 text-muted-foreground" />
                          )}
                          <span
                            className={cn(
                              "inline-flex w-14 shrink-0 items-center justify-center rounded border px-1.5 py-0.5 font-mono text-[10px] font-semibold",
                              METHOD_STYLES[m] ?? METHOD_STYLES.OPTIONS,
                            )}
                          >
                            {m}
                          </span>
                          <span className="text-muted-foreground shrink-0 font-mono text-[11px]">{cell.authority}</span>
                          <span className="min-w-0 flex-1 truncate font-mono text-xs font-medium text-foreground">
                            {cell.path_template}
                          </span>
                          <div className="flex flex-wrap items-center gap-1">
                            <span
                              className={cn(
                                "inline-flex items-center rounded border px-1.5 py-0.5 font-mono text-[10px]",
                                meta.chip,
                              )}
                            >
                              {meta.label}
                            </span>
                            {cell.actor_role && (
                              <span className="rounded bg-muted px-1.5 py-0.5 font-mono text-[10px] text-muted-foreground">
                                as {cell.actor_role}
                              </span>
                            )}
                            {(cell.object_type || cell.object_identifier) && (
                              <span className="inline-flex items-center gap-1 rounded border border-amber-500/30 bg-amber-500/10 px-1.5 py-0.5 font-mono text-[10px] text-amber-700 dark:text-amber-300">
                                <FingerprintIcon className="size-2.5" />
                                {cell.object_type || "object"}
                              </span>
                            )}
                          </div>
                        </div>
                        {isExpanded && (
                          <div className="border-t bg-muted/20 px-8 py-2.5 text-xs">
                            <div className="flex flex-wrap gap-x-4 gap-y-1 font-mono text-[11px] text-muted-foreground">
                              <span>
                                relation <strong className="text-foreground">{meta.label}</strong>
                              </span>
                              {cell.object_type && (
                                <span>
                                  object type <strong className="text-foreground">{cell.object_type}</strong>
                                </span>
                              )}
                              {cell.object_identifier && (
                                <span>
                                  object <strong className="text-foreground">{cell.object_identifier}</strong>
                                </span>
                              )}
                              {cell.actor_role && (
                                <span>
                                  actor <strong className="text-foreground">{cell.actor_role}</strong>
                                </span>
                              )}
                              {cell.actor_tenant && !/^principal_[0-9a-f]+$/i.test(cell.actor_tenant) && (
                                <span>
                                  tenant <strong className="text-foreground">{cell.actor_tenant}</strong>
                                </span>
                              )}
                              <span>
                                verdict <strong className="text-foreground">{cell.verdict}</strong>
                              </span>
                              <span>cell #{cell.cell_id}</span>
                            </div>
                          </div>
                        )}
                      </div>
                    );
                  })}
                </div>
              </div>
            )}
          </>
        )}
      </CardContent>
    </Card>
  );
}
