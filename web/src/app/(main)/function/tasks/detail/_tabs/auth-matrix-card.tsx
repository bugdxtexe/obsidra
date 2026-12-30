"use client";

import * as React from "react";

import { RefreshCwIcon, ShieldCheckIcon, UsersIcon } from "lucide-react";

import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { api } from "@/lib/api";
import type { TaskAuthMatrixData } from "@/lib/types";
import { cn } from "@/lib/utils";

const RELATION_LABELS: Record<string, string> = {
  cross_tenant: "cross-tenant",
  same_tenant_peer: "same-tenant peer",
  unauthenticated: "unauthenticated",
  lower_role: "lower role",
  higher_role: "higher role",
  owner: "owner",
};

function fmtCount(n: number): string {
  return n.toLocaleString("en-US");
}

function relationLabel(relation: string): string {
  return RELATION_LABELS[relation] ?? relation.replace(/_/g, " ");
}

export function AuthMatrixCard({ taskId }: { taskId: string }) {
  const [data, setData] = React.useState<TaskAuthMatrixData | null>(null);
  const [loading, setLoading] = React.useState(true);
  const [error, setError] = React.useState("");
  const [loadedTaskId, setLoadedTaskId] = React.useState<string | null>(null);
  const [showAllPrincipals, setShowAllPrincipals] = React.useState(false);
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
        ? Object.entries(matrix.by_relation).sort((a, b) => b[1] - a[1])
        : [],
    [matrix],
  );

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
              <div className="rounded-md border border-border/70 px-2.5 py-2">
                {testedCells === 0 ? (
                  <div className="flex flex-col gap-1">
                    <p>
                      <strong className="tabular-nums">{fmtCount(matrix.total)}</strong> candidate checks are queued —{" "}
                      <strong>none tested yet</strong>.
                    </p>
                    <p className="text-muted-foreground">
                      {(matrix.routes ?? 0) > 0 && (matrix.objects ?? 0) > 0 && (matrix.actors ?? 0) > 0
                        ? `Planned across ${fmtCount(matrix.routes ?? 0)} routes × ${fmtCount(matrix.objects ?? 0)} observed objects × ${fmtCount(matrix.actors ?? 0)} traffic principals. `
                        : ""}
                      {relations.map(([rel, count]) => `${relationLabel(rel)} ${fmtCount(count)}`).join(" · ")}
                    </p>
                  </div>
                ) : (
                  <div className="flex flex-wrap items-center gap-1.5">
                    <Badge variant="secondary" className="font-mono tabular-nums">
                      tested {fmtCount(testedCells)} / {fmtCount(matrix.total)}
                    </Badge>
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
                    <Badge variant="outline" className="font-mono tabular-nums">
                      queued {fmtCount(matrix.untested)}
                    </Badge>
                  </div>
                )}
              </div>
            )}

            <div className="grid gap-3 md:grid-cols-2">
              <div className="rounded-md border border-border/70 p-2.5">
                <div className="mb-2 flex items-center gap-1.5 font-medium">
                  <UsersIcon className="size-3.5 text-muted-foreground" />
                  Vault roles
                </div>
                {requestedRoles.length === 0 ? (
                  <p className="text-muted-foreground">No task-linked vault accounts yet.</p>
                ) : (
                  <div className="flex flex-col gap-2">
                    {requestedRoles.map((group) => (
                      <div key={group.role} className="flex flex-col gap-1">
                        <div className="flex items-center gap-2">
                          <Badge variant="secondary" className="font-mono">
                            {group.role}
                          </Badge>
                          <span className="text-muted-foreground tabular-nums">
                            {group.count} {group.count === 1 ? "account" : "accounts"}
                          </span>
                        </div>
                        {group.accounts.map((account) => (
                          <div
                            key={account.id}
                            title={account.id}
                            className="flex flex-wrap items-center gap-1.5 pl-1 text-[11px]"
                          >
                            {account.email ? (
                              <span>{account.email}</span>
                            ) : (
                              <span className="font-mono text-muted-foreground">{account.id}</span>
                            )}
                            {account.has_live_session && <Badge variant="outline">live session</Badge>}
                          </div>
                        ))}
                      </div>
                    ))}
                    {missingRoles.length > 0 && (
                      <p className="text-muted-foreground text-[11px]">
                        {missingRoles.length === requestedRoles.length
                          ? "None of these vault roles has a traffic-linked principal yet."
                          : `No traffic-linked principal yet: ${missingRoles.join(", ")}.`}
                      </p>
                    )}
                  </div>
                )}
              </div>

              <div className="rounded-md border border-border/70 p-2.5">
                <div className="mb-2 flex items-center gap-1.5 font-medium">
                  <ShieldCheckIcon className="size-3.5 text-muted-foreground" />
                  Traffic-observed principals
                </div>
                {observed.length === 0 ? (
                  <p className="text-muted-foreground">No traffic-observed principals yet.</p>
                ) : (
                  <div className="flex flex-col gap-2">
                    <div className="flex flex-wrap items-center gap-1.5">
                      {observedByRole.map(([role, list]) => (
                        <Badge key={role} variant="secondary" className="font-mono">
                          {role} ×{list.length}
                        </Badge>
                      ))}
                      <span className="text-muted-foreground">
                        {linked.length === 0
                          ? "none linked to a vault account yet"
                          : `${linked.length} linked to a vault account`}
                      </span>
                    </div>
                    {linked.length > 0 && (
                      <div className="flex flex-col gap-1">
                        {linked.map((principal) => (
                          <div key={principal.id} className="flex flex-wrap items-center gap-1.5 text-[11px]">
                            <Badge variant="secondary" className="font-mono">
                              {principal.role_label}
                            </Badge>
                            {principal.tenant_label && !/^principal_[0-9a-f]+$/i.test(principal.tenant_label) && (
                              <span>{principal.tenant_label}</span>
                            )}
                            {principal.host && (
                              <span className="font-mono text-muted-foreground">{principal.host}</span>
                            )}
                            <span className="font-mono text-muted-foreground">
                              vault:{principal.vault_account_ref}
                            </span>
                            <Badge variant={principal.session_status === "active" ? "outline" : "destructive"}>
                              {principal.session_status}
                            </Badge>
                          </div>
                        ))}
                      </div>
                    )}
                    <button
                      type="button"
                      className="text-muted-foreground w-fit text-[11px] underline"
                      onClick={() => setShowAllPrincipals((v) => !v)}
                    >
                      {showAllPrincipals ? "Hide principal ids" : `Show ${fmtCount(observed.length)} principal ids`}
                    </button>
                    {showAllPrincipals && (
                      <div className="flex max-h-48 flex-col gap-1.5 overflow-y-auto">
                        {observedByRole.map(([role, list]) => (
                          <div key={role} className="flex flex-col gap-1">
                            <div className="flex items-center gap-2">
                              <Badge variant="secondary" className="font-mono">
                                {role}
                              </Badge>
                              <span className="text-muted-foreground tabular-nums">×{list.length}</span>
                            </div>
                            <div className="flex flex-wrap gap-1">
                              {list.map((principal) => (
                                <span key={principal.id} className="font-mono text-[11px] text-muted-foreground">
                                  #{principal.id}
                                </span>
                              ))}
                            </div>
                          </div>
                        ))}
                      </div>
                    )}
                  </div>
                )}
              </div>
            </div>

            {cells.length > 0 && (
              <div className="rounded-md border border-border/70 p-2.5">
                <div className="mb-2 flex flex-wrap items-center gap-2 font-medium">
                  Queued checks
                  <span className="text-muted-foreground font-normal tabular-nums">
                    first {cells.length} of {fmtCount(matrix?.untested ?? cells.length)}
                  </span>
                </div>
                <div className="flex flex-col gap-1.5">
                  {cells.map((cell) => (
                    <div key={cell.cell_id} className="flex flex-wrap items-center gap-1.5 font-mono text-[11px]">
                      <Badge variant="outline">{cell.method}</Badge>
                      <span className="break-all">
                        {cell.authority}
                        {cell.path_template}
                      </span>
                      <Badge variant="secondary">{relationLabel(cell.relation)}</Badge>
                      {cell.actor_role && <span className="text-muted-foreground">as {cell.actor_role}</span>}
                      {cell.object_identifier && (
                        <span className="text-muted-foreground">object {cell.object_identifier}</span>
                      )}
                    </div>
                  ))}
                </div>
              </div>
            )}
          </>
        )}
      </CardContent>
    </Card>
  );
}
