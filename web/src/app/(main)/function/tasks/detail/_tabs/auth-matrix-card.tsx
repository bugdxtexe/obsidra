"use client";

import * as React from "react";

import { RefreshCwIcon, ShieldCheckIcon, UsersIcon } from "lucide-react";

import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { api } from "@/lib/api";
import type { TaskAuthMatrixData } from "@/lib/types";
import { cn } from "@/lib/utils";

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
  // 42 rows of "member #54513 principal_64fedb8a active" is noise: group by role,
  // show the first few, and only show a tenant label when it is not the generated
  // principal_<hex> placeholder.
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
              Vault roles requested for this task, traffic-observed principals, and persisted authorization-matrix
              cells.
            </CardDescription>
          </div>
          <div className="flex flex-wrap items-center gap-1.5 text-xs">
            <span className="rounded-md border bg-muted/40 px-2 py-0.5 font-mono tabular-nums">
              <strong>{ready ? requestedRoles.length : "—"}</strong> roles
            </span>
            <span className="rounded-md border bg-muted/40 px-2 py-0.5 font-mono tabular-nums">
              <strong>{ready ? observed.length : "—"}</strong> observed
            </span>
            <span className="rounded-md border bg-muted/40 px-2 py-0.5 font-mono tabular-nums">
              <strong>{ready ? (matrix?.untested ?? 0) : "—"}</strong> untested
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

        {matrix && (
          <div className="flex flex-wrap items-center gap-1.5">
            <Badge variant="secondary" className="font-mono tabular-nums">
              total {matrix.total}
            </Badge>
            <Badge variant="outline" className="font-mono tabular-nums">
              enforced {matrix.enforced}
            </Badge>
            <Badge
              variant={matrix.anomaly_candidate > 0 ? "destructive" : "outline"}
              className="font-mono tabular-nums"
            >
              anomaly candidates {matrix.anomaly_candidate}
            </Badge>
            {matrix.confirmed_bypass > 0 && (
              <Badge variant="destructive" className="font-mono tabular-nums">
                confirmed {matrix.confirmed_bypass}
              </Badge>
            )}
            {matrix.blocked_env > 0 && (
              <Badge variant="outline" className="font-mono tabular-nums">
                blocked env {matrix.blocked_env}
              </Badge>
            )}
          </div>
        )}

        {missingRoles.length > 0 && (
          <div className="rounded-md border border-amber-400/40 bg-amber-500/10 px-2.5 py-2 text-amber-800 dark:text-amber-200">
            Requested roles with no observed principal yet: <strong>{missingRoles.join(", ")}</strong>
          </div>
        )}

        <div className="grid gap-3 md:grid-cols-2">
          <div className="rounded-md border border-border/70 p-2.5">
            <div className="mb-2 flex items-center gap-1.5 font-medium">
              <UsersIcon className="size-3.5 text-muted-foreground" />
              Requested vault roles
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
                      <span className="text-muted-foreground">{group.count} account(s)</span>
                    </div>
                    {group.accounts.map((account) => (
                      <div key={account.id} className="flex flex-wrap items-center gap-1.5 pl-1 text-[11px]">
                        <span className="font-mono text-muted-foreground">{account.id}</span>
                        {account.email && <span>{account.email}</span>}
                        {account.has_live_session && <Badge variant="outline">session</Badge>}
                      </div>
                    ))}
                  </div>
                ))}
              </div>
            )}
          </div>

          <div className="rounded-md border border-border/70 p-2.5">
            <div className="mb-2 flex items-center gap-1.5 font-medium">
              <ShieldCheckIcon className="size-3.5 text-muted-foreground" />
              Observed principals
            </div>
            {observed.length === 0 ? (
              <p className="text-muted-foreground">No traffic-observed principals yet.</p>
            ) : (
              <div className="flex flex-col gap-2">
                {observedByRole.map(([role, list]) => {
                  const visible = showAllPrincipals ? list : list.slice(0, 3);
                  return (
                    <div key={role} className="flex flex-col gap-1">
                      <div className="flex items-center gap-2">
                        <Badge variant="secondary" className="font-mono">
                          {role}
                        </Badge>
                        <span className="text-muted-foreground tabular-nums">×{list.length}</span>
                      </div>
                      {visible.map((principal) => (
                        <div key={principal.id} className="flex flex-wrap items-center gap-1.5 pl-1 text-[11px]">
                          <span className="font-mono text-muted-foreground">#{principal.id}</span>
                          {principal.tenant_label && !/^principal_[0-9a-f]+$/i.test(principal.tenant_label) && (
                            <span>{principal.tenant_label}</span>
                          )}
                          <Badge variant={principal.session_status === "active" ? "outline" : "destructive"}>
                            {principal.session_status}
                          </Badge>
                          {principal.vault_account_ref && (
                            <span className="font-mono text-muted-foreground">vault:{principal.vault_account_ref}</span>
                          )}
                        </div>
                      ))}
                    </div>
                  );
                })}
                {observed.length > 3 && (
                  <button
                    type="button"
                    className="text-muted-foreground w-fit text-[11px] underline"
                    onClick={() => setShowAllPrincipals((v) => !v)}
                  >
                    {showAllPrincipals ? "Show fewer" : `Show all ${observed.length}`}
                  </button>
                )}
              </div>
            )}
          </div>
        </div>

        {cells.length > 0 && (
          <div className="rounded-md border border-border/70 p-2.5">
            <div className="mb-2 font-medium">Next untested cells</div>
            <div className="flex flex-col gap-1.5">
              {cells.map((cell) => (
                <div key={cell.cell_id} className="flex flex-wrap items-center gap-1.5 font-mono text-[11px]">
                  <Badge variant="outline">{cell.method}</Badge>
                  <span className="break-all">
                    {cell.authority}
                    {cell.path_template}
                  </span>
                  <Badge variant="secondary">{cell.relation}</Badge>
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
