"use client";

import * as React from "react";

import Link from "next/link";

import { EyeIcon, EyeOffIcon, KeyRoundIcon, RefreshCwIcon, Trash2Icon, TriangleAlertIcon } from "lucide-react";
import { toast } from "sonner";

import { PageHeader } from "@/components/page-header";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Empty, EmptyDescription, EmptyHeader, EmptyMedia, EmptyTitle } from "@/components/ui/empty";
import { Input } from "@/components/ui/input";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { Skeleton } from "@/components/ui/skeleton";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { api } from "@/lib/api";
import type { RevealedAccount, Task, VaultAccount } from "@/lib/types";

import { AddAccountDialog, taskLabel } from "./_components/add-account-dialog";
import { VerificationMailCard } from "./_components/verification-mail-card";

/** Sentinel for "no filter"; a real status is always a non-empty string. */
const ALL = "all";
/** How long one revealed secret stays visible before the row re-masks itself. */
const REVEAL_MS = 60_000;

function fmtDate(value: string): string {
  if (!value) return "—";
  const date = new Date(value);
  return Number.isNaN(date.getTime())
    ? "—"
    : date.toLocaleString("en-US", {
        month: "short",
        day: "numeric",
        year: "numeric",
        hour: "2-digit",
        minute: "2-digit",
      });
}

// An expired lease no longer blocks a delete, so only a live one deserves the marker.
function hasLiveLease(row: VaultAccount): boolean {
  if (!row.lease_owner) return false;
  const expires = new Date(row.lease_expires_at).getTime();
  return Number.isNaN(expires) || expires > Date.now();
}

function StatusCell({ row }: { row: VaultAccount }) {
  return (
    <span className="flex flex-wrap items-center gap-1.5">
      <Badge variant="outline" className="font-normal">
        {row.status || "unknown"}
      </Badge>
      {row.verification_error && (
        <span
          className="inline-flex text-amber-500 [filter:drop-shadow(0_0_5px_rgb(255_154_61/0.7))] dark:text-amber-300"
          title={row.verification_error}
        >
          <TriangleAlertIcon className="size-3.5" aria-hidden="true" />
        </span>
      )}
      {hasLiveLease(row) && (
        <Badge
          variant="outline"
          className="border-amber-400/50 font-normal text-amber-700 shadow-[0_0_12px_-2px_rgb(255_154_61/0.5)] dark:text-amber-300"
          title={`Leased by ${row.lease_owner} until ${fmtDate(row.lease_expires_at)}`}
        >
          leased
        </Badge>
      )}
    </span>
  );
}

function SecretCell({
  revealed,
  onToggleReveal,
}: {
  revealed: RevealedAccount | undefined;
  onToggleReveal: () => void;
}) {
  return (
    <span className="flex items-center gap-2">
      {revealed ? (
        <span className="flex flex-col gap-0.5 font-mono text-xs">
          {revealed.password && <span>{revealed.password}</span>}
          {revealed.provider_token && <span className="text-muted-foreground">{revealed.provider_token}</span>}
          {!revealed.password && !revealed.provider_token && <span className="text-muted-foreground">no secret</span>}
        </span>
      ) : (
        <span className="font-mono text-muted-foreground">••••••</span>
      )}
      <Button
        size="icon-sm"
        variant="ghost"
        onClick={onToggleReveal}
        aria-label={revealed ? "Hide the secret" : "Reveal the secret"}
        title={revealed ? "Hide (re-masks after 60s)" : "Reveal (re-masks after 60s)"}
      >
        {revealed ? <EyeOffIcon aria-hidden="true" /> : <EyeIcon aria-hidden="true" />}
      </Button>
    </span>
  );
}

export default function TestAccountsPage() {
  const [accounts, setAccounts] = React.useState<VaultAccount[]>([]);
  const [total, setTotal] = React.useState(0);
  const [loading, setLoading] = React.useState(true);
  const [error, setError] = React.useState("");
  const [tasks, setTasks] = React.useState<Task[]>([]);
  const [taskFilter, setTaskFilter] = React.useState(ALL);
  const [hostFilter, setHostFilter] = React.useState("");
  const [statusFilter, setStatusFilter] = React.useState(ALL);
  // Only the statuses the registry has actually returned, so the filter never invents one.
  const [statuses, setStatuses] = React.useState<string[]>([]);
  const [revealed, setRevealed] = React.useState<Record<string, RevealedAccount>>({});
  const hideTimers = React.useRef(new Map<string, ReturnType<typeof setTimeout>>());
  const requestRef = React.useRef(0);

  React.useEffect(() => {
    api
      .tasks()
      .then((result) => setTasks(result.tasks))
      .catch(() => undefined);
  }, []);

  // Deep link from the task detail page: /function/accounts?task=<id> preselects the filter.
  React.useEffect(() => {
    const task = new URLSearchParams(window.location.search).get("task");
    if (task && /^[0-9]+$/.test(task)) setTaskFilter(task);
  }, []);

  const load = React.useCallback(() => {
    const request = ++requestRef.current;
    setLoading(true);
    setError("");
    api
      .accounts({
        task: taskFilter === ALL ? undefined : taskFilter,
        host: hostFilter.trim() || undefined,
        status: statusFilter === ALL ? undefined : statusFilter,
      })
      .then((result) => {
        if (request !== requestRef.current) return;
        setAccounts(result.accounts);
        setTotal(result.total);
        setStatuses((current) => {
          const merged = new Set(current);
          for (const row of result.accounts) if (row.status) merged.add(row.status);
          return merged.size === current.length ? current : [...merged].sort();
        });
      })
      .catch((cause: unknown) => {
        if (request !== requestRef.current) return;
        setError((cause as Error).message);
      })
      .finally(() => {
        if (request === requestRef.current) setLoading(false);
      });
  }, [taskFilter, statusFilter, hostFilter]);

  // The host box is free text, so debounce it instead of firing a request per keystroke.
  React.useEffect(() => {
    const timer = setTimeout(load, 250);
    return () => clearTimeout(timer);
  }, [load]);

  // Timers outlive a row: clear them on unmount so no callback runs after the page is gone.
  React.useEffect(() => {
    const timers = hideTimers.current;
    return () => {
      for (const timer of timers.values()) clearTimeout(timer);
      timers.clear();
    };
  }, []);

  const hideSecret = React.useCallback((id: string) => {
    const timer = hideTimers.current.get(id);
    if (timer) clearTimeout(timer);
    hideTimers.current.delete(id);
    setRevealed((current) => {
      if (!(id in current)) return current;
      const next = { ...current };
      delete next[id];
      return next;
    });
  }, []);

  async function toggleReveal(row: VaultAccount) {
    if (revealed[row.id]) {
      hideSecret(row.id);
      return;
    }
    try {
      const account = await api.revealAccount(row.id);
      setRevealed((current) => ({ ...current, [row.id]: account }));
      hideTimers.current.set(
        row.id,
        setTimeout(() => hideSecret(row.id), REVEAL_MS),
      );
    } catch (cause) {
      toast.error(`Could not reveal the secret: ${(cause as Error).message}`);
    }
  }

  async function remove(row: VaultAccount) {
    if (!window.confirm(`Delete the test account for ${row.host}? This cannot be undone.`)) return;
    try {
      await api.deleteAccount(row.id);
      hideSecret(row.id);
      toast.success(`Deleted the test account for ${row.host}`);
      load();
    } catch (cause) {
      toast.error(`Delete failed: ${(cause as Error).message}`);
    }
  }

  const filtered = taskFilter !== ALL || hostFilter.trim() !== "" || statusFilter !== ALL;

  let content: React.ReactNode;
  if (loading && accounts.length === 0) {
    content = (
      <div className="space-y-2">
        {[0, 1, 2, 3].map((row) => (
          <Skeleton key={row} className="h-10 w-full" />
        ))}
      </div>
    );
  } else if (error) {
    content = (
      <div className="flex flex-col items-center gap-3 py-10 text-center">
        <p className="text-destructive text-sm">Could not load the test accounts: {error}</p>
        <Button size="sm" variant="outline" onClick={load}>
          Retry
        </Button>
      </div>
    );
  } else if (accounts.length === 0) {
    content = (
      <Empty>
        <EmptyHeader>
          <EmptyMedia variant="icon">
            <KeyRoundIcon aria-hidden="true" />
          </EmptyMedia>
          <EmptyTitle>No test accounts</EmptyTitle>
          <EmptyDescription>
            {filtered
              ? "No account matches the current filters."
              : "Accounts a scan registers and accounts you add by hand appear here."}
          </EmptyDescription>
        </EmptyHeader>
      </Empty>
    );
  } else {
    content = (
      <Table>
        <TableHeader>
          <TableRow>
            <TableHead>Host</TableHead>
            <TableHead>Role / identifier</TableHead>
            <TableHead>Secret</TableHead>
            <TableHead>Status</TableHead>
            <TableHead>Task</TableHead>
            <TableHead>Provider</TableHead>
            <TableHead>Created</TableHead>
            <TableHead className="w-10">
              <span className="sr-only">Actions</span>
            </TableHead>
          </TableRow>
        </TableHeader>
        <TableBody>
          {accounts.map((row) => (
            <TableRow key={row.id}>
              <TableCell className="font-medium">{row.host}</TableCell>
              <TableCell>
                <span className="flex flex-col gap-0.5">
                  {row.role && <span className="text-sm">{row.role}</span>}
                  {row.email && <span className="font-mono text-muted-foreground text-xs">{row.email}</span>}
                  {!row.role && !row.email && <span className="text-muted-foreground">—</span>}
                </span>
              </TableCell>
              <TableCell>
                <SecretCell revealed={revealed[row.id]} onToggleReveal={() => void toggleReveal(row)} />
              </TableCell>
              <TableCell>
                <StatusCell row={row} />
              </TableCell>
              <TableCell>
                {row.task_id > 0 ? (
                  <Link
                    href={`/function/tasks/detail/?id=${row.task_id}`}
                    className="font-mono text-xs underline-offset-4 hover:underline"
                  >
                    #{row.task_id}
                  </Link>
                ) : (
                  <span className="text-muted-foreground">—</span>
                )}
              </TableCell>
              <TableCell className="font-mono text-xs">{row.provider || "—"}</TableCell>
              <TableCell className="text-muted-foreground text-xs">{fmtDate(row.created_at)}</TableCell>
              <TableCell>
                <Button
                  size="icon-sm"
                  variant="ghost"
                  className="text-muted-foreground hover:text-destructive"
                  onClick={() => void remove(row)}
                  aria-label={`Delete the test account for ${row.host}`}
                >
                  <Trash2Icon aria-hidden="true" />
                </Button>
              </TableCell>
            </TableRow>
          ))}
        </TableBody>
      </Table>
    );
  }

  return (
    <div className="flex flex-1 flex-col gap-4 md:gap-6">
      <PageHeader
        size="compact"
        eyebrow="Assets / Test accounts"
        title="Test accounts"
        description="Every account Obsidra registered or an operator added, with the task that created it, its lease and its verification state."
        actions={
          <>
            <Button size="sm" variant="outline" onClick={load} disabled={loading}>
              <RefreshCwIcon className={loading ? "animate-spin" : undefined} aria-hidden="true" />
              Refresh
            </Button>
            <AddAccountDialog tasks={tasks} onAdded={load} />
          </>
        }
      />

      <Card>
        <CardHeader>
          <div className="flex flex-wrap items-end justify-between gap-3">
            <div>
              <CardTitle>Registry</CardTitle>
              <CardDescription>
                {loading && accounts.length === 0
                  ? "Loading…"
                  : `${total} account${total === 1 ? "" : "s"}${filtered ? " matching the filters" : ""}`}
              </CardDescription>
            </div>
            <div className="flex flex-wrap items-center gap-2">
              <Select value={taskFilter} onValueChange={setTaskFilter}>
                <SelectTrigger size="sm" className="w-52" aria-label="Filter by task">
                  <SelectValue placeholder="Task" />
                </SelectTrigger>
                <SelectContent>
                  <SelectItem value={ALL}>All tasks</SelectItem>
                  {tasks.map((task) => (
                    <SelectItem key={task.id} value={task.id}>
                      <span className="max-w-64 truncate" title={taskLabel(task)}>
                        {taskLabel(task)}
                      </span>
                    </SelectItem>
                  ))}
                </SelectContent>
              </Select>
              <Input
                value={hostFilter}
                onChange={(event) => setHostFilter(event.target.value)}
                placeholder="Filter by host"
                aria-label="Filter by host"
                className="w-44"
              />
              <Select value={statusFilter} onValueChange={setStatusFilter}>
                <SelectTrigger size="sm" className="w-36" aria-label="Filter by status">
                  <SelectValue placeholder="Status" />
                </SelectTrigger>
                <SelectContent>
                  <SelectItem value={ALL}>All statuses</SelectItem>
                  {statuses.map((status) => (
                    <SelectItem key={status} value={status}>
                      {status}
                    </SelectItem>
                  ))}
                </SelectContent>
              </Select>
            </div>
          </div>
        </CardHeader>
        <CardContent>{content}</CardContent>
      </Card>

      <VerificationMailCard />
    </div>
  );
}
