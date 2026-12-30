"use client";

import * as React from "react";

import Link from "next/link";

import { PlayIcon, PlugZapIcon, RefreshCwIcon, SearchIcon } from "lucide-react";
import { toast } from "sonner";

import { AssetsWorkspaceTabs } from "@/components/assets-workspace-tabs";
import { ContentValue } from "@/components/content/content-value";
import { PageHeader } from "@/components/page-header";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { browserPollEnv } from "@/hooks/use-polling";
import { api } from "@/lib/api";
import { createPoller, type Poller } from "@/lib/poller";

type MSHost = Awaited<ReturnType<typeof api.msHosts>>["hosts"][number];
type MSHostDetail = Awaited<ReturnType<typeof api.msHostDetail>>;

const PAGE_SIZE = 100;

function statusBadge(status?: number | null) {
  if (status == null) return <span className="text-muted-foreground">—</span>;
  const cls =
    status < 300
      ? "bg-emerald-500/15 text-emerald-400"
      : status < 400
        ? "bg-amber-500/15 text-amber-400"
        : "bg-red-500/15 text-red-400";
  return <span className={`rounded px-1.5 py-0.5 font-mono text-xs ${cls}`}>{status}</span>;
}

export default function ReconPage() {
  const [status, setStatus] = React.useState<Awaited<ReturnType<typeof api.msStatus>> | null>(null);
  const [targets, setTargets] = React.useState<{ root: string }[]>([]);
  const [loadingTargets, setLoadingTargets] = React.useState(true);
  const [targetRoot, setTargetRoot] = React.useState("");
  const [hosts, setHosts] = React.useState<MSHost[]>([]);
  const [total, setTotal] = React.useState(0);
  const [offset, setOffset] = React.useState(0);
  const [loadingHosts, setLoadingHosts] = React.useState(false);
  const [detail, setDetail] = React.useState<MSHostDetail | null>(null);
  const [health, setHealth] = React.useState<Record<
    string,
    { events: number; accepted: number; deduped: number; errors: number; last_error?: string }
  > | null>(null);
  const [mode, setMode] = React.useState("quick");
  const [rounds, setRounds] = React.useState(2);
  const [job, setJob] = React.useState<{
    id: string;
    status: string;
    returncode: number | null;
    lines: string[];
  } | null>(null);
  const [syncMsg, setSyncMsg] = React.useState("");
  const [svcStatus, setSvcStatus] = React.useState<Awaited<ReturnType<typeof api.msServiceStatus>> | null>(null);
  const [newRoot, setNewRoot] = React.useState("");
  const [newRules, setNewRules] = React.useState("allow_wildcard *.example.com");
  const [sort, setSort] = React.useState("host");
  const [findType, setFindType] = React.useState("endpoint");
  const [findings, setFindings] = React.useState<Awaited<ReturnType<typeof api.msFindings>>["findings"]>([]);
  const [findTotal, setFindTotal] = React.useState(0);
  const [shotBust, setShotBust] = React.useState(0);
  const [shotMissing, setShotMissing] = React.useState(false);
  const [manageOpen, setManageOpen] = React.useState(false);
  const [statusFilter, setStatusFilter] = React.useState("all");
  const [hostQuery, setHostQuery] = React.useState("");
  const filteredHosts = hosts.filter((h) => {
    if (statusFilter === "2xx" && !(h.attrs?.status != null && h.attrs.status < 300)) return false;
    if (statusFilter === "3xx" && !(h.attrs?.status != null && h.attrs.status >= 300 && h.attrs.status < 400))
      return false;
    if (statusFilter === "4xx" && !(h.attrs?.status != null && h.attrs.status >= 400 && h.attrs.status < 500))
      return false;
    if (statusFilter === "5xx" && !(h.attrs?.status != null && h.attrs.status >= 500)) return false;
    if (statusFilter === "none" && h.attrs?.status != null) return false;
    if (hostQuery && !h.host.toLowerCase().includes(hostQuery.toLowerCase())) return false;
    return true;
  });
  const pollRef = React.useRef<Poller | null>(null);
  const stopScanPoll = React.useCallback(() => {
    pollRef.current?.stop();
    pollRef.current = null;
  }, []);

  const ready = !!status && status.exists && status.configured && status.enabled && status.reachable;

  const loadStatus = React.useCallback(() => {
    api
      .msStatus()
      .then(setStatus)
      .catch((e) => toast.error(`Failed to read source status: ${e.message}`));
  }, []);

  const loadHosts = React.useCallback(
    (off: number) => {
      setLoadingHosts(true);
      api
        .msHosts(targetRoot, off, PAGE_SIZE, sort)
        .then((r) => {
          setHosts(r.hosts ?? []);
          setTotal(r.total ?? 0);
          setOffset(off);
        })
        .catch((e) => toast.error(`Failed to load hosts: ${e.message}`))
        .finally(() => setLoadingHosts(false));
    },
    [targetRoot, sort],
  );

  const loadHealth = React.useCallback(() => {
    api
      .msHealth()
      .then(setHealth)
      .catch((e) => toast.error(`Failed to load source health: ${e.message}`));
  }, []);

  const loadSvc = React.useCallback(() => {
    api
      .msServiceStatus()
      .then(setSvcStatus)
      .catch(() => setSvcStatus(null));
  }, []);

  React.useEffect(() => {
    loadStatus();
  }, [loadStatus]);

  React.useEffect(() => {
    if (ready) loadSvc();
  }, [ready, loadSvc]);

  React.useEffect(() => {
    if (!ready) return;
    setLoadingTargets(true);
    api
      .msTargets()
      .then((r) => {
        setTargets(r.targets ?? []);
        // Default to epicgames.com when present (the long-running target),
        // else the first target — avoids landing on an empty seeded target.
        const preferred = r.targets?.find((t) => t.root === "epicgames.com") ?? r.targets?.[0];
        if (preferred) setTargetRoot(preferred.root);
      })
      .catch((e) => toast.error(`Failed to load targets: ${e.message}`))
      .finally(() => setLoadingTargets(false));
    loadHealth();
  }, [ready, loadHealth]);

  const loadFindings = React.useCallback(() => {
    if (!targetRoot) return;
    api
      .msFindings(targetRoot, findType, 0, 100)
      .then((r) => {
        setFindings(r.findings ?? []);
        setFindTotal(r.total ?? 0);
      })
      .catch((e) => toast.error(`Failed to load findings: ${e.message}`));
  }, [targetRoot, findType]);

  React.useEffect(() => {
    if (ready && targetRoot) loadFindings();
  }, [ready, targetRoot, loadFindings]);

  React.useEffect(() => {
    if (ready && targetRoot) loadHosts(0);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [ready, targetRoot]);

  React.useEffect(() => () => stopScanPoll(), [stopScanPoll]);

  const syncNow = async () => {
    if (!targetRoot) return toast.error("Select a target first");
    setSyncMsg("syncing…");
    try {
      const r = await api.msSync({ targets: [targetRoot], create_company: true });
      const total = Object.values(r.synced ?? {}).reduce((a, b) => a + b, 0);
      const msg =
        `synced ${total} assets` +
        (r.companies?.length ? ` · companies: ${r.companies.join(", ")}` : "") +
        (r.programs?.length ? ` · programs: ${r.programs.join(", ")}` : "");
      setSyncMsg(msg);
      toast.success(msg);
      if (r.errors?.length) toast.error(`${r.errors.length} sync errors (see Assets → Sources)`);
    } catch (e) {
      setSyncMsg("");
      toast.error(`Sync failed: ${(e as Error).message}`);
    }
  };

  const checkChanges = async () => {
    if (!targetRoot) return toast.error("Select a target first");
    setSyncMsg("checking changes…");
    try {
      const r = await api.msDiffIngest(targetRoot);
      const msg =
        `changes: ${r.new} new · ${r.dead} dead · ${r.flapping} flapping · ${r.events_created} feed events` +
        (r.program ? ` · program ${r.program}` : "") +
        (r.warning ? ` · ${r.warning}` : "");
      setSyncMsg(msg);
      toast.success(msg);
    } catch (e) {
      setSyncMsg("");
      toast.error(`Change check failed: ${(e as Error).message}`);
    }
  };

  const cancelJob = async () => {
    if (!job) return;
    try {
      await api.msCancelScan(job.id);
      const s2 = await api.msScanStatus(job.id);
      setJob(s2);
      stopScanPoll();
      toast.success("Job cancelled");
    } catch (e) {
      toast.error(`Cancel failed: ${(e as Error).message}`);
    }
  };

  const takeShot = async () => {
    if (!detail) return;
    try {
      const r = await api.msTakeScreenshot(detail.value);
      if (r.ok) {
        setShotMissing(false);
        setShotBust(Date.now());
        toast.success(`Screenshot captured for ${detail.value}`);
      } else {
        toast.error(`Screenshot failed: ${r.error || "unknown"}`);
      }
    } catch (e) {
      toast.error(`Screenshot failed: ${(e as Error).message}`);
    }
  };

  const openDetail = async (host: string) => {
    setShotMissing(false);
    try {
      setDetail(await api.msHostDetail(host));
    } catch (e) {
      toast.error(`Failed to load host detail: ${(e as Error).message}`);
    }
  };

  const svcControl = async (service: string, action: string) => {
    try {
      const r = await api.msServiceControl(service, action);
      toast.success(`${service} ${action} ${r.scheduled ? "(scheduled)" : ""}`);
      setTimeout(loadSvc, 1500);
    } catch (e) {
      toast.error(`Service control failed: ${(e as Error).message}`);
    }
  };

  const addTarget = async () => {
    const root = newRoot.trim();
    if (!root) return toast.error("Enter a target root domain");
    const rules = newRules
      .split("\n")
      .map((l) => l.trim())
      .filter(Boolean)
      .map((l) => {
        const m = l.match(/^(allow_wildcard|allow_host|deny_host)\s+(\S+)$/);
        return m ? { kind: m[1], pattern: m[2] } : null;
      });
    if (rules.some((r) => r === null)) {
      return toast.error("Rules must look like: allow_wildcard *.example.com (one per line)");
    }
    try {
      const r = await api.msAddTarget({ root, rules: rules as { kind: string; pattern: string }[] });
      toast.success(`Target ${r.root} saved (${r.rules} rules)`);
      setNewRoot("");
      // refresh target list + select the new root
      const tl = await api.msTargets();
      setTargets(tl.targets ?? []);
      setTargetRoot(r.root);
      loadSvc();
    } catch (e) {
      toast.error(`Add target failed: ${(e as Error).message}`);
    }
  };

  const deleteTarget = async (root: string) => {
    try {
      await api.msDeleteTarget(root);
      toast.success(`Target ${root} deleted`);
      const tl = await api.msTargets();
      setTargets(tl.targets ?? []);
      if (targetRoot === root) setTargetRoot(tl.targets?.[0]?.root ?? "");
    } catch (e) {
      toast.error(`Delete failed: ${(e as Error).message}`);
    }
  };

  const launch = async () => {
    if (!targetRoot) return toast.error("Select a target first");
    try {
      const launched = await api.msTriggerScan({ target: targetRoot, mode, rounds });
      toast.success(`Scan launched (${launched.id})`);
      stopScanPoll();
      // Imperative poller (FE-6): chained after settle, aborts on stop/hide,
      // backs off on failure instead of toasting at full cadence.
      const poller = createPoller(
        browserPollEnv,
        async (signal) => {
          const s = await api.msScanStatus(launched.id);
          if (signal.aborted) return;
          setJob(s);
          if (s.status !== "running") {
            stopScanPoll();
            loadHosts(offset);
            loadHealth();
          }
        },
        {
          intervalMs: 2500,
          onError: (e) => toast.error(`Status poll failed: ${(e as Error).message}`),
        },
      );
      pollRef.current = poller;
      poller.start();
    } catch (e) {
      toast.error(`Launch failed: ${(e as Error).message}`);
    }
  };

  const selectCls = "rounded-md border bg-background px-2 py-1.5 text-sm";
  const chip = (active: boolean) =>
    `rounded-md px-2 py-1 text-xs ${active ? "bg-primary text-primary-foreground" : "border text-muted-foreground hover:text-foreground"}`;

  return (
    <div className="flex h-full flex-col bg-background">
      <AssetsWorkspaceTabs className="border-b bg-background px-4 py-2" />
      {!ready ? (
        <div className="flex flex-1 items-center justify-center p-6">
          <Card className="w-full max-w-lg">
            <CardContent className="flex flex-col items-center gap-3 py-10 text-center">
              <span className="flex size-10 items-center justify-center rounded-xl border bg-muted/40 text-muted-foreground">
                <PlugZapIcon className="size-5" aria-hidden="true" />
              </span>
              <div className="space-y-1">
                <h2 className="font-semibold text-base">Connect Mosaic to start recon</h2>
                <p className="max-w-md text-muted-foreground text-sm">
                  Verified hosts, screenshots and findings will appear here after the Mosaic source is configured.
                </p>
              </div>
              <Button asChild size="sm" className="mt-1">
                <Link href="/function/sync">Open Sources</Link>
              </Button>
            </CardContent>
          </Card>
        </div>
      ) : (
        <>
          <div className="flex flex-wrap items-center gap-2 border-b bg-background px-4 py-2">
            <span className="font-semibold">Verified hosts</span>
            <span className="text-muted-foreground text-sm">Mosaic</span>
            <span className="mx-1 h-4 w-px bg-border" aria-hidden="true" />
            <select
              className={selectCls}
              value={targetRoot}
              onChange={(e) => setTargetRoot(e.target.value)}
              aria-label="Target"
              disabled={targets.length === 0}
            >
              {targets.length === 0 && <option value="">No targets</option>}
              {targets.map((t) => (
                <option key={t.root} value={t.root}>
                  {t.root}
                </option>
              ))}
            </select>
            <select
              className={selectCls}
              value={sort}
              onChange={(e) => setSort(e.target.value)}
              aria-label="Sort hosts"
            >
              <option value="host">Host A–Z</option>
              <option value="status">Status</option>
              <option value="title">Title</option>
              <option value="sources">Most sources</option>
              <option value="juicy">Juicy first</option>
            </select>
            <div className="relative">
              <SearchIcon className="pointer-events-none absolute top-1/2 left-2 size-3.5 -translate-y-1/2 text-muted-foreground" />
              <Input
                placeholder="Filter hosts…"
                value={hostQuery}
                onChange={(e) => setHostQuery(e.target.value)}
                className="h-8 w-44 pl-7"
                aria-label="Filter hosts by name"
              />
            </div>
            <div className="flex items-center gap-1" role="group" aria-label="Status filter">
              {[
                ["all", "All"],
                ["2xx", "2xx"],
                ["3xx", "3xx"],
                ["4xx", "4xx"],
                ["5xx", "5xx"],
                ["none", "No response"],
              ].map(([v, label]) => (
                <button key={v} type="button" className={chip(statusFilter === v)} onClick={() => setStatusFilter(v)}>
                  {label}
                </button>
              ))}
            </div>
            <span className="ml-auto flex items-center gap-2">
              <Button variant="outline" size="sm" onClick={syncNow} disabled={!targetRoot}>
                Sync to Obsidra
              </Button>
              <Button variant="outline" size="sm" onClick={checkChanges} disabled={!targetRoot}>
                Check changes
              </Button>
              <Button
                variant={manageOpen ? "default" : "outline"}
                size="sm"
                onClick={() => setManageOpen((v) => !v)}
                aria-expanded={manageOpen}
              >
                Manage
              </Button>
            </span>
          </div>
          {manageOpen && (
            <div className="grid gap-3 border-b bg-muted/30 px-4 py-3 lg:grid-cols-3">
              <div className="space-y-2">
                <p className="font-medium text-sm">Services</p>
                {svcStatus ? (
                  Object.values(svcStatus).map((svc) => (
                    <div key={svc.service} className="flex items-center gap-2 text-sm">
                      <span className="w-14 font-medium">{svc.service}</span>
                      <Badge variant={svc.active ? "default" : "outline"}>{svc.state}</Badge>
                      {svc.pid ? <span className="text-muted-foreground">pid {svc.pid}</span> : null}
                      <span className="ml-auto flex gap-1">
                        <Button variant="outline" size="sm" onClick={() => svcControl(svc.service, "start")}>
                          Start
                        </Button>
                        <Button variant="outline" size="sm" onClick={() => svcControl(svc.service, "restart")}>
                          Restart
                        </Button>
                        <Button variant="destructive" size="sm" onClick={() => svcControl(svc.service, "stop")}>
                          Stop
                        </Button>
                      </span>
                    </div>
                  ))
                ) : (
                  <p className="text-sm text-muted-foreground">Service status unavailable.</p>
                )}
              </div>
              <div className="space-y-2">
                <p className="font-medium text-sm">Targets</p>
                {targets.map((t) => (
                  <div key={t.root} className="flex items-center gap-2 text-sm">
                    <span>{t.root}</span>
                    <Button variant="ghost" size="sm" className="text-destructive" onClick={() => deleteTarget(t.root)}>
                      Delete
                    </Button>
                  </div>
                ))}
                <div className="flex flex-wrap items-end gap-2 pt-1">
                  <div className="space-y-1">
                    <Label>Root domain</Label>
                    <Input
                      placeholder="example.com"
                      value={newRoot}
                      onChange={(e) => setNewRoot(e.target.value)}
                      className="h-8"
                    />
                  </div>
                  <div className="space-y-1">
                    <Label>Scope rules, one per line</Label>
                    <Input value={newRules} onChange={(e) => setNewRules(e.target.value)} className="h-8 w-64" />
                  </div>
                  <Button size="sm" onClick={addTarget}>
                    Add target
                  </Button>
                </div>
                <p className="text-xs text-muted-foreground">allow_wildcard / allow_host / deny_host. Deny wins.</p>
              </div>
              <div className="space-y-2">
                <p className="font-medium text-sm">Scan</p>
                <div className="flex items-end gap-2">
                  <div className="space-y-1">
                    <Label>Mode</Label>
                    <select className={selectCls} value={mode} onChange={(e) => setMode(e.target.value)}>
                      <option value="quick">quick</option>
                      <option value="deep">deep</option>
                    </select>
                  </div>
                  <div className="space-y-1">
                    <Label>Rounds</Label>
                    <Input
                      type="number"
                      min={1}
                      max={5}
                      value={rounds}
                      onChange={(e) => setRounds(Number(e.target.value) || 2)}
                      className="h-8 w-16"
                    />
                  </div>
                  <Button size="sm" onClick={launch} disabled={!targetRoot}>
                    <PlayIcon className="mr-1.5 size-3.5" /> Launch
                  </Button>
                  <Button variant="ghost" size="sm" onClick={() => loadHosts(offset)} disabled={loadingHosts}>
                    <RefreshCwIcon className={loadingHosts ? "size-3.5 animate-spin" : "size-3.5"} /> Hosts
                  </Button>
                </div>
                {job && (
                  <div className="space-y-1.5">
                    <p className="flex items-center gap-2 text-sm">
                      <span>
                        Job <span className="font-mono">{job.id}</span> —{" "}
                        {job.status === "running" ? (
                          <span className="text-amber-500">running</span>
                        ) : (
                          <>done (rc={job.returncode})</>
                        )}
                      </span>
                      {job.status === "running" && (
                        <Button variant="destructive" size="sm" onClick={cancelJob}>
                          Cancel job
                        </Button>
                      )}
                    </p>
                    <div className="max-h-40 overflow-auto rounded-md border bg-muted/40 p-2 font-mono text-xs whitespace-pre-wrap break-all">
                      {job.lines.join("\n") || "(no output yet)"}
                    </div>
                  </div>
                )}
              </div>
            </div>
          )}

          <div className="min-h-0 flex-1 overflow-auto lg:overflow-hidden">
            <div className="grid h-full lg:grid-cols-[minmax(0,1fr)_400px]">
              <div className="flex min-h-0 flex-col px-4 py-2">
                {syncMsg && <p className="pb-1 text-sm text-emerald-500">{syncMsg}</p>}
                <p className="pb-1.5 text-muted-foreground text-xs">
                  {total.toLocaleString()} verified hosts · page {total === 0 ? 0 : Math.floor(offset / PAGE_SIZE) + 1}{" "}
                  of {Math.max(1, Math.ceil(total / PAGE_SIZE))} · showing {filteredHosts.length} here
                </p>
                <div className="min-h-0 flex-1 overflow-auto">
                  <Table className="table-fixed w-full">
                    <colgroup>
                      <col className="w-[34%]" />
                      <col className="w-16" />
                      <col className="w-[22%]" />
                      <col className="w-[12%]" />
                      <col className="w-[18%]" />
                      <col className="w-[12%]" />
                    </colgroup>
                    <TableHeader>
                      <TableRow>
                        <TableHead>Host</TableHead>
                        <TableHead>Status</TableHead>
                        <TableHead>IPs</TableHead>
                        <TableHead>Ports</TableHead>
                        <TableHead>Title</TableHead>
                        <TableHead>Sources</TableHead>
                      </TableRow>
                    </TableHeader>
                    <TableBody>
                      {filteredHosts.map((h) => (
                        <TableRow
                          key={h.host}
                          className={`cursor-pointer ${detail?.value === h.host ? "bg-muted/60" : ""}`}
                          onClick={() => openDetail(h.host)}
                        >
                          <TableCell className="max-w-72 truncate font-mono text-xs font-medium">
                            <button
                              type="button"
                              className="max-w-full cursor-pointer truncate text-left hover:underline"
                              onClick={() => openDetail(h.host)}
                            >
                              {h.host}
                            </button>
                          </TableCell>
                          <TableCell>{statusBadge(h.attrs?.status)}</TableCell>
                          <TableCell className="max-w-0 truncate font-mono text-xs" title={h.ips.join(", ")}>
                            {h.ips.slice(0, 2).join(", ")}
                            {h.ips.length > 2 ? ` +${h.ips.length - 2}` : ""}
                          </TableCell>
                          <TableCell className="font-mono text-xs">{(h.ports ?? []).join(", ") || "—"}</TableCell>
                          <TableCell className="max-w-48 truncate">{h.attrs?.title ?? "—"}</TableCell>
                          <TableCell className="text-xs">{h.sources.join(", ")}</TableCell>
                        </TableRow>
                      ))}
                      {filteredHosts.length === 0 && !loadingHosts && (
                        <TableRow>
                          <TableCell colSpan={6} className="py-8 text-center text-muted-foreground">
                            {hosts.length === 0
                              ? loadingTargets || loadingHosts
                                ? "Loading targets…"
                                : "No verified hosts for this target yet. Run a scan from Manage."
                              : "No hosts match this filter on this page. Clear the filter or change page."}
                          </TableCell>
                        </TableRow>
                      )}
                    </TableBody>
                  </Table>
                </div>
                <div className="flex items-center gap-2 pt-2">
                  <Button
                    variant="outline"
                    size="sm"
                    disabled={offset === 0 || loadingHosts}
                    onClick={() => loadHosts(Math.max(0, offset - PAGE_SIZE))}
                  >
                    Previous
                  </Button>
                  <Button
                    variant="outline"
                    size="sm"
                    disabled={offset + PAGE_SIZE >= total || loadingHosts}
                    onClick={() => loadHosts(offset + PAGE_SIZE)}
                  >
                    Next
                  </Button>
                </div>
              </div>

              <aside className="min-h-0 overflow-auto border-l px-4 py-2" aria-label="Host detail and findings">
                {detail ? (
                  <div className="space-y-3">
                    <div className="flex flex-wrap items-center gap-2">
                      <span className="font-mono text-sm font-semibold break-all">{detail.value}</span>
                      <Badge variant="secondary">{detail.kind}</Badge>
                      {detail.verified ? <Badge>verified</Badge> : <Badge variant="outline">unverified</Badge>}
                    </div>
                    <p className="text-muted-foreground text-xs">sources: {detail.sources.join(", ")}</p>
                    <div className="space-y-1.5">
                      {!shotMissing ? (
                        <img
                          src={`/api/sync/mosaic/shot/${encodeURIComponent(detail.value)}?t=${shotBust}`}
                          alt={`Screenshot of ${detail.value}`}
                          width={640}
                          height={400}
                          className="w-full rounded-md border object-cover object-top"
                          onError={() => setShotMissing(true)}
                        />
                      ) : (
                        <p className="text-xs text-muted-foreground">No screenshot captured yet.</p>
                      )}
                      <Button variant="outline" size="sm" onClick={takeShot}>
                        {shotMissing ? "Take screenshot" : "Retake screenshot"}
                      </Button>
                    </div>
                    {detail.edges_out.length + detail.edges_in.length > 0 && (
                      <Table>
                        <TableHeader>
                          <TableRow>
                            <TableHead>Kind</TableHead>
                            <TableHead>Peer</TableHead>
                            <TableHead>Verified</TableHead>
                            <TableHead>Source</TableHead>
                          </TableRow>
                        </TableHeader>
                        <TableBody>
                          {detail.edges_out.slice(0, 20).map((e, i) => (
                            <TableRow key={i}>
                              <TableCell>→ {e.kind}</TableCell>
                              <TableCell className="font-mono text-xs">{e.dst}</TableCell>
                              <TableCell>{e.verified ? "yes" : "no"}</TableCell>
                              <TableCell>{e.source}</TableCell>
                            </TableRow>
                          ))}
                          {detail.edges_in.slice(0, 20).map((e, i) => (
                            <TableRow key={`in-${i}`}>
                              <TableCell>← {e.kind}</TableCell>
                              <TableCell className="font-mono text-xs">{e.src}</TableCell>
                              <TableCell>{e.verified ? "yes" : "no"}</TableCell>
                              <TableCell>{e.source}</TableCell>
                            </TableRow>
                          ))}
                          {detail.edges_out.length + detail.edges_in.length > 40 && (
                            <TableRow>
                              <TableCell colSpan={4} className="text-muted-foreground text-xs">
                                +{detail.edges_out.length + detail.edges_in.length - 40} more edges (truncated)
                              </TableCell>
                            </TableRow>
                          )}
                        </TableBody>
                      </Table>
                    )}
                    {Object.keys(detail.attrs ?? {}).length > 0 && (
                      <div className="space-y-1">
                        <p className="font-medium text-sm">Attributes</p>
                        <ContentValue text={JSON.stringify(detail.attrs, null, 2)} label="Host attributes" />
                      </div>
                    )}
                  </div>
                ) : (
                  <p className="py-6 text-center text-sm text-muted-foreground">
                    Select a host to see its screenshot, edges and attributes.
                  </p>
                )}

                <div className="mt-4 space-y-2 border-t pt-3">
                  <div className="flex items-center justify-between">
                    <p className="font-medium text-sm">Findings</p>
                    <select
                      className={selectCls}
                      value={findType}
                      onChange={(e) => setFindType(e.target.value)}
                      aria-label="Finding type"
                    >
                      <option value="endpoint">Endpoints</option>
                      <option value="open-port">Open ports</option>
                      <option value="params">Parameters</option>
                      <option value="email">Emails</option>
                      <option value="secret-candidate">Secret candidates</option>
                    </select>
                  </div>
                  <p className="text-muted-foreground text-xs">
                    {findTotal.toLocaleString()} total{findTotal > 100 ? " · showing first 100" : ""}
                  </p>
                  <div className="space-y-1">
                    {findings.map((f, i) => (
                      <div key={`${f.value}-${i}`} className="rounded-md border px-2 py-1.5">
                        <p className="truncate font-mono text-xs" title={f.value}>
                          {f.value}
                        </p>
                        <p className="truncate text-muted-foreground text-xs">
                          {f.host}
                          {f.source_url ? ` · ${f.source_url}` : ""}
                          {f.pattern ? ` · ${f.pattern}` : ""}
                        </p>
                      </div>
                    ))}
                    {findings.length === 0 && (
                      <p className="text-sm text-muted-foreground">
                        No {findType} findings yet. Run a deep scan from Manage to collect them.
                      </p>
                    )}
                  </div>
                </div>

                <div className="mt-4 space-y-2 border-t pt-3">
                  <div className="flex items-center justify-between">
                    <p className="font-medium text-sm">Source health</p>
                    <Button variant="ghost" size="sm" onClick={loadHealth} aria-label="Refresh source health">
                      <RefreshCwIcon className="size-3.5" />
                    </Button>
                  </div>
                  {health ? (
                    <Table>
                      <TableHeader>
                        <TableRow>
                          <TableHead>Source</TableHead>
                          <TableHead>Accepted</TableHead>
                          <TableHead>Errors</TableHead>
                        </TableRow>
                      </TableHeader>
                      <TableBody>
                        {Object.entries(health).map(([name, h]) => (
                          <TableRow key={name}>
                            <TableCell>{name}</TableCell>
                            <TableCell>{h.accepted}</TableCell>
                            <TableCell className={h.errors > 0 ? "text-destructive" : ""}>{h.errors}</TableCell>
                          </TableRow>
                        ))}
                      </TableBody>
                    </Table>
                  ) : (
                    <p className="text-sm text-muted-foreground">Loading…</p>
                  )}
                </div>
              </aside>
            </div>
          </div>
        </>
      )}
    </div>
  );
}
