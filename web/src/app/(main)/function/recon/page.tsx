"use client";

import * as React from "react";

import Link from "next/link";

import { PlayIcon, RefreshCwIcon, SearchIcon } from "lucide-react";
import { toast } from "sonner";

import { PageHeader } from "@/components/page-header";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { api } from "@/lib/api";

type MSHost = Awaited<ReturnType<typeof api.msHosts>>["hosts"][number];
type MSHostDetail = Awaited<ReturnType<typeof api.msHostDetail>>;

const PAGE_SIZE = 100;

function statusBadge(status?: number | null) {
  if (status == null) return <span className="text-muted-foreground">—</span>;
  const cls = status < 300 ? "bg-emerald-500/15 text-emerald-400" : status < 400 ? "bg-amber-500/15 text-amber-400" : "bg-red-500/15 text-red-400";
  return <span className={`rounded px-1.5 py-0.5 font-mono text-xs ${cls}`}>{status}</span>;
}

export default function ReconPage() {
  const [status, setStatus] = React.useState<Awaited<ReturnType<typeof api.msStatus>> | null>(null);
  const [targets, setTargets] = React.useState<{ root: string }[]>([]);
  const [targetRoot, setTargetRoot] = React.useState("");
  const [hosts, setHosts] = React.useState<MSHost[]>([]);
  const [total, setTotal] = React.useState(0);
  const [offset, setOffset] = React.useState(0);
  const [loadingHosts, setLoadingHosts] = React.useState(false);
  const [detail, setDetail] = React.useState<MSHostDetail | null>(null);
  const [health, setHealth] = React.useState<Record<string, { events: number; accepted: number; deduped: number; errors: number; last_error?: string }> | null>(null);
  const [mode, setMode] = React.useState("quick");
  const [rounds, setRounds] = React.useState(2);
  const [job, setJob] = React.useState<{ id: string; status: string; returncode: number | null; lines: string[] } | null>(null);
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
  const pollRef = React.useRef<ReturnType<typeof setInterval> | null>(null);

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
    api
      .msTargets()
      .then((r) => {
        setTargets(r.targets ?? []);
        if (r.targets?.[0]) setTargetRoot(r.targets[0].root);
      })
      .catch((e) => toast.error(`Failed to load targets: ${e.message}`));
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

  React.useEffect(() => () => {
    if (pollRef.current) clearInterval(pollRef.current);
  }, []);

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
      if (r.errors?.length) toast.error(`${r.errors.length} sync errors (see Asset Sync → Mosaic)`);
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
      const msg = `changes: ${r.new} new · ${r.dead} dead · ${r.flapping} flapping · ${r.events_created} feed events` +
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
      if (pollRef.current) clearInterval(pollRef.current);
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
      if (pollRef.current) clearInterval(pollRef.current);
      const tick = async () => {
        try {
          const s = await api.msScanStatus(launched.id);
          setJob(s);
          if (s.status !== "running") {
            if (pollRef.current) clearInterval(pollRef.current);
            loadHosts(offset);
            loadHealth();
          }
        } catch (e) {
          toast.error(`Status poll failed: ${(e as Error).message}`);
        }
      };
      await tick();
      pollRef.current = setInterval(tick, 2500);
    } catch (e) {
      toast.error(`Launch failed: ${(e as Error).message}`);
    }
  };

  return (
    <div className="p-4 md:p-6">
      <div className="mb-4">
        <PageHeader
          size="compact"
          eyebrow="Functions / Recon"
          title="Recon"
          accent="monitor"
          description="Mosaic-verified hostnames with provenance, probe attrs and scan launch"
        />
      </div>

      {!ready ? (
        <Card>
          <CardContent className="py-8 text-center text-muted-foreground text-sm">
            Mosaic data source is not ready. Configure it in{" "}
            <Link href="/function/sync" className="underline">
              Asset Sync → Mosaic
            </Link>
            .
          </CardContent>
        </Card>
      ) : (
        <div className="space-y-4">
          <Card>
            <CardHeader className="flex flex-row items-center justify-between">
              <CardTitle className="text-base">Mosaic services</CardTitle>
              <Button variant="ghost" size="sm" onClick={loadSvc}>
                <RefreshCwIcon className="size-4" /> Refresh
              </Button>
            </CardHeader>
            <CardContent className="space-y-3">
              {svcStatus ? (
                Object.values(svcStatus).map((svc) => (
                  <div key={svc.service} className="flex items-center gap-3 text-sm">
                    <span className="font-medium">{svc.service}</span>
                    <Badge variant={svc.active ? "default" : "outline"}>{svc.state}</Badge>
                    {svc.pid ? <span className="text-muted-foreground">pid {svc.pid}</span> : null}
                    {svc.since ? <span className="text-muted-foreground">since {svc.since}</span> : null}
                    <span className="ml-auto flex gap-1">
                      <Button variant="outline" size="sm" onClick={() => svcControl(svc.service, "start")}>Start</Button>
                      <Button variant="outline" size="sm" onClick={() => svcControl(svc.service, "restart")}>Restart</Button>
                      <Button variant="destructive" size="sm" onClick={() => svcControl(svc.service, "stop")}>Stop</Button>
                    </span>
                  </div>
                ))
              ) : (
                <p className="text-sm text-muted-foreground">Service status unavailable.</p>
              )}
              <div className="space-y-2 border-t pt-3">
                <p className="text-sm font-medium">Targets</p>
                {targets.map((t) => (
                  <div key={t.root} className="flex items-center gap-2 text-sm">
                    <span>{t.root}</span>
                    <Button variant="ghost" size="sm" className="text-destructive" onClick={() => deleteTarget(t.root)}>
                      Delete
                    </Button>
                  </div>
                ))}
                <div className="flex flex-wrap items-end gap-2">
                  <div className="space-y-1.5">
                    <Label>Root domain</Label>
                    <Input placeholder="example.com" value={newRoot} onChange={(e) => setNewRoot(e.target.value)} />
                  </div>
                  <div className="space-y-1.5">
                    <Label>Scope rules (one per line)</Label>
                    <Input
                      placeholder="allow_wildcard *.example.com"
                      value={newRules}
                      onChange={(e) => setNewRules(e.target.value)}
                      className="w-72"
                    />
                  </div>
                  <Button onClick={addTarget}>Add target</Button>
                </div>
                <p className="text-xs text-muted-foreground">
                  Rule kinds: allow_wildcard, allow_host, deny_host — deny wins. New targets scan from the Recon launch card.
                </p>
              </div>
            </CardContent>
          </Card>

          <Card>
            <CardHeader className="flex flex-row items-center justify-between">
              <CardTitle className="text-base">Verified hosts</CardTitle>
              <div className="flex items-center gap-2">
                <select
                  className="rounded-md border bg-background px-2 py-1 text-sm"
                  value={sort}
                  onChange={(e) => setSort(e.target.value)}
                  title="Sort hosts"
                >
                  <option value="host">Host A–Z</option>
                  <option value="status">Status ↑</option>
                  <option value="title">Title A–Z</option>
                  <option value="sources">Most sources</option>
                  <option value="juicy">Juicy first</option>
                </select>
                <select
                  className="rounded-md border bg-background px-2 py-1 text-sm"
                  value={targetRoot}
                  onChange={(e) => setTargetRoot(e.target.value)}
                >
                  {targets.map((t) => (
                    <option key={t.root} value={t.root}>
                      {t.root}
                    </option>
                  ))}
                </select>
                <Button variant="outline" size="sm" onClick={syncNow} disabled={!targetRoot}>
                  Sync to Obsidra
                </Button>
                <Button variant="outline" size="sm" onClick={checkChanges} disabled={!targetRoot}>
                  Check changes
                </Button>
                <Button variant="ghost" size="sm" onClick={() => loadHosts(offset)} disabled={loadingHosts}>
                  <RefreshCwIcon className={loadingHosts ? "size-4 animate-spin" : "size-4"} /> Refresh
                </Button>
              </div>
            </CardHeader>
            <CardContent>
              {syncMsg && <p className="mb-2 text-sm text-emerald-500">{syncMsg}</p>}
              <p className="mb-2 text-sm text-muted-foreground">
                {total.toLocaleString()} verified hosts
                {total > 0 && ` · showing ${offset + 1}–${Math.min(offset + PAGE_SIZE, total)}`}
              </p>
              <Table>
                <TableHeader>
                  <TableRow>
                    <TableHead>Host</TableHead>
                    <TableHead>Status</TableHead>
                    <TableHead>IPs</TableHead>
                    <TableHead>Ports</TableHead>
                    <TableHead>Title</TableHead>
                    <TableHead>Tech</TableHead>
                    <TableHead>Sources</TableHead>
                  </TableRow>
                </TableHeader>
                <TableBody>
                  {hosts.map((h) => (
                    <TableRow key={h.host} className="cursor-pointer" onClick={() => openDetail(h.host)}>
                      <TableCell className="font-medium">{h.host}</TableCell>
                      <TableCell>{statusBadge(h.attrs?.status)}</TableCell>
                      <TableCell>{h.ips.slice(0, 2).join(", ")}{h.ips.length > 2 ? ` +${h.ips.length - 2}` : ""}</TableCell>
                      <TableCell>{(h.ports ?? []).join(", ") || "—"}</TableCell>
                      <TableCell>{h.attrs?.title ?? "—"}</TableCell>
                      <TableCell>{(h.attrs?.tech ?? []).join(", ") || "—"}</TableCell>
                      <TableCell>{h.sources.join(", ")}</TableCell>
                    </TableRow>
                  ))}
                  {hosts.length === 0 && !loadingHosts && (
                    <TableRow>
                      <TableCell colSpan={7} className="text-muted-foreground">
                        No verified hosts for this target yet.
                      </TableCell>
                    </TableRow>
                  )}
                </TableBody>
              </Table>
              <div className="mt-3 flex items-center gap-2">
                <Button variant="outline" size="sm" disabled={offset === 0 || loadingHosts} onClick={() => loadHosts(Math.max(0, offset - PAGE_SIZE))}>
                  Previous
                </Button>
                <Button variant="outline" size="sm" disabled={offset + PAGE_SIZE >= total || loadingHosts} onClick={() => loadHosts(offset + PAGE_SIZE)}>
                  Next
                </Button>
              </div>

              {detail && (
                <div className="mt-4 space-y-3 border-t pt-3">
                  <div className="flex items-center gap-2">
                    <span className="font-semibold">{detail.value}</span>
                    <Badge variant="secondary">{detail.kind}</Badge>
                    {detail.verified ? <Badge>verified</Badge> : <Badge variant="outline">unverified</Badge>}
                    <span className="text-xs text-muted-foreground">sources: {detail.sources.join(", ")}</span>
                  </div>
                  <div className="space-y-2">
                    {!shotMissing ? (
                      <img
                        src={`/api/sync/mosaic/shot/${encodeURIComponent(detail.value)}?t=${shotBust}`}
                        alt={`Screenshot of ${detail.value}`}
                        className="max-h-72 rounded-md border object-contain"
                        onError={() => setShotMissing(true)}
                      />
                    ) : (
                      <p className="text-xs text-muted-foreground">No screenshot captured yet.</p>
                    )}
                    <Button variant="outline" size="sm" onClick={takeShot}>
                      {shotMissing ? "Take screenshot" : "Retake screenshot"}
                    </Button>
                  </div>
                  {detail.edges_out.length > 0 && (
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
                        {detail.edges_out.map((e, i) => (
                          <TableRow key={i}>
                            <TableCell>→ {e.kind}</TableCell>
                            <TableCell>{e.dst}</TableCell>
                            <TableCell>{e.verified ? "yes" : "no"}</TableCell>
                            <TableCell>{e.source}</TableCell>
                          </TableRow>
                        ))}
                        {detail.edges_in.map((e, i) => (
                          <TableRow key={`in-${i}`}>
                            <TableCell>← {e.kind}</TableCell>
                            <TableCell>{e.src}</TableCell>
                            <TableCell>{e.verified ? "yes" : "no"}</TableCell>
                            <TableCell>{e.source}</TableCell>
                          </TableRow>
                        ))}
                      </TableBody>
                    </Table>
                  )}
                  {Object.keys(detail.attrs ?? {}).length > 0 && (
                    <pre className="overflow-auto rounded-md border bg-muted/40 p-3 text-xs">{JSON.stringify(detail.attrs, null, 2)}</pre>
                  )}
                </div>
              )}
            </CardContent>
          </Card>

          <div className="grid gap-4 md:grid-cols-2">
            <Card>
              <CardHeader>
                <CardTitle className="text-base">Launch scan</CardTitle>
              </CardHeader>
              <CardContent className="space-y-3">
                <div className="flex items-end gap-3">
                  <div className="space-y-1.5">
                    <Label>Mode</Label>
                    <select className="rounded-md border bg-background px-2 py-1 text-sm" value={mode} onChange={(e) => setMode(e.target.value)}>
                      <option value="quick">quick</option>
                      <option value="deep">deep</option>
                    </select>
                  </div>
                  <div className="space-y-1.5">
                    <Label>Rounds</Label>
                    <Input type="number" min={1} max={5} value={rounds} onChange={(e) => setRounds(Number(e.target.value) || 2)} className="w-20" />
                  </div>
                  <Button onClick={launch} disabled={!targetRoot}>
                    <PlayIcon className="mr-2 size-4" /> Launch
                  </Button>
                </div>
                {job && (
                  <div className="space-y-2">
                    <p className="text-sm flex items-center gap-2">
                      <span>
                      Job <span className="font-mono">{job.id}</span> —{" "}
                      </span>
                      {job.status === "running" && (
                        <Button variant="destructive" size="sm" onClick={cancelJob}>
                          Cancel job
                        </Button>
                      )}
                    </p>
                    <p className="text-sm">
                      {job.status === "running" ? <span className="text-amber-500">running</span> : <>done (rc={job.returncode})</>}
                    </p>
                    <pre className="max-h-64 overflow-auto rounded-md border bg-muted/40 p-3 text-xs">{job.lines.join("\n") || "(no output yet)"}</pre>
                  </div>
                )}
              </CardContent>
            </Card>

            <Card>
              <CardHeader className="flex flex-row items-center justify-between">
                <CardTitle className="text-base">Source health</CardTitle>
                <Button variant="ghost" size="sm" onClick={loadHealth}>
                  <RefreshCwIcon className="size-4" />
                </Button>
              </CardHeader>
              <CardContent>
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
              </CardContent>
            </Card>
          </div>

          <Card>
            <CardHeader className="flex flex-row items-center justify-between">
              <CardTitle className="text-base">Findings (JS mining & deep checks)</CardTitle>
              <div className="flex items-center gap-2">
                <select
                  className="rounded-md border bg-background px-2 py-1 text-sm"
                  value={findType}
                  onChange={(e) => setFindType(e.target.value)}
                >
                  <option value="endpoint">Endpoints (JS crawl)</option>
                  <option value="open-port">Open ports</option>
                  <option value="params">Parameters</option>
                  <option value="email">Emails</option>
                  <option value="secret-candidate">Secret candidates</option>
                </select>
                <Button variant="ghost" size="sm" onClick={loadFindings}>
                  <RefreshCwIcon className="size-4" /> Refresh
                </Button>
              </div>
            </CardHeader>
            <CardContent>
              <p className="mb-2 text-sm text-muted-foreground">
                {findTotal.toLocaleString()} {findType} finding(s){findTotal > 100 ? " · showing first 100" : ""}
              </p>
              <Table>
                <TableHeader>
                  <TableRow>
                    <TableHead>Finding</TableHead>
                    <TableHead>Host</TableHead>
                    <TableHead>Source</TableHead>
                  </TableRow>
                </TableHeader>
                <TableBody>
                  {findings.map((f, i) => (
                    <TableRow key={`${f.value}-${i}`}>
                      <TableCell className="max-w-md truncate font-mono text-xs">{f.value}</TableCell>
                      <TableCell>{f.host}</TableCell>
                      <TableCell className="text-xs text-muted-foreground">{f.source_url ?? f.pattern ?? ""}</TableCell>
                    </TableRow>
                  ))}
                  {findings.length === 0 && (
                    <TableRow>
                      <TableCell colSpan={3} className="text-muted-foreground">
                        No {findType} findings yet — run a deep scan (crawl stage) first.
                      </TableCell>
                    </TableRow>
                  )}
                </TableBody>
              </Table>
            </CardContent>
          </Card>

          <p className="flex items-center gap-2 text-xs text-muted-foreground">
            <SearchIcon className="size-3.5" /> Data comes from the Mosaic MCP data source; configure or re-sync in Asset Sync → Mosaic.
          </p>
        </div>
      )}
    </div>
  );
}
