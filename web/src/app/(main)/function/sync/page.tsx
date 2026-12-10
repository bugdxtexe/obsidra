"use client";

import * as React from "react";

import { AlertCircleIcon, CheckCircle2Icon, DownloadIcon, PlugZapIcon, RefreshCwIcon, SearchIcon } from "lucide-react";
import { toast } from "sonner";

import { PageHeader } from "@/components/page-header";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { Checkbox } from "@/components/ui/checkbox";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui/tabs";
import { api } from "@/lib/api";
import type { SSProject, SSTask } from "@/lib/types";

type SSStatus = {
  exists: boolean;
  configured: boolean;
  agent_bindings?: number;
  enabled: boolean;
  reachable: boolean;
  url?: string;
  tools: string[];
};

type Dimension = "project" | "task";

const ASSET_TYPES: { key: string; label: string }[] = [
  { key: "subdomain", label: "Subdomain" },
  { key: "service", label: "Service" },
  { key: "app", label: "App" },
];

export default function AssetSyncPage() {
  return (
    <div className="p-4 md:p-6">
      <div className="mb-4">
        <PageHeader
          size="compact"
          eyebrow="Functions / Asset sync"
          title="Asset sync"
          accent="monitor"
          description="Import assets from external data sources"
        />
      </div>
      <Tabs defaultValue="scopesentry">
        <TabsList>
          <TabsTrigger value="scopesentry">ScopeSentry</TabsTrigger>
          <TabsTrigger value="mosaic">Mosaic</TabsTrigger>
        </TabsList>
        <TabsContent value="scopesentry" className="mt-4">
          <ScopeSentryPanel />
        </TabsContent>
        <TabsContent value="mosaic" className="mt-4">
          <MosaicPanel />
        </TabsContent>
      </Tabs>
    </div>
  );
}

function ScopeSentryPanel() {
  const [status, setStatus] = React.useState<SSStatus | null>(null);
  const [loadingStatus, setLoadingStatus] = React.useState(true);

  const loadStatus = React.useCallback(() => {
    setLoadingStatus(true);
    api
      .ssStatus()
      .then(setStatus)
      .catch((e) => toast.error(`Failed to read source status: ${e.message}`))
      .finally(() => setLoadingStatus(false));
  }, []);

  React.useEffect(() => {
    loadStatus();
  }, [loadStatus]);

  const ready = !!status && status.exists && status.configured && status.enabled;

  return (
    <div className="space-y-4">
      <DataSourceCard status={status} loading={loadingStatus} onChanged={loadStatus} />
      {ready ? (
        <SyncWorkbench />
      ) : (
        <Card>
          <CardContent className="py-8 text-center text-muted-foreground text-sm">
            Once a source is ready, pick a project or task to sync.
          </CardContent>
        </Card>
      )}
    </div>
  );
}

// ── Data source status card ─────────────────────────────────────────────────────────────

function DataSourceCard({
  status,
  loading,
  onChanged,
}: {
  status: SSStatus | null;
  loading: boolean;
  onChanged: () => void;
}) {
  const [url, setUrl] = React.useState("");
  const [apiKey, setApiKey] = React.useState("");
  const [busy, setBusy] = React.useState(false);

  React.useEffect(() => {
    if (status?.url) setUrl(status.url);
  }, [status?.url]);

  const create = async () => {
    setBusy(true);
    try {
      await api.ssDatasource({});
      toast.success("ScopeSentry data source created; fill in the address and key");
      onChanged();
    } catch (e) {
      toast.error(`Create failed: ${(e as Error).message}`);
    } finally {
      setBusy(false);
    }
  };

  const save = async () => {
    if (!url.trim()) return toast.error("Enter the MCP address");
    setBusy(true);
    try {
      const r = await api.ssDatasource({ url: url.trim(), api_key: apiKey.trim() });
      toast.success(r.enabled ? "Data source saved and enabled" : "Saved (enable conditions not met yet)");
      setApiKey("");
      onChanged();
    } catch (e) {
      toast.error(`Save failed: ${(e as Error).message}`);
    } finally {
      setBusy(false);
    }
  };

  return (
    <Card>
      <CardHeader className="flex flex-row items-center justify-between">
        <CardTitle className="flex items-center gap-2 text-base">
          <PlugZapIcon className="size-4" /> Data source status
          <StatusBadge status={status} loading={loading} />
        </CardTitle>
        <Button variant="ghost" size="sm" onClick={onChanged} disabled={loading}>
          <RefreshCwIcon className={loading ? "size-4 animate-spin" : "size-4"} /> Refresh
        </Button>
      </CardHeader>
      <CardContent className="space-y-3">
        {!status?.exists ? (
          <div className="flex items-center justify-between gap-4">
            <p className="text-muted-foreground text-sm">
              No ScopeSentry data source yet. Creating one adds a placeholder MCP (blank address/key, disabled).
            </p>
            <Button onClick={create} disabled={busy}>
              Create data source
            </Button>
          </div>
        ) : (
          <>
            {!status.configured && (
              <p className="text-amber-800 dark:text-amber-400 text-sm [text-shadow:0_0_10px_rgb(255_154_61/0.35)] dark:text-amber-500">
                The data source exists but is unconfigured; fill in the MCP address and API key, then enable it.
              </p>
            )}
            {status.configured && !status.enabled && (
              <p className="text-amber-800 dark:text-amber-400 text-sm [text-shadow:0_0_10px_rgb(255_154_61/0.35)] dark:text-amber-500">
                Configured but disabled; saving enables it automatically.
              </p>
            )}
            {status.enabled && status.reachable && (status.agent_bindings ?? 0) === 0 && (
              <p className="text-amber-800 dark:text-amber-400 text-sm [text-shadow:0_0_10px_rgb(255_154_61/0.35)] dark:text-amber-500">
                Reachable, but not bound to any agent: the sync works, while agents cannot call ScopeSentry tools
                until you enable this MCP in System &rarr; MCP / agent visibility.
              </p>
            )}
            <div className="grid gap-3 md:grid-cols-2">
              <div className="space-y-1.5">
                <Label>MCP address</Label>
                <Input placeholder="http://<host>:8082/mcp" value={url} onChange={(e) => setUrl(e.target.value)} />
              </div>
              <div className="space-y-1.5">
                <Label>API key (X-API-Key, blank keeps the current value)</Label>
                <Input
                  type="password"
                  placeholder="ssk_..."
                  value={apiKey}
                  onChange={(e) => setApiKey(e.target.value)}
                />
              </div>
            </div>
            <div className="flex items-center gap-2">
              <Button onClick={save} disabled={busy}>
                Save and enable
              </Button>
              {status.enabled && status.tools.length > 0 && (
                <span className="text-muted-foreground text-xs">{status.tools.length} tools discovered</span>
              )}
            </div>
          </>
        )}
      </CardContent>
    </Card>
  );
}

function StatusBadge({ status, loading }: { status: SSStatus | null; loading: boolean }) {
  if (loading || !status) return <Badge variant="secondary">Checking...</Badge>;
  if (!status.exists) return <Badge variant="destructive">Not created</Badge>;
  if (!status.configured) return <Badge variant="outline">Unconfigured</Badge>;
  if (!status.enabled) return <Badge variant="outline">Disabled</Badge>;
  if (status.reachable)
    return (
      <Badge className="bg-gradient-to-r from-emerald-500 to-teal-400 shadow-[0_0_14px_-2px_rgb(0_255_163/0.55)] hover:from-emerald-400 hover:to-teal-300">
        <CheckCircle2Icon className="mr-1 size-3" /> Connected
      </Badge>
    );
  return (
    <Badge variant="destructive">
      <AlertCircleIcon className="mr-1 size-3" /> Unreachable
    </Badge>
  );
}

// ── Sync workspace (project / task dimension)────────────────────────────────────────────────

function SyncWorkbench() {
  const [dimension, setDimension] = React.useState<Dimension>("project");
  const [assetTypes, setAssetTypes] = React.useState<Record<string, boolean>>({
    subdomain: true,
    service: true,
    app: true,
  });
  const [createCompany, setCreateCompany] = React.useState(true);

  const [projects, setProjects] = React.useState<SSProject[]>([]);
  const [tasks, setTasks] = React.useState<SSTask[]>([]);
  const [loading, setLoading] = React.useState(false);
  const [search, setSearch] = React.useState("");
  const [page, setPage] = React.useState(1);
  const [selected, setSelected] = React.useState<Set<string>>(new Set());

  const [syncing, setSyncing] = React.useState(false);
  const [result, setResult] = React.useState<Awaited<ReturnType<typeof api.ssSync>> | null>(null);

  const load = React.useCallback(() => {
    setLoading(true);
    setSelected(new Set());
    const fn =
      dimension === "project"
        ? api.ssProjects(page, 50, search).then((r) => setProjects(r.projects))
        : api.ssTasks(page, 50, search).then(setTasks);
    fn.catch((e) => toast.error(`Failed to load list: ${e.message}`)).finally(() => setLoading(false));
  }, [dimension, page, search]);

  React.useEffect(() => {
    load();
  }, [load]);

  const rows = dimension === "project" ? projects : tasks;
  const idOf = (row: SSProject | SSTask) => (dimension === "project" ? (row as SSProject).id : (row as SSTask).name);

  const toggle = (id: string) => {
    setSelected((prev) => {
      const next = new Set(prev);
      if (next.has(id)) next.delete(id);
      else next.add(id);
      return next;
    });
  };
  const toggleAll = () => {
    setSelected((prev) => (prev.size === rows.length ? new Set() : new Set(rows.map(idOf))));
  };

  const chosenTypes = ASSET_TYPES.filter((t) => assetTypes[t.key]).map((t) => t.key);


  const runSync = async () => {
    if (selected.size === 0) return toast.error(`Select at least one ${dimension === "project" ? "project" : "task"}`);
    if (chosenTypes.length === 0) return toast.error("Select at least one asset type");
    setSyncing(true);
    setResult(null);
    try {
      const r = await api.ssSync({
        dimension,
        targets: [...selected],
        asset_types: chosenTypes,
        create_company: dimension === "project" ? createCompany : false,
      });
      setResult(r);
      const total = Object.values(r.synced ?? {}).reduce((a, b) => a + b, 0);
      toast.success(`Sync complete, ${total} assets imported`);
    } catch (e) {
      toast.error(`Sync failed: ${(e as Error).message}`);
    } finally {
      setSyncing(false);
    }
  };

  const renderRows = () => {
    if (loading) {
      return (
        <TableRow>
          <TableCell colSpan={4} className="py-8 text-center text-muted-foreground text-sm">
            Loading...
          </TableCell>
        </TableRow>
      );
    }
    if (rows.length === 0) {
      return (
        <TableRow>
          <TableCell colSpan={4} className="py-8 text-center text-muted-foreground text-sm">
            No data
          </TableCell>
        </TableRow>
      );
    }
    if (dimension === "project") {
      return projects.map((p) => (
        <TableRow key={p.id} className="cursor-pointer" onClick={() => toggle(p.id)}>
          <TableCell onClick={(e) => e.stopPropagation()}>
            <Checkbox checked={selected.has(p.id)} onCheckedChange={() => toggle(p.id)} />
          </TableCell>
          <TableCell className="font-medium">{p.name}</TableCell>
          <TableCell>{p.tag ? <Badge variant="secondary">{p.tag}</Badge> : "n/a"}</TableCell>
          <TableCell className="text-right">{p.AssetCount ?? 0}</TableCell>
        </TableRow>
      ));
    }
    return tasks.map((t) => (
      <TableRow key={t.id} className="cursor-pointer" onClick={() => toggle(t.name)}>
        <TableCell onClick={(e) => e.stopPropagation()}>
          <Checkbox checked={selected.has(t.name)} onCheckedChange={() => toggle(t.name)} />
        </TableCell>
        <TableCell className="font-medium">{t.name}</TableCell>
        <TableCell>
          <Badge variant={t.progress === 100 ? "secondary" : "outline"}>
            {t.progress != null ? `${t.progress}%` : "n/a"}
          </Badge>
        </TableCell>
        <TableCell className="text-muted-foreground text-xs">{t.endTime || t.creatTime || "n/a"}</TableCell>
      </TableRow>
    ));
  };

  return (
    <Card>
      <CardHeader>
        <CardTitle className="text-base">Choose data to sync</CardTitle>
      </CardHeader>
      <CardContent className="space-y-4">
        {/* Dimension switch */}
        <Tabs
          value={dimension}
          onValueChange={(v) => {
            setDimension(v as Dimension);
            setPage(1);
          }}
        >
          <TabsList>
            <TabsTrigger value="project">By project</TabsTrigger>
            <TabsTrigger value="task">By task</TabsTrigger>
          </TabsList>
        </Tabs>

        {/* Asset types + options */}
        <div className="flex flex-wrap items-center gap-4">
          <span className="font-medium text-sm">Sync assets:</span>
          {ASSET_TYPES.map((t) => (
            <label key={t.key} htmlFor={`at-${t.key}`} className="flex items-center gap-1.5 text-sm">
              <Checkbox
                id={`at-${t.key}`}
                checked={!!assetTypes[t.key]}
                onCheckedChange={(c) => setAssetTypes((prev) => ({ ...prev, [t.key]: !!c }))}
              />
              {t.label}
            </label>
          ))}
          {dimension === "project" && (
            <label htmlFor="create-company" className="flex items-center gap-1.5 text-sm">
              <Checkbox id="create-company" checked={createCompany} onCheckedChange={(c) => setCreateCompany(!!c)} />
              Create companies per project and write their asset scope
            </label>
          )}
        </div>

        {/* Search + actions */}
        <div className="flex items-center gap-2">
          <div className="relative max-w-xs flex-1">
            <SearchIcon className="absolute top-1/2 left-2 size-4 -translate-y-1/2 text-muted-foreground" />
            <Input
              className="pl-8"
              placeholder={dimension === "project" ? "Search project name" : "Search task name"}
              value={search}
              onChange={(e) => setSearch(e.target.value)}
              onKeyDown={(e) => {
                if (e.key === "Enter") {
                  setPage(1);
                  load();
                }
              }}
            />
          </div>
          <Button variant="outline" size="sm" onClick={load} disabled={loading}>
            <RefreshCwIcon className={loading ? "size-4 animate-spin" : "size-4"} />
          </Button>
          <div className="flex-1" />
          <span className="text-muted-foreground text-xs">{selected.size} selected</span>
          <Button onClick={runSync} disabled={syncing || selected.size === 0}>
            <DownloadIcon className={syncing ? "size-4 animate-pulse" : "size-4"} /> Sync selected
          </Button>
        </div>

        {/* List */}
        <div className="rounded-md border">
          <Table>
            <TableHeader>
              <TableRow>
                <TableHead className="w-10">
                  <Checkbox checked={rows.length > 0 && selected.size === rows.length} onCheckedChange={toggleAll} />
                </TableHead>
                <TableHead>{dimension === "project" ? "Project" : "Task"}</TableHead>
                {dimension === "project" ? (
                  <>
                    <TableHead>Tags</TableHead>
                    <TableHead className="text-right">Assets</TableHead>
                  </>
                ) : (
                  <>
                    <TableHead>Status</TableHead>
                    <TableHead>Time</TableHead>
                  </>
                )}
              </TableRow>
            </TableHeader>
            <TableBody>{renderRows()}</TableBody>
          </Table>
        </div>

        {/* Pagination */}
        <div className="flex items-center justify-end gap-2">
          <Button variant="outline" size="sm" disabled={page <= 1 || loading} onClick={() => setPage((p) => p - 1)}>
            Previous
          </Button>
          <span className="text-muted-foreground text-xs">Page {page}</span>
          <Button
            variant="outline"
            size="sm"
            disabled={rows.length < 50 || loading}
            onClick={() => setPage((p) => p + 1)}
          >
            Next
          </Button>
        </div>

        {/* Result */}
        {result && <SyncResult result={result} />}
      </CardContent>
    </Card>
  );
}

function SyncResult({ result }: { result: Awaited<ReturnType<typeof api.ssSync>> }) {
  const synced = result.synced ?? {};
  const labels: Record<string, string> = { subdomain: "Subdomain", service: "Service", app: "App", ip: "IP" };
  return (
    <div className="space-y-2 rounded-md border bg-muted/40 p-3 text-sm">
      <div className="flex flex-wrap gap-3">
        {Object.entries(synced).map(([k, v]) => (
          <Badge key={k} variant="secondary">
            {labels[k] ?? k}: {v}
          </Badge>
        ))}
      </div>
      {result.companies && result.companies.length > 0 && (
        <p className="text-muted-foreground">New/updated companies: {result.companies.join(", ")}</p>
      )}
      {result.scope && result.scope.length > 0 && (
        <ul className="text-muted-foreground">
          {result.scope.map((row) => (
            <li key={row.company}>
              Company scope for {row.company}: {row.added} rule(s) written from {row.roots} target line(s)
              {row.invalid > 0 ? `, ${row.invalid} refused` : ""}
              {row.skipped > 0 ? `, ${row.skipped} duplicate(s) skipped` : ""}
            </li>
          ))}
        </ul>
      )}
      {result.warnings && result.warnings.length > 0 && (
        <ul className="list-inside list-disc text-amber-800 dark:text-amber-400 [text-shadow:0_0_10px_rgb(255_154_61/0.35)] dark:text-amber-500">
          {result.warnings.map((wm) => (
            <li key={wm}>{wm}</li>
          ))}
        </ul>
      )}
      {result.errors && result.errors.length > 0 && (
        <ul className="list-inside list-disc text-destructive">
          {result.errors.slice(0, 20).map((em) => (
            <li key={em}>{em}</li>
          ))}
          {result.errors.length > 20 && <li>...{result.errors.length} errors</li>}
        </ul>
      )}
    </div>
  );
}

// ── Mosaic panel (recon data source, mirrors ScopeSentry) ────────────────────

type MSTarget = { root: string; program?: string; verified?: number; rules?: unknown[] };

const MS_ASSET_TYPES: { key: string; label: string }[] = [
  { key: "subdomain", label: "Subdomain" },
  { key: "service", label: "Service" },
  { key: "ip", label: "IP" },
  { key: "endpoint", label: "Endpoint" },
];

function MosaicPanel() {
  const [status, setStatus] = React.useState<SSStatus | null>(null);
  const [loadingStatus, setLoadingStatus] = React.useState(true);
  const [url, setUrl] = React.useState("");
  const [apiKey, setApiKey] = React.useState("");
  const [busy, setBusy] = React.useState(false);
  const [targets, setTargets] = React.useState<MSTarget[]>([]);
  const [selected, setSelected] = React.useState<Set<string>>(new Set());
  const [createCompany, setCreateCompany] = React.useState(true);
  const [dimension, setDimension] = React.useState<"target" | "changed">("target");
  const [assetTypes, setAssetTypes] = React.useState<Record<string, boolean>>({
    subdomain: true,
    service: true,
    ip: true,
    endpoint: true,
  });
  const [search, setSearch] = React.useState("");
  const [syncing, setSyncing] = React.useState(false);
  const [result, setResult] = React.useState<Awaited<ReturnType<typeof api.msSync>> | null>(null);

  const loadStatus = React.useCallback(() => {
    setLoadingStatus(true);
    api
      .msStatus()
      .then((s) => {
        setStatus(s);
        if (s.url) setUrl(s.url);
      })
      .catch((e) => toast.error(`Failed to read source status: ${e.message}`))
      .finally(() => setLoadingStatus(false));
  }, []);

  const loadTargets = React.useCallback(() => {
    api
      .msTargets()
      .then((r) => setTargets(r.targets ?? []))
      .catch((e) => toast.error(`Failed to load mosaic targets: ${e.message}`));
  }, []);

  React.useEffect(() => {
    loadStatus();
  }, [loadStatus]);

  const ready = !!status && status.exists && status.configured && status.enabled;

  React.useEffect(() => {
    if (ready) loadTargets();
  }, [ready, loadTargets]);

  const save = async () => {
    if (!url.trim()) return toast.error("Enter the MCP address");
    setBusy(true);
    try {
      const r = await api.msDatasource({ url: url.trim(), api_key: apiKey.trim() });
      toast.success(r.enabled ? "Data source saved and enabled" : "Saved (enable conditions not met yet)");
      setApiKey("");
      loadStatus();
    } catch (e) {
      toast.error(`Save failed: ${(e as Error).message}`);
    } finally {
      setBusy(false);
    }
  };

  const toggle = (root: string) => {
    setSelected((prev) => {
      const next = new Set(prev);
      if (next.has(root)) next.delete(root);
      else next.add(root);
      return next;
    });
  };

  const filteredTargets = targets.filter((t) => !search || t.root.toLowerCase().includes(search.toLowerCase()));
  const toggleAll = () => {
    setSelected((prev) => (prev.size === filteredTargets.length ? new Set() : new Set(filteredTargets.map((t) => t.root))));
  };
  const chosenTypes = MS_ASSET_TYPES.filter((t) => assetTypes[t.key]).map((t) => t.key);

  const runSync = async () => {
    if (selected.size === 0) return toast.error("Select at least one target");
    if (chosenTypes.length === 0) return toast.error("Select at least one asset type");
    setSyncing(true);
    setResult(null);
    try {
      const r = await api.msSync({
        targets: [...selected],
        create_company: createCompany,
        asset_types: chosenTypes,
        only_new: dimension === "changed",
      });
      setResult(r);
      const total = Object.values(r.synced ?? {}).reduce((a, b) => a + b, 0);
      toast.success(`Sync complete, ${total} assets imported`);
    } catch (e) {
      toast.error(`Sync failed: ${(e as Error).message}`);
    } finally {
      setSyncing(false);
    }
  };

  return (
    <div className="space-y-4">
      <Card>
        <CardHeader className="flex flex-row items-center justify-between">
          <CardTitle className="flex items-center gap-2 text-base">
            <PlugZapIcon className="size-4" /> Mosaic data source status
            <StatusBadge status={status} loading={loadingStatus} />
          </CardTitle>
          <Button variant="ghost" size="sm" onClick={loadStatus} disabled={loadingStatus}>
            <RefreshCwIcon className={loadingStatus ? "size-4 animate-spin" : "size-4"} /> Refresh
          </Button>
        </CardHeader>
        <CardContent className="space-y-3">
          {!status?.exists ? (
            <p className="text-sm text-muted-foreground">
              No Mosaic data source yet. Save an MCP address below to create it (mosaic serve:{" "}
              <code>mosaic mcp-serve</code>, default port 8091; API key optional for localhost).
            </p>
          ) : (
            (status.enabled && status.reachable && (status.agent_bindings ?? 0) === 0 && (
              <p className="text-amber-800 dark:text-amber-400 text-sm">
                Reachable, but not bound to any agent: the sync works, while agents cannot call Mosaic
                tools until you enable this MCP in System → MCP / agent visibility.
              </p>
            ))
          )}
          <div className="grid gap-3 md:grid-cols-2">
            <div className="space-y-1.5">
              <Label>MCP address</Label>
              <Input placeholder="http://<host>:8091/mcp" value={url} onChange={(e) => setUrl(e.target.value)} />
            </div>
            <div className="space-y-1.5">
              <Label>API key (X-API-Key, optional; blank keeps current)</Label>
              <Input type="password" placeholder="(none)" value={apiKey} onChange={(e) => setApiKey(e.target.value)} />
            </div>
          </div>
          <div className="flex items-center gap-2">
            <Button onClick={save} disabled={busy}>
              Save and enable
            </Button>
            {status?.enabled && status.tools.length > 0 && (
              <span className="text-muted-foreground text-xs">{status.tools.length} tools discovered</span>
            )}
          </div>
        </CardContent>
      </Card>

      {ready ? (
        <Card>
          <CardHeader>
            <CardTitle className="text-base">Choose data to sync</CardTitle>
          </CardHeader>
          <CardContent className="space-y-4">
            <Tabs
              value={dimension}
              onValueChange={(v) => setDimension(v as "target" | "changed")}
            >
              <TabsList>
                <TabsTrigger value="target">By target</TabsTrigger>
                <TabsTrigger value="changed">By changed only</TabsTrigger>
              </TabsList>
            </Tabs>

            <div className="flex flex-wrap items-center gap-4">
              <span className="font-medium text-sm">Sync assets:</span>
              {MS_ASSET_TYPES.map((t) => (
                <label key={t.key} htmlFor={`msat-${t.key}`} className="flex items-center gap-1.5 text-sm">
                  <Checkbox
                    id={`msat-${t.key}`}
                    checked={!!assetTypes[t.key]}
                    onCheckedChange={(c) => setAssetTypes((prev) => ({ ...prev, [t.key]: !!c }))}
                  />
                  {t.label}
                </label>
              ))}
              <label htmlFor="ms-create-company" className="flex items-center gap-1.5 text-sm">
                <Checkbox
                  id="ms-create-company"
                  checked={createCompany}
                  onCheckedChange={(c) => setCreateCompany(!!c)}
                />
                Create companies per target and write their asset scope
              </label>
            </div>

            <div className="flex items-center gap-2">
              <div className="relative max-w-xs flex-1">
                <SearchIcon className="absolute top-1/2 left-2 size-4 -translate-y-1/2 text-muted-foreground" />
                <Input
                  className="pl-8"
                  placeholder="Search target root"
                  value={search}
                  onChange={(e) => setSearch(e.target.value)}
                />
              </div>
              <Button variant="outline" size="sm" onClick={loadTargets}>
                <RefreshCwIcon className="size-4" />
              </Button>
              <div className="flex-1" />
              <span className="text-muted-foreground text-xs">{selected.size} selected</span>
              <Button onClick={runSync} disabled={syncing || selected.size === 0}>
                <DownloadIcon className={syncing ? "size-4 animate-pulse" : "size-4"} /> Sync selected
              </Button>
            </div>

            <div className="rounded-md border">
              <Table>
                <TableHeader>
                  <TableRow>
                    <TableHead className="w-10">
                      <Checkbox
                        checked={filteredTargets.length > 0 && selected.size === filteredTargets.length}
                        onCheckedChange={toggleAll}
                      />
                    </TableHead>
                    <TableHead>Target</TableHead>
                    <TableHead>Rules</TableHead>
                    <TableHead className="text-right">Verified</TableHead>
                  </TableRow>
                </TableHeader>
                <TableBody>
                  {filteredTargets.length === 0 ? (
                    <TableRow>
                      <TableCell colSpan={4} className="py-8 text-center text-muted-foreground text-sm">
                        {targets.length === 0 ? "No targets in mosaic yet." : "No targets match the search."}
                      </TableCell>
                    </TableRow>
                  ) : (
                    filteredTargets.map((t) => (
                      <TableRow key={t.root} className="cursor-pointer" onClick={() => toggle(t.root)}>
                        <TableCell onClick={(e) => e.stopPropagation()}>
                          <Checkbox checked={selected.has(t.root)} onCheckedChange={() => toggle(t.root)} />
                        </TableCell>
                        <TableCell className="font-medium">
                          {t.root}
                          {t.program ? <Badge variant="secondary" className="ml-2">{t.program}</Badge> : null}
                        </TableCell>
                        <TableCell>{t.rules?.length ?? 0}</TableCell>
                        <TableCell className="text-right">{t.verified ?? "n/a"}</TableCell>
                      </TableRow>
                    ))
                  )}
                </TableBody>
              </Table>
            </div>
            {dimension === "changed" && (
              <p className="text-muted-foreground text-xs">
                Changed-only syncs hosts the latest continuous diff marked new (run a scan cycle first if none).
              </p>
            )}

            {result && (
              <div className="space-y-2 text-sm">
                <p>
                  Synced:{" "}
                  {Object.entries(result.synced ?? {})
                    .map(([k, v]) => `${k}=${v}`)
                    .join(", ")}
                  {result.companies && result.companies.length > 0 && <> · companies: {result.companies.join(", ")}</>}
                  {result.programs && result.programs.length > 0 && <> · programs: {result.programs.join(", ")}</>}
                </p>
                {result.warnings && result.warnings.length > 0 && (
                  <ul className="list-inside list-disc text-amber-500">
                    {result.warnings.slice(0, 10).map((wm) => (
                      <li key={wm}>{wm}</li>
                    ))}
                  </ul>
                )}
                {result.errors && result.errors.length > 0 && (
                  <ul className="list-inside list-disc text-destructive">
                    {result.errors.slice(0, 20).map((em) => (
                      <li key={em}>{em}</li>
                    ))}
                    {result.errors.length > 20 && <li>...{result.errors.length} errors</li>}
                  </ul>
                )}
              </div>
            )}
          </CardContent>
        </Card>
      ) : (
        <Card>
          <CardContent className="py-8 text-center text-muted-foreground text-sm">
            Once a source is ready, pick a mosaic target to sync into companies and assets.
          </CardContent>
        </Card>
      )}
    </div>
  );
}
