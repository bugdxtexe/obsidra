"use client";

import * as React from "react";

import { CopyIcon, KeyRoundIcon, PlusIcon, RefreshCwIcon, ServerIcon, Trash2Icon } from "lucide-react";
import { toast } from "sonner";

import { PageHeader } from "@/components/page-header";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { Checkbox } from "@/components/ui/checkbox";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Sheet, SheetContent, SheetDescription, SheetHeader, SheetTitle } from "@/components/ui/sheet";
import { Switch } from "@/components/ui/switch";
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui/tabs";
import { Textarea } from "@/components/ui/textarea";
import { api } from "@/lib/api";
import type { Agent, MCPServer, MCPToken, MCPTool } from "@/lib/types";
import { copyText } from "@/lib/utils";

type Transport = "stdio" | "http" | "sse";
type FormState = {
  name: string;
  transport: Transport;
  command: string;
  args: string;
  url: string;
  env: string;
  insecure: boolean;
};
const emptyForm: FormState = {
  name: "",
  transport: "stdio",
  command: "",
  args: "",
  url: "",
  env: "",
  insecure: false,
};

function formatWhen(iso?: string): string {
  if (!iso) return "unknown";
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return "unknown";
  return d.toLocaleString("en-US", { hour12: false });
}

export default function MCPPage() {
  const [servers, setServers] = React.useState<MCPServer[]>([]);
  const [agents, setAgents] = React.useState<Agent[]>([]);
  const [visibility, setVisibility] = React.useState<Record<number, string[]>>({});

  const [open, setOpen] = React.useState(false);
  const [editing, setEditing] = React.useState<MCPServer | null>(null); // null = add mode
  const [tab, setTab] = React.useState<"config" | "tools">("config");
  const [form, setForm] = React.useState<FormState>(emptyForm);
  const [saving, setSaving] = React.useState(false);
  const [tools, setTools] = React.useState<MCPTool[]>([]);
  const [toolsLoading, setToolsLoading] = React.useState(false);
  const [refreshing, setRefreshing] = React.useState(false);
  const [refreshingAll, setRefreshingAll] = React.useState(false);

  // Inbound MCP access tokens (this app as an MCP server, POST /mcp).
  const [tokens, setTokens] = React.useState<MCPToken[]>([]);
  const [tokenName, setTokenName] = React.useState("");
  const [tokenRead, setTokenRead] = React.useState(true);
  const [tokenTaskControl, setTokenTaskControl] = React.useState(false);
  const [tokenTaskCreate, setTokenTaskCreate] = React.useState(false);
  const [creatingToken, setCreatingToken] = React.useState(false);
  const [freshToken, setFreshToken] = React.useState("");
  const [tokenCopied, setTokenCopied] = React.useState(false);
  const [origin, setOrigin] = React.useState("");

  const load = React.useCallback(() => {
    api
      .agents()
      .then(setAgents)
      .catch(() => {});
    api
      .mcpServers()
      .then((ss) => {
        setServers(ss);
        ss.forEach((s) =>
          api
            .resourceVisibility("mcp", s.id)
            .then((ids) => setVisibility((v) => ({ ...v, [s.id]: ids })))
            .catch(() => {}),
        );
      })
      .catch(() => {});
  }, []);
  const loadTokens = React.useCallback(() => {
    api
      .mcpTokens()
      .then(setTokens)
      .catch(() => {});
  }, []);
  React.useEffect(() => {
    load();
  }, [load]);
  React.useEffect(() => {
    loadTokens();
    setOrigin(window.location.origin);
  }, [loadTokens]);

  const tokenScopes = React.useMemo(() => {
    const scopes: string[] = [];
    if (tokenRead) scopes.push("read");
    if (tokenTaskControl) scopes.push("task_control");
    if (tokenTaskCreate) scopes.push("task_create");
    return scopes;
  }, [tokenRead, tokenTaskControl, tokenTaskCreate]);

  async function createToken() {
    if (!tokenName.trim() || tokenScopes.length === 0) return;
    setCreatingToken(true);
    try {
      const created = await api.createMcpToken(tokenName.trim(), tokenScopes);
      setFreshToken(created.token);
      setTokenName("");
      loadTokens();
      toast.success("Token created");
    } catch (e) {
      toast.error(String(e));
    } finally {
      setCreatingToken(false);
    }
  }

  async function revokeToken(t: MCPToken) {
    try {
      await api.revokeMcpToken(t.id);
      loadTokens();
      toast.success("Token revoked");
    } catch (e) {
      toast.error(String(e));
    }
  }

  async function copyFreshToken() {
    if (!(await copyText(freshToken))) {
      toast.error("Copy failed, select the token text manually");
      return;
    }
    setTokenCopied(true);
    window.setTimeout(() => setTokenCopied(false), 1500);
  }

  function setF(patch: Partial<FormState>) {
    setForm((f) => ({ ...f, ...patch }));
  }

  function parseEnv(text: string): Record<string, string> {
    const out: Record<string, string> = {};
    for (const line of text.split("\n")) {
      const trimmed = line.trim();
      if (!trimmed) continue;
      const idx = trimmed.indexOf("=");
      if (idx > 0) {
        const key = trimmed.slice(0, idx).trim();
        if (key) out[key] = trimmed.slice(idx + 1).trim();
      }
    }
    return out;
  }
  function envToText(env: Record<string, string> | undefined): string {
    return Object.entries(env ?? {})
      .map(([k, v]) => `${k}=${v}`)
      .join("\n");
  }

  function openAdd() {
    setEditing(null);
    setForm(emptyForm);
    setTools([]);
    setTab("config");
    setOpen(true);
  }

  function openEdit(s: MCPServer) {
    setEditing(s);
    setForm({
      name: s.name,
      transport: s.transport,
      command: s.command ?? "",
      args: (s.args ?? []).join(" "),
      url: s.url ?? "",
      env: envToText(s.env),
      insecure: s.insecure ?? false,
    });
    setTab("config");
    setOpen(true);
    loadTools(s.id);
  }

  async function loadTools(id: number) {
    setToolsLoading(true);
    try {
      setTools(await api.mcpTools(id));
    } catch {
      setTools([]);
    } finally {
      setToolsLoading(false);
    }
  }

  async function saveForm() {
    if (!form.name.trim()) {
      toast.error("Name is required");
      return;
    }
    if (form.transport === "stdio" && !form.command.trim()) {
      toast.error("Command is required");
      return;
    }
    if (form.transport !== "stdio" && !form.url.trim()) {
      toast.error("Remote URL is required");
      return;
    }
    setSaving(true);
    try {
      const base =
        form.transport !== "stdio"
          ? {
              transport: form.transport,
              url: form.url.trim(),
              command: "",
              args: [] as string[],
              env: parseEnv(form.env), // In remote mode env holds the request headers
              insecure: form.insecure,
            }
          : {
              transport: "stdio" as const,
              command: form.command.trim(),
              args: form.args.trim() ? form.args.trim().split(/\s+/) : [],
              env: parseEnv(form.env),
              insecure: false,
            };
      await api.saveMcpServer({
        ...(editing ? { id: editing.id } : {}),
        name: form.name.trim(),
        enabled: editing ? editing.enabled : true,
        ...base,
      });
      toast.success(editing ? "Saved" : "MCP server added");
      if (!editing) setOpen(false);
      load();
    } catch (e) {
      toast.error("Save failed: " + (e as Error).message);
    } finally {
      setSaving(false);
    }
  }

  async function refreshTools() {
    if (!editing) return;
    setRefreshing(true);
    try {
      const t = await api.refreshMcpServer(editing.id);
      setTools(t);
      toast.success(`Found ${t.length} tools`);
      load();
    } catch (e) {
      toast.error("Refresh failed: " + (e as Error).message);
    } finally {
      setRefreshing(false);
    }
  }

  async function refreshAllTools() {
    setRefreshingAll(true);
    try {
      const results = await api.refreshAllMcpServers();
      const failed = results.filter((r) => !r.ok);
      if (failed.length > 0) {
        toast.error(`${failed.length}/${results.length} server(s) failed: ${failed.map((r) => r.name).join(", ")}`);
      } else {
        toast.success(`Verified ${results.length} enabled MCP server(s)`);
      }
      load();
    } catch (e) {
      toast.error("Refresh all failed: " + (e as Error).message);
    } finally {
      setRefreshingAll(false);
    }
  }

  async function removeServer(s: MCPServer) {
    try {
      await api.deleteMcpServer(s.id);
      toast.success(`Deleted: ${s.name}`);
      setOpen(false);
      load();
    } catch (e) {
      toast.error("Delete failed: " + (e as Error).message);
    }
  }

  async function toggleEnabled(s: MCPServer) {
    try {
      await api.saveMcpServer({ ...s, enabled: !s.enabled });
      load();
    } catch (e) {
      toast.error("Action failed: " + (e as Error).message);
    }
  }

  async function toggleVisibility(serverId: number, agentId: string, agentName: string) {
    const on = (visibility[serverId] ?? []).includes(agentId);
    try {
      await api.toggleVisibility(agentId, "mcp", serverId, !on);
      toast.success(`${on ? "Revoked" : "Granted"} visibility for "${agentName}"`);
      load();
    } catch (e) {
      toast.error("Action failed: " + (e as Error).message);
    }
  }

  function renderForm() {
    return (
      <div className="grid gap-4 py-4">
        <div className="grid gap-2">
          <Label>Transport</Label>
          <div className="flex gap-2">
            <Button
              type="button"
              variant={form.transport === "stdio" ? "default" : "outline"}
              onClick={() => setF({ transport: "stdio" })}
            >
              stdio (local)
            </Button>
            <Button
              type="button"
              variant={form.transport === "http" ? "default" : "outline"}
              onClick={() => setF({ transport: "http" })}
            >
              http (remote)
            </Button>
            <Button
              type="button"
              variant={form.transport === "sse" ? "default" : "outline"}
              onClick={() => setF({ transport: "sse" })}
            >
              sse (legacy)
            </Button>
          </div>
        </div>
        <div className="grid gap-2">
          <Label htmlFor="m-name">Name</Label>
          <Input
            id="m-name"
            placeholder="filesystem"
            value={form.name}
            onChange={(e) => setF({ name: e.target.value })}
          />
        </div>
        {form.transport === "stdio" ? (
          <>
            <div className="grid gap-2">
              <Label htmlFor="m-cmd">Command</Label>
              <Input
                id="m-cmd"
                className="font-mono"
                placeholder="npx"
                value={form.command}
                onChange={(e) => setF({ command: e.target.value })}
              />
            </div>
            <div className="grid gap-2">
              <Label htmlFor="m-args">Arguments (space-separated)</Label>
              <Input
                id="m-args"
                className="font-mono"
                placeholder="-y @modelcontextprotocol/server-filesystem /data"
                value={form.args}
                onChange={(e) => setF({ args: e.target.value })}
              />
            </div>
          </>
        ) : (
          <div className="grid gap-2">
            <Label htmlFor="m-url">Remote URL</Label>
            <Input
              id="m-url"
              className="font-mono"
              placeholder="https://mcp.example.com/mcp"
              value={form.url}
              onChange={(e) => setF({ url: e.target.value })}
            />
            <label className="flex items-center gap-2 text-sm">
              <Checkbox checked={form.insecure} onCheckedChange={(v) => setF({ insecure: v === true })} />
              Skip TLS certificate verification (self-signed certs)
            </label>
          </div>
        )}
        <div className="grid gap-2">
          <Label htmlFor="m-env">
            {form.transport !== "stdio"
              ? "Headers (one KEY=VALUE per line, e.g. Authorization=Bearer xxx)"
              : "Environment variables (one KEY=VALUE per line)"}
          </Label>
          <Textarea
            id="m-env"
            className="font-mono"
            placeholder={form.transport !== "stdio" ? "Authorization=Bearer xxxx" : "API_KEY=xxxx\nFOO=bar"}
            value={form.env}
            onChange={(e) => setF({ env: e.target.value })}
          />
        </div>
      </div>
    );
  }

  function renderTools() {
    return (
      <div className="flex flex-col gap-3 py-4">
        <div className="flex items-center justify-between">
          <span className="text-muted-foreground text-sm">{tools.length} tools</span>
          <Button size="sm" variant="outline" disabled={refreshing} onClick={refreshTools}>
            <RefreshCwIcon className={refreshing ? "animate-spin" : ""} /> Refresh
          </Button>
        </div>
        {toolsLoading ? (
          <p className="text-muted-foreground text-sm">Loading...</p>
        ) : tools.length === 0 ? (
          <p className="text-muted-foreground text-sm">No tools discovered yet. Click refresh to fetch them again.</p>
        ) : (
          <div className="flex flex-col divide-y">
            {tools.map((t) => (
              <div key={t.name} className="py-2.5">
                <code className="font-mono text-sm">{t.name}</code>
                {t.description && (
                  <p className="text-muted-foreground mt-0.5 text-xs leading-relaxed">{t.description}</p>
                )}
              </div>
            ))}
          </div>
        )}
      </div>
    );
  }

  return (
    <div className="flex flex-1 flex-col gap-4 md:gap-6">
      <PageHeader
        size="compact"
        eyebrow="System / MCP"
        title="MCP"
        description="External MCP tool servers · visibility granted per agent"
        actions={
          <Button size="sm" variant="outline" disabled={refreshingAll} onClick={() => void refreshAllTools()}>
            <RefreshCwIcon className={refreshingAll ? "animate-spin" : ""} /> Refresh all
          </Button>
        }
      />

      <div className="grid grid-cols-1 gap-4 sm:grid-cols-2 lg:grid-cols-4">
        <button
          type="button"
          onClick={openAdd}
          className="text-foreground/70 border-foreground/70 hover:bg-muted/60 hover:shadow-sm flex min-h-[116px] flex-col items-center justify-center gap-2 rounded-xl border border-dashed transition"
        >
          <PlusIcon className="size-6" />
          <span className="text-sm">Add MCP</span>
        </button>

        {servers.map((s) => (
          <Card
            key={s.id}
            onClick={() => openEdit(s)}
            className="hover:border-primary/60 cursor-pointer gap-3 transition hover:shadow-sm"
          >
            <CardHeader>
              <div className="flex items-center gap-2">
                <ServerIcon className="text-muted-foreground size-4 shrink-0" />
                <CardTitle className="truncate text-base">{s.name}</CardTitle>
                <Badge variant="outline" className="uppercase">
                  {s.transport}
                </Badge>
                <div className="ml-auto flex items-center gap-2" onClick={(e) => e.stopPropagation()}>
                  <Switch checked={s.enabled} onCheckedChange={() => toggleEnabled(s)} aria-label="Enable" />
                  <Button size="icon" variant="outline" aria-label="Delete" onClick={() => removeServer(s)}>
                    <Trash2Icon className="text-destructive" />
                  </Button>
                </div>
              </div>
            </CardHeader>
            <CardContent className="grid gap-3">
              <p className="text-muted-foreground text-sm">
                {s.tools && s.tools.length > 0 ? `${s.tools.length} tools` : "No tools discovered"}
              </p>
              <p className="text-muted-foreground text-xs">
                {s.tools_check_error
                  ? `Last check failed: ${s.tools_check_error}`
                  : s.tools_checked_at
                    ? `Verified ${formatWhen(s.tools_checked_at)}`
                    : "Never verified"}
              </p>
              <div className="grid gap-2" onClick={(e) => e.stopPropagation()}>
                <span className="text-muted-foreground text-xs">Visibility (granted per agent)</span>
                <div className="flex flex-wrap gap-x-4 gap-y-2">
                  {agents.map((a) => (
                    <label key={a.key} className="flex items-center gap-2 text-sm">
                      <Checkbox
                        checked={(visibility[s.id] ?? []).includes(a.id)}
                        onCheckedChange={() => toggleVisibility(s.id, a.id, a.name)}
                      />
                      {a.name}
                    </label>
                  ))}
                </div>
              </div>
            </CardContent>
          </Card>
        ))}
      </div>

      <Card className="gap-3">
        <CardHeader>
          <div className="flex flex-wrap items-center gap-2">
            <KeyRoundIcon className="size-4 shrink-0 text-muted-foreground" />
            <CardTitle className="text-base">Inbound access</CardTitle>
            <Badge variant="outline">this app as an MCP server</Badge>
          </div>
        </CardHeader>
        <CardContent className="grid gap-4">
          <p className="text-muted-foreground text-sm">
            External agents can read tasks and findings, and pause, resume or hint live tasks, through{" "}
            <code className="font-mono text-xs">POST /mcp</code>. Only a hash of each token is stored; the token itself
            is shown once.
          </p>
          {origin ? (
            <code className="block overflow-x-auto rounded-md bg-muted/60 px-2 py-1.5 font-mono text-xs">
              {`claude mcp add --transport http obsidra ${origin}/mcp --header "Authorization: Bearer <token>"`}
            </code>
          ) : null}

          <div className="grid gap-3 sm:grid-cols-[minmax(0,1fr)_auto] sm:items-end">
            <div className="grid gap-1.5">
              <Label htmlFor="token-name">New token</Label>
              <Input
                id="token-name"
                placeholder="laptop / claude-code"
                value={tokenName}
                onChange={(e) => setTokenName(e.target.value)}
              />
            </div>
            <div className="flex flex-wrap items-center gap-4 pb-2">
              <label className="flex items-center gap-2 text-sm">
                <Checkbox checked={tokenRead} onCheckedChange={(v) => setTokenRead(v === true)} />
                read
              </label>
              <label className="flex items-center gap-2 text-sm">
                <Checkbox checked={tokenTaskControl} onCheckedChange={(v) => setTokenTaskControl(v === true)} />
                task_control
              </label>
              <label className="flex items-center gap-2 text-sm">
                <Checkbox checked={tokenTaskCreate} onCheckedChange={(v) => setTokenTaskCreate(v === true)} />
                task_create
              </label>
              <Button disabled={creatingToken || !tokenName.trim() || tokenScopes.length === 0} onClick={createToken}>
                <PlusIcon /> Create
              </Button>
            </div>
          </div>

          {freshToken ? (
            <div className="rounded-md border border-amber-400/50 bg-amber-500/10 p-3 shadow-[0_0_18px_-6px_rgb(255_154_61/0.5)]">
              <p className="font-medium text-xs">Copy this token now. It is not shown again.</p>
              <div className="mt-2 flex items-center gap-2">
                <code className="min-w-0 flex-1 truncate rounded bg-background/70 px-2 py-1 font-mono text-xs">
                  {freshToken}
                </code>
                <Button size="sm" variant="outline" onClick={copyFreshToken}>
                  <CopyIcon /> {tokenCopied ? "Copied" : "Copy"}
                </Button>
                <Button size="sm" variant="ghost" onClick={() => setFreshToken("")}>
                  Dismiss
                </Button>
              </div>
            </div>
          ) : null}

          {tokens.length === 0 ? (
            <p className="text-muted-foreground text-sm">No tokens yet.</p>
          ) : (
            <div className="divide-y rounded-md border">
              {tokens.map((t) => (
                <div key={t.id} className="flex flex-wrap items-center gap-2 px-3 py-2">
                  <span className="font-medium text-sm">{t.name}</span>
                  {t.scopes.map((sc) => (
                    <Badge key={sc} variant="secondary">
                      {sc}
                    </Badge>
                  ))}
                  {t.revoked_at ? (
                    <Badge variant="outline" className="text-muted-foreground">
                      revoked
                    </Badge>
                  ) : null}
                  <span className="ml-auto text-muted-foreground text-xs">
                    created {formatWhen(t.created_at)} ·{" "}
                    {t.last_used_at ? `last used ${formatWhen(t.last_used_at)}` : "never used"}
                  </span>
                  {t.revoked_at ? null : (
                    <Button size="sm" variant="outline" onClick={() => revokeToken(t)}>
                      Revoke
                    </Button>
                  )}
                </div>
              ))}
            </div>
          )}
        </CardContent>
      </Card>

      <Sheet open={open} onOpenChange={setOpen}>
        <SheetContent side="right" className="w-full data-[side=right]:sm:max-w-lg">
          <SheetHeader>
            <SheetTitle>{editing ? editing.name : "Add MCP server"}</SheetTitle>
            <SheetDescription>stdio (local process) or http (remote Streamable HTTP)</SheetDescription>
          </SheetHeader>

          {editing ? (
            <Tabs
              value={tab}
              onValueChange={(v) => setTab(v as "config" | "tools")}
              className="flex min-h-0 flex-1 flex-col px-4"
            >
              <TabsList>
                <TabsTrigger value="config">Config</TabsTrigger>
                <TabsTrigger value="tools">Tools{tools.length ? ` (${tools.length})` : ""}</TabsTrigger>
              </TabsList>
              <TabsContent value="config" className="min-h-0 flex-1 overflow-y-auto">
                {renderForm()}
                <div className="flex gap-2 pt-2 pb-6">
                  <Button onClick={saveForm} disabled={saving}>
                    Save
                  </Button>
                </div>
              </TabsContent>
              <TabsContent value="tools" className="min-h-0 flex-1 overflow-y-auto">
                {renderTools()}
              </TabsContent>
            </Tabs>
          ) : (
            <div className="flex min-h-0 flex-1 flex-col overflow-y-auto px-4">
              {renderForm()}
              <div className="pt-2 pb-6">
                <Button onClick={saveForm} disabled={saving}>
                  <PlusIcon /> Add
                </Button>
              </div>
            </div>
          )}
        </SheetContent>
      </Sheet>
    </div>
  );
}
