"use client";

import * as React from "react";

import { toast } from "sonner";

import { Button } from "@/components/ui/button";
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
  DialogTrigger,
} from "@/components/ui/dialog";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { Switch } from "@/components/ui/switch";
import { Textarea } from "@/components/ui/textarea";
import { api } from "@/lib/api";
import type { BrowserImportResult, Task } from "@/lib/types";

/** "Name: value" lines to a header map, so a paste from DevTools works as is. */
function parseHeaders(raw: string): Record<string, string> {
  const out: Record<string, string> = {};
  for (const line of raw.split("\n")) {
    const text = line.trim();
    if (!text) continue;
    const colon = text.indexOf(":");
    if (colon <= 0) continue;
    out[text.slice(0, colon).trim()] = text.slice(colon + 1).trim();
  }
  return out;
}

/**
 * Imports a request the hunter captured in their own browser, for the sessions the recording
 * proxy cannot reach (a logged-in production app, a mobile API, a client with pinning). The
 * exchange is stored as evidence and never replayed: the server validates it, marks it as
 * imported, and can seed an exploration hint so the next round starts from it.
 */
export function ImportExchangeDialog({ onImported }: { onImported?: () => void }) {
  const [open, setOpen] = React.useState(false);
  const [tasks, setTasks] = React.useState<Task[]>([]);
  const [taskId, setTaskId] = React.useState("");
  const [method, setMethod] = React.useState("GET");
  const [url, setUrl] = React.useState("");
  const [headers, setHeaders] = React.useState("");
  const [body, setBody] = React.useState("");
  const [status, setStatus] = React.useState("200");
  const [responseHeaders, setResponseHeaders] = React.useState("");
  const [responseBody, setResponseBody] = React.useState("");
  const [createIntent, setCreateIntent] = React.useState(true);
  const [busy, setBusy] = React.useState(false);
  const [error, setError] = React.useState("");
  const [result, setResult] = React.useState<BrowserImportResult | null>(null);

  React.useEffect(() => {
    if (!open) return;
    let cancelled = false;
    void api
      .tasks()
      .then((r) => {
        if (cancelled) return;
        setTasks(r.tasks);
        setTaskId((current) => current || (r.tasks[0] ? String(r.tasks[0].id) : ""));
      })
      .catch(() => {
        if (!cancelled) setError("could not load tasks");
      });
    return () => {
      cancelled = true;
    };
  }, [open]);

  function reset() {
    setResult(null);
    setError("");
    setMethod("GET");
    setUrl("");
    setHeaders("");
    setBody("");
    setStatus("200");
    setResponseHeaders("");
    setResponseBody("");
    setCreateIntent(true);
  }

  async function submit() {
    setBusy(true);
    setError("");
    setResult(null);
    try {
      const statusNumber = Number(status);
      const responseStatus = Number.isFinite(statusNumber) && statusNumber > 0 ? statusNumber : 0;
      const res = await api.importBrowserExchange({
        task_id: taskId,
        create_intent: createIntent,
        exchange: {
          url: url.trim(),
          method: method.trim().toUpperCase(),
          headers: parseHeaders(headers),
          body: body || undefined,
          status: responseStatus || undefined,
          response_headers: responseStatus ? parseHeaders(responseHeaders) : undefined,
          response_body: responseStatus ? responseBody || undefined : undefined,
        },
      });
      setResult(res);
      toast.success(res.new ? "Exchange imported" : "Exchange was already imported");
      onImported?.();
    } catch (err) {
      const message = err instanceof Error ? err.message : "import failed";
      setError(message);
      toast.error(message);
    } finally {
      setBusy(false);
    }
  }

  return (
    <Dialog open={open} onOpenChange={(next) => (next ? setOpen(true) : (setOpen(false), reset()))}>
      <DialogTrigger asChild>
        <Button variant="outline" size="sm" className="h-8">
          Import from browser
        </Button>
      </DialogTrigger>
      <DialogContent className="max-h-[85vh] overflow-y-auto sm:max-w-2xl">
        <DialogHeader>
          <DialogTitle>Import a captured request</DialogTitle>
          <DialogDescription>
            Paste a request you made in your own browser. Obsidra stores it as evidence and never sends it again, so it
            works for sessions the recording proxy cannot reach. Identity headers are kept exactly as you paste them, so
            strip anything you do not want stored.
          </DialogDescription>
        </DialogHeader>

        <div className="grid gap-3">
          <div className="grid gap-1.5">
            <Label htmlFor="import-task">Task</Label>
            <Select value={taskId} onValueChange={setTaskId}>
              <SelectTrigger id="import-task">
                <SelectValue placeholder="Choose a task" />
              </SelectTrigger>
              <SelectContent>
                {tasks.map((t) => (
                  <SelectItem key={t.id} value={String(t.id)}>
                    {t.name || t.description || t.id}
                  </SelectItem>
                ))}
              </SelectContent>
            </Select>
            {tasks.length === 0 && (
              <span className="text-muted-foreground text-xs">No tasks yet: create one first.</span>
            )}
          </div>

          <div className="grid grid-cols-[7rem_1fr] gap-2">
            <div className="grid gap-1.5">
              <Label htmlFor="import-method">Method</Label>
              <Input
                id="import-method"
                value={method}
                onChange={(e) => setMethod(e.target.value)}
                className="font-mono"
              />
            </div>
            <div className="grid gap-1.5">
              <Label htmlFor="import-url">URL</Label>
              <Input
                id="import-url"
                value={url}
                onChange={(e) => setUrl(e.target.value)}
                placeholder="https://target.example.com/api/orders"
                className="font-mono"
              />
            </div>
          </div>

          <div className="grid gap-1.5">
            <Label htmlFor="import-headers">Request headers (one per line)</Label>
            <Textarea
              id="import-headers"
              value={headers}
              onChange={(e) => setHeaders(e.target.value)}
              rows={4}
              placeholder={"Accept: application/json\nCookie: session=..."}
              className="font-mono text-xs"
            />
          </div>

          <div className="grid gap-1.5">
            <Label htmlFor="import-body">Request body</Label>
            <Textarea
              id="import-body"
              value={body}
              onChange={(e) => setBody(e.target.value)}
              rows={3}
              className="font-mono text-xs"
              placeholder="leave empty for GET"
            />
          </div>

          <div className="grid gap-1.5">
            <Label htmlFor="import-status">Response status (0 = request only)</Label>
            <Input
              id="import-status"
              value={status}
              onChange={(e) => setStatus(e.target.value)}
              className="w-24 font-mono"
              inputMode="numeric"
            />
          </div>

          {Number(status) > 0 && (
            <>
              <div className="grid gap-1.5">
                <Label htmlFor="import-resp-headers">Response headers (one per line)</Label>
                <Textarea
                  id="import-resp-headers"
                  value={responseHeaders}
                  onChange={(e) => setResponseHeaders(e.target.value)}
                  rows={3}
                  className="font-mono text-xs"
                />
              </div>
              <div className="grid gap-1.5">
                <Label htmlFor="import-resp-body">Response body</Label>
                <Textarea
                  id="import-resp-body"
                  value={responseBody}
                  onChange={(e) => setResponseBody(e.target.value)}
                  rows={3}
                  className="font-mono text-xs"
                />
              </div>
            </>
          )}

          <div className="flex items-center justify-between rounded-md border px-3 py-2">
            <div>
              <Label htmlFor="import-intent">Dispatch an intent for it</Label>
              <p className="text-muted-foreground text-xs">
                Queues one high-priority intent so a worker tests this endpoint. Needs traffic capture on.
              </p>
            </div>
            <Switch id="import-intent" checked={createIntent} onCheckedChange={setCreateIntent} />
          </div>

          {error && <p className="text-destructive text-xs">{error}</p>}
          {result && (
            <div className="rounded-md border border-emerald-400/50 bg-emerald-500/10 px-3 py-2 text-xs shadow-[0_0_18px_-6px_rgb(0_255_163/0.45)]">
              <p>
                Traffic <code className="font-mono">{result.traffic_id}</code>{" "}
                {result.new ? "stored" : "already present"}, hint {result.hint_id}
                {result.intent_id ? `, intent ${result.intent_id}` : ""}.
              </p>
            </div>
          )}
        </div>

        <DialogFooter>
          <Button variant="ghost" onClick={() => setOpen(false)} disabled={busy}>
            Close
          </Button>
          <Button onClick={() => void submit()} disabled={busy || !taskId || !url.trim()}>
            {busy ? "Importing..." : "Import"}
          </Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  );
}
