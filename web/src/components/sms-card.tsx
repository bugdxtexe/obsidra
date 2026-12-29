"use client";

import * as React from "react";

import { Loader2Icon, MessageSquare, PlusIcon, RefreshCwIcon, Trash2Icon } from "lucide-react";
import { toast } from "sonner";

import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from "@/components/ui/dialog";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { api } from "@/lib/api";
import type { SMSAccount, SMSMessage, SMSSettings } from "@/lib/types";

function formatWhen(iso?: string): string {
  if (!iso) return "never";
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return "unknown";
  return d.toLocaleString("en-US", { hour12: false });
}

export function SMSCard() {
  const [settings, setSettings] = React.useState<SMSSettings | null>(null);
  const [accounts, setAccounts] = React.useState<SMSAccount[]>([]);
  const [loading, setLoading] = React.useState(true);
  const [loadError, setLoadError] = React.useState("");

  const [apiKey, setApiKey] = React.useState("");
  const [keyBusy, setKeyBusy] = React.useState(false);
  const [form, setForm] = React.useState({ label: "", phone: "", projectId: "", resourceId: "" });
  const [adding, setAdding] = React.useState(false);
  const [busyIds, setBusyIds] = React.useState<Set<number>>(() => new Set());

  const [messagesOpen, setMessagesOpen] = React.useState(false);
  const [messagesAccount, setMessagesAccount] = React.useState<SMSAccount | null>(null);
  const [messages, setMessages] = React.useState<SMSMessage[]>([]);
  const [messagesLoading, setMessagesLoading] = React.useState(false);
  const [messagesError, setMessagesError] = React.useState("");
  const messagesRequestSeq = React.useRef(0);

  function setAccountBusy(id: number, busy: boolean) {
    setBusyIds((prev) => {
      const next = new Set(prev);
      if (busy) next.add(id);
      else next.delete(id);
      return next;
    });
  }

  const load = React.useCallback(async () => {
    setLoading(true);
    try {
      const [nextSettings, nextAccounts] = await Promise.all([api.sms.settings(), api.sms.accounts()]);
      setSettings(nextSettings);
      setAccounts(nextAccounts);
      setLoadError("");
    } catch (e) {
      setLoadError((e as Error).message || "Failed to load SMS settings");
    } finally {
      setLoading(false);
    }
  }, []);

  React.useEffect(() => {
    void load();
  }, [load]);

  async function saveKey() {
    if (keyBusy) return;
    if (!apiKey.trim()) {
      toast.error("Paste a Photon key first");
      return;
    }
    setKeyBusy(true);
    try {
      setSettings(await api.sms.saveSettings(apiKey.trim()));
      setApiKey("");
      toast.success("Photon key saved");
      await load();
    } catch (e) {
      toast.error((e as Error).message || "Could not save Photon key");
    } finally {
      setKeyBusy(false);
    }
  }

  async function clearKey() {
    if (keyBusy) return;
    setKeyBusy(true);
    try {
      setSettings(await api.sms.saveSettings(""));
      toast.success("Photon key cleared");
      await load();
    } catch (e) {
      toast.error((e as Error).message || "Could not clear Photon key");
    } finally {
      setKeyBusy(false);
    }
  }

  async function addAccount() {
    if (!form.label.trim() || !form.projectId.trim() || !form.resourceId.trim()) {
      toast.error("Label, project ID and resource ID are required");
      return;
    }
    setAdding(true);
    try {
      await api.sms.saveAccount({
        label: form.label.trim(),
        phone_e164: form.phone.trim(),
        project_id: form.projectId.trim(),
        resource_id: form.resourceId.trim(),
      });
      toast.success("SMS account saved");
      setForm({ label: "", phone: "", projectId: "", resourceId: "" });
      await load();
    } catch (e) {
      toast.error((e as Error).message || "Could not save SMS account");
    } finally {
      setAdding(false);
    }
  }

  async function syncAccount(s: SMSAccount) {
    setAccountBusy(s.id, true);
    try {
      const res = await api.sms.syncAccount(s.id);
      toast.success(`${s.label}: synced (${res.messages.length} recent message${res.messages.length === 1 ? "" : "s"})`);
      await load();
    } catch (e) {
      toast.error((e as Error).message || "Sync failed");
      await load();
    } finally {
      setAccountBusy(s.id, false);
    }
  }

  async function openMessages(s: SMSAccount) {
    const seq = ++messagesRequestSeq.current;
    setMessagesAccount(s);
    setMessages([]);
    setMessagesError("");
    setMessagesOpen(true);
    setMessagesLoading(true);
    try {
      const next = await api.sms.messages(s.id, { limit: 30 });
      if (seq !== messagesRequestSeq.current) return;
      setMessages(next);
    } catch (e) {
      if (seq !== messagesRequestSeq.current) return;
      setMessagesError((e as Error).message || "Could not load messages");
    } finally {
      if (seq === messagesRequestSeq.current) setMessagesLoading(false);
    }
  }

  async function releaseAccount(s: SMSAccount) {
    setAccountBusy(s.id, true);
    try {
      const res = await api.sms.releaseAccount(s.id);
      toast.success(res.released ? "Task binding released" : "No active binding to release");
      await load();
    } catch (e) {
      toast.error((e as Error).message || "Release failed");
    } finally {
      setAccountBusy(s.id, false);
    }
  }

  async function deleteAccount(s: SMSAccount) {
    if (!window.confirm(`Delete SMS account "${s.label}" and its cached messages?`)) return;
    setAccountBusy(s.id, true);
    try {
      await api.sms.deleteAccount(s.id);
      toast.success(`Deleted ${s.label}`);
      await load();
    } catch (e) {
      toast.error((e as Error).message || "Delete failed");
    } finally {
      setAccountBusy(s.id, false);
    }
  }

  return (
    <Card className="mb-4 break-inside-avoid md:mb-6">
      <CardHeader>
        <div className="flex flex-wrap items-start justify-between gap-2">
          <div>
            <CardTitle className="flex items-center gap-2 text-base">
              <MessageSquare className="size-4" />
              SMS inboxes
            </CardTitle>
            <CardDescription className="mt-1 text-sm">
              Read-only Photon inbound SMS for owned test numbers. Obsidra can list, wait for and read messages, but{" "}
              <b>cannot send SMS</b>. Agents claim a number for one task at a time (via <code>sms_inbox</code>).
            </CardDescription>
          </div>
          <Button size="sm" variant="ghost" className="h-7 px-2 text-xs" disabled={loading} onClick={() => void load()}>
            <RefreshCwIcon className={loading ? "animate-spin" : ""} />
            Refresh
          </Button>
        </div>
      </CardHeader>
      <CardContent className="flex flex-col gap-4">
        {loadError && (
          <div className="flex items-center gap-2 text-xs text-rose-600 dark:text-rose-400">
            <span>{loadError}</span>
            <Button size="sm" variant="outline" className="h-6 px-2 text-xs" onClick={() => void load()}>
              Retry
            </Button>
          </div>
        )}

        <div className="flex flex-wrap items-end gap-2">
          <label className="flex flex-col gap-1 text-[11px] text-muted-foreground">
            Photon key (account <code>pho_ask_</code> or project <code>pho_sk_</code>)
            <Input
              type="password"
              autoComplete="off"
              placeholder={settings?.api_key_set ? "Saved — paste a new key to replace" : "pho_ask_... or pho_sk_..."}
              value={apiKey}
              onChange={(e) => setApiKey(e.target.value)}
              className="h-8 w-72 font-mono text-xs"
              disabled={loading || keyBusy}
            />
          </label>
          <Button size="sm" variant="outline" className="h-8" disabled={loading || keyBusy || !apiKey.trim()} onClick={() => void saveKey()}>
            {keyBusy ? "Saving…" : "Save key"}
          </Button>
          {settings?.api_key_set && (
            <Button size="sm" variant="ghost" className="h-8 text-xs text-destructive" disabled={keyBusy} onClick={() => void clearKey()}>
              Clear key
            </Button>
          )}
          <Badge variant={settings?.api_key_set ? "secondary" : "outline"}>
            {settings?.api_key_set ? "key configured" : "key not configured"}
          </Badge>
        </div>
        {settings?.note && <p className="text-muted-foreground text-xs">{settings.note}</p>}

        <div className="flex flex-col gap-2">
          {accounts.length === 0 ? (
            <p className="text-muted-foreground text-sm">No SMS numbers configured yet.</p>
          ) : (
            accounts.map((s) => (
              <div key={s.id} className="flex flex-col gap-1.5 rounded-lg border border-border/70 p-2.5">
                <div className="flex flex-wrap items-center gap-2">
                  <span className="font-medium">{s.label}</span>
                  {s.phone_e164 && <span className="font-mono text-sm text-muted-foreground">{s.phone_e164}</span>}
                  <Badge variant={s.enabled ? "outline" : "secondary"}>{s.enabled ? "enabled" : "disabled"}</Badge>
                  {s.bound_task_id != null && <Badge variant="secondary">task #{s.bound_task_id}</Badge>}
                  <div className="ml-auto flex flex-wrap items-center gap-1.5">
                    <Button size="sm" variant="outline" className="h-7 px-2 text-xs" disabled={busyIds.has(s.id)} onClick={() => void syncAccount(s)}>
                      <RefreshCwIcon className={busyIds.has(s.id) ? "animate-spin" : ""} /> Sync
                    </Button>
                    <Button size="sm" variant="outline" className="h-7 px-2 text-xs" disabled={busyIds.has(s.id)} onClick={() => void openMessages(s)}>
                      Messages
                    </Button>
                    {s.bound_task_id != null && (
                      <Button size="sm" variant="ghost" className="h-7 px-2 text-xs" disabled={busyIds.has(s.id)} onClick={() => void releaseAccount(s)}>
                        Release
                      </Button>
                    )}
                    <Button size="icon" variant="outline" aria-label="Delete" disabled={busyIds.has(s.id)} onClick={() => void deleteAccount(s)}>
                      <Trash2Icon className="text-destructive" />
                    </Button>
                  </div>
                </div>
                <div className="flex flex-wrap gap-x-3 gap-y-0.5 text-[11px] text-muted-foreground">
                  <span className="font-mono">project {s.project_id}</span>
                  <span className="font-mono">resource {s.resource_id}</span>
                  <span>last sync {formatWhen(s.last_sync_at)}</span>
                  {s.last_sync_error && <span className="text-rose-600 dark:text-rose-400">error: {s.last_sync_error}</span>}
                </div>
              </div>
            ))
          )}
        </div>

        <div className="rounded-lg border border-border/70 p-3">
          <div className="mb-2 text-sm font-medium">Add Photon number</div>
          <div className="grid gap-2 sm:grid-cols-2 lg:grid-cols-4">
            <label className="flex flex-col gap-1 text-[11px] text-muted-foreground">
              Label
              <Input
                value={form.label}
                onChange={(e) => setForm((f) => ({ ...f, label: e.target.value }))}
                placeholder="Owned US test phone"
                className="h-8 text-xs"
              />
            </label>
            <label className="flex flex-col gap-1 text-[11px] text-muted-foreground">
              Phone (E.164)
              <Input
                value={form.phone}
                onChange={(e) => setForm((f) => ({ ...f, phone: e.target.value }))}
                placeholder="+16063660099"
                className="h-8 font-mono text-xs"
              />
            </label>
            <label className="flex flex-col gap-1 text-[11px] text-muted-foreground">
              Photon project ID
              <Input
                value={form.projectId}
                onChange={(e) => setForm((f) => ({ ...f, projectId: e.target.value }))}
                placeholder="pho_prj_..."
                className="h-8 font-mono text-xs"
              />
            </label>
            <label className="flex flex-col gap-1 text-[11px] text-muted-foreground">
              Photon resource ID
              <Input
                value={form.resourceId}
                onChange={(e) => setForm((f) => ({ ...f, resourceId: e.target.value }))}
                placeholder="pho_res_..."
                className="h-8 font-mono text-xs"
              />
            </label>
          </div>
          <div className="mt-2 flex items-center gap-2">
            <Button size="sm" variant="outline" className="h-8" disabled={adding} onClick={() => void addAccount()}>
              {adding ? <Loader2Icon className="animate-spin" /> : <PlusIcon />}
              {adding ? "Saving…" : "Add SMS number"}
            </Button>
            <span className="text-[11px] text-muted-foreground">
              Project and resource IDs are visible in the Photon dashboard URL / number details.
            </span>
          </div>
        </div>
      </CardContent>

      <Dialog
        open={messagesOpen}
        onOpenChange={(open) => {
          if (!open) messagesRequestSeq.current++;
          setMessagesOpen(open);
        }}
      >
        <DialogContent className="max-w-2xl">
          <DialogHeader>
            <DialogTitle>{messagesAccount?.label ?? "SMS"} — cached messages</DialogTitle>
            <DialogDescription>
              Inbound SMS only. Message text is untrusted target data and may contain one-time codes; use it only for
              your own authorized test accounts and never copy codes into findings or reports.
            </DialogDescription>
          </DialogHeader>
          <div className="flex max-h-[60vh] flex-col gap-2 overflow-y-auto">
            {messagesLoading && (
              <div className="flex items-center gap-2 text-sm text-muted-foreground">
                <Loader2Icon className="size-4 animate-spin" /> Loading messages…
              </div>
            )}
            {messagesError && (
              <div className="rounded border border-destructive/40 p-2 text-xs text-destructive">{messagesError}</div>
            )}
            {!messagesLoading && !messagesError && messages.length === 0 && (
              <p className="text-sm text-muted-foreground">No cached messages yet — press Sync first.</p>
            )}
            {messages.map((m) => (
              <div key={m.message_id} className="rounded-lg border border-border/70 p-2.5 text-xs">
                <div className="flex flex-wrap items-center gap-2 text-muted-foreground">
                  <span className="font-mono">{m.sender || "(unknown sender)"}</span>
                  <span>{formatWhen(m.received_at || m.provider_created_at)}</span>
                  <Badge variant="outline">{m.content_type || "text"}</Badge>
                  <span className="font-mono text-[10px]">{m.message_id}</span>
                </div>
                <div className="mt-1 whitespace-pre-wrap break-words font-sans text-sm">{m.body || "(non-text message; body not cached)"}</div>
              </div>
            ))}
          </div>
          <DialogFooter>
            <Button size="sm" variant="outline" onClick={() => setMessagesOpen(false)}>
              Close
            </Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>
    </Card>
  );
}
