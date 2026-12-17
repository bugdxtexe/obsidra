"use client";

import * as React from "react";

import {
  CheckCircle2Icon,
  Loader2Icon,
  MailIcon,
  PlusIcon,
  RefreshCwIcon,
  Trash2Icon,
  XCircleIcon,
} from "lucide-react";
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
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { Switch } from "@/components/ui/switch";
import { api } from "@/lib/api";
import type { MailProfilePublic, MailProfileTestResult } from "@/lib/types";

export function MailboxesCard() {
  const [mailboxes, setMailboxes] = React.useState<MailProfilePublic[]>([]);
  const [loading, setLoading] = React.useState(true);
  const [testingId, setTestingId] = React.useState<string | null>(null);
  const [results, setResults] = React.useState<Record<string, MailProfileTestResult>>({});

  const [open, setOpen] = React.useState(false);
  const [name, setName] = React.useState("");
  const [kind, setKind] = React.useState<"corporate" | "personal" | "hackerone" | "custom">("corporate");
  const [email, setEmail] = React.useState("");
  const [plusAliases, setPlusAliases] = React.useState(true);
  const [imapHost, setImapHost] = React.useState("imappro.zoho.com");
  const [imapPort, setImapPort] = React.useState("993");
  const [smtpHost, setSmtpHost] = React.useState("smtppro.zoho.com");
  const [smtpPort, setSmtpPort] = React.useState("465");
  const [smtpMode, setSmtpMode] = React.useState<"ssl" | "starttls">("ssl");
  const [password, setPassword] = React.useState("");
  const [proxyUrl, setProxyUrl] = React.useState("");
  const [saving, setSaving] = React.useState(false);

  const load = React.useCallback(async () => {
    setLoading(true);
    try {
      const res = await api.mailboxes.list();
      setMailboxes(res.mailboxes ?? []);
    } catch (e) {
      toast.error((e as Error).message || "Failed to load mailboxes");
    } finally {
      setLoading(false);
    }
  }, []);

  React.useEffect(() => {
    void load();
  }, [load]);

  async function handleSave() {
    if (!email.trim()) {
      toast.error("Email address is required");
      return;
    }
    setSaving(true);
    try {
      await api.mailboxes.upsert({
        name: name.trim() || email.trim(),
        kind,
        email: email.trim(),
        plus_aliases: plusAliases,
        imap_host: imapHost.trim(),
        imap_port: Number(imapPort) || 993,
        imap_user: email.trim(),
        imap_password: password,
        imap_tls: true,
        smtp_host: smtpHost.trim(),
        smtp_port: Number(smtpPort) || 465,
        smtp_user: email.trim(),
        smtp_password: password,
        smtp_tls_mode: smtpMode,
        proxy_url: proxyUrl.trim(),
      });
      toast.success(`Saved mailbox ${email.trim()}`);
      setOpen(false);
      setPassword("");
      await load();
    } catch (e) {
      toast.error((e as Error).message || "Failed to save mailbox");
    } finally {
      setSaving(false);
    }
  }

  async function handleTest(id: string) {
    setTestingId(id);
    try {
      const res = await api.mailboxes.test(id);
      setResults((prev) => ({ ...prev, [id]: res }));
      if (res.ok) {
        toast.success(`${res.email}: IMAP & SMTP OK`);
      } else {
        toast.error(`${res.email}: ${res.imap_error || res.smtp_error || "Connection failed"}`);
      }
    } catch (e) {
      toast.error((e as Error).message);
    } finally {
      setTestingId(null);
    }
  }

  async function handleDelete(mb: MailProfilePublic) {
    try {
      await api.mailboxes.remove(mb.id);
      toast.success(`Removed ${mb.email}`);
      await load();
    } catch (e) {
      toast.error((e as Error).message);
    }
  }

  return (
    <>
      <Card className="mb-4 break-inside-avoid md:mb-6">
        <CardHeader>
          <div className="flex flex-wrap items-center justify-between gap-2">
            <CardTitle className="flex items-center gap-2 text-base">
              <MailIcon className="size-4" />
              Mailboxes (IMAP + SMTP)
            </CardTitle>
            <div className="flex items-center gap-1.5">
              <Button
                variant="ghost"
                size="icon-sm"
                disabled={loading}
                onClick={() => void load()}
                aria-label="Refresh mailboxes"
              >
                <RefreshCwIcon className={loading ? "size-3.5 animate-spin" : "size-3.5"} />
              </Button>
              <Button variant="outline" size="sm" className="h-7 gap-1 text-xs" onClick={() => setOpen(true)}>
                <PlusIcon className="size-3.5" />
                Add mailbox
              </Button>
            </div>
          </div>
          <CardDescription>
            Corporate &amp; custom-domain mailboxes available to <code>obsidra_mail</code> for B2B signups that reject
            Gmail/mail.tm, unique <code>+tag</code> multi-account BOLA testing, fast IMAP OTP polling, and outbound
            SMTP. Credentials are sealed at rest.
          </CardDescription>
        </CardHeader>
        <CardContent className="flex flex-col gap-2">
          <div className="flex flex-col divide-y rounded-md border">
            {mailboxes.map((mb) => {
              const res = results[mb.id];
              const isTesting = testingId === mb.id;
              return (
                <div key={mb.id} className="flex flex-wrap items-center justify-between gap-2 p-2.5 text-xs">
                  <div className="min-w-0 flex-1">
                    <div className="flex flex-wrap items-center gap-2">
                      <span className="font-medium text-foreground">{mb.name}</span>
                      <Badge variant="secondary" className="text-[10px]">
                        {mb.kind}
                      </Badge>
                      {mb.plus_aliases ? (
                        <Badge variant="outline" className="text-[10px]">
                          +tag aliases
                        </Badge>
                      ) : null}
                      {mb.has_proxy ? (
                        <Badge variant="outline" className="text-[10px]">
                          proxied
                        </Badge>
                      ) : null}
                    </div>
                    <div className="mt-0.5 flex flex-wrap items-center gap-2 font-mono text-[11px] text-muted-foreground">
                      <span>{mb.email}</span>
                      {mb.imap_host ? (
                        <span>
                          · IMAP {mb.imap_host}:{mb.imap_port}
                        </span>
                      ) : null}
                      {mb.smtp_host ? (
                        <span>
                          · SMTP {mb.smtp_host}:{mb.smtp_port} ({mb.smtp_tls_mode})
                        </span>
                      ) : null}
                    </div>
                    {res ? (
                      <div className="mt-1 flex flex-wrap items-center gap-2 text-[11px]">
                        <span
                          className={
                            res.imap_ok
                              ? "flex items-center gap-1 text-emerald-400"
                              : "flex items-center gap-1 text-destructive"
                          }
                        >
                          {res.imap_ok ? <CheckCircle2Icon className="size-3" /> : <XCircleIcon className="size-3" />}
                          IMAP: {res.imap_ok ? res.imap_detail || "OK" : res.imap_error}
                        </span>
                        <span
                          className={
                            res.smtp_ok
                              ? "flex items-center gap-1 text-emerald-400"
                              : "flex items-center gap-1 text-destructive"
                          }
                        >
                          {res.smtp_ok ? <CheckCircle2Icon className="size-3" /> : <XCircleIcon className="size-3" />}
                          SMTP: {res.smtp_ok ? res.smtp_detail || "OK" : res.smtp_error}
                        </span>
                      </div>
                    ) : null}
                  </div>
                  <div className="flex items-center gap-1">
                    <Button
                      size="sm"
                      variant="outline"
                      className="h-7 gap-1 text-xs"
                      disabled={isTesting}
                      onClick={() => void handleTest(mb.id)}
                    >
                      {isTesting ? <Loader2Icon className="size-3 animate-spin" /> : null}
                      Test
                    </Button>
                    <Button
                      size="icon-sm"
                      variant="ghost"
                      className="text-muted-foreground hover:text-destructive"
                      onClick={() => void handleDelete(mb)}
                      aria-label={`Delete ${mb.email}`}
                    >
                      <Trash2Icon className="size-3.5" />
                    </Button>
                  </div>
                </div>
              );
            })}
            {!loading && mailboxes.length === 0 ? (
              <div className="p-4 text-center text-xs text-muted-foreground">No extra mailboxes configured yet.</div>
            ) : null}
          </div>
        </CardContent>
      </Card>

      <Dialog open={open} onOpenChange={setOpen}>
        <DialogContent>
          <DialogHeader>
            <DialogTitle>Add IMAP + SMTP Mailbox</DialogTitle>
            <DialogDescription>
              Configure a corporate or custom-domain mailbox (e.g. Zoho Mail Pro) for B2B testing. Passwords are
              encrypted at rest with Obsidra&apos;s master key.
            </DialogDescription>
          </DialogHeader>
          <div className="flex flex-col gap-2.5">
            <div className="grid grid-cols-2 gap-2">
              <div className="flex flex-col gap-1">
                <Label htmlFor="mb-name">Label</Label>
                <Input
                  id="mb-name"
                  autoComplete="off"
                  placeholder="PeakCode Zoho Pro"
                  value={name}
                  onChange={(e) => setName(e.target.value)}
                />
              </div>
              <div className="flex flex-col gap-1">
                <Label htmlFor="mb-kind">Type</Label>
                <Select value={kind} onValueChange={(v) => setKind(v as typeof kind)}>
                  <SelectTrigger id="mb-kind">
                    <SelectValue />
                  </SelectTrigger>
                  <SelectContent>
                    <SelectItem value="corporate">Corporate (B2B)</SelectItem>
                    <SelectItem value="personal">Personal</SelectItem>
                    <SelectItem value="hackerone">HackerOne</SelectItem>
                    <SelectItem value="custom">Custom</SelectItem>
                  </SelectContent>
                </Select>
              </div>
            </div>
            <div className="grid grid-cols-2 gap-2">
              <div className="flex flex-col gap-1">
                <Label htmlFor="mb-email">Email Address</Label>
                <Input
                  id="mb-email"
                  autoComplete="off"
                  placeholder="info@peakcodesolutions.com"
                  value={email}
                  onChange={(e) => setEmail(e.target.value)}
                />
              </div>
              <div className="flex flex-col gap-1">
                <Label htmlFor="mb-pass">Password / App Password</Label>
                <Input
                  id="mb-pass"
                  type="password"
                  autoComplete="new-password"
                  placeholder="Stored encrypted"
                  value={password}
                  onChange={(e) => setPassword(e.target.value)}
                />
              </div>
            </div>
            <div className="grid grid-cols-3 gap-2">
              <div className="col-span-2 flex flex-col gap-1">
                <Label htmlFor="mb-imap">IMAP Host</Label>
                <Input
                  id="mb-imap"
                  className="font-mono text-xs"
                  value={imapHost}
                  onChange={(e) => setImapHost(e.target.value)}
                />
              </div>
              <div className="flex flex-col gap-1">
                <Label htmlFor="mb-imap-port">IMAP Port</Label>
                <Input
                  id="mb-imap-port"
                  className="font-mono text-xs"
                  value={imapPort}
                  onChange={(e) => setImapPort(e.target.value)}
                />
              </div>
            </div>
            <div className="grid grid-cols-3 gap-2">
              <div className="flex flex-col gap-1">
                <Label htmlFor="mb-smtp">SMTP Host</Label>
                <Input
                  id="mb-smtp"
                  className="font-mono text-xs"
                  value={smtpHost}
                  onChange={(e) => setSmtpHost(e.target.value)}
                />
              </div>
              <div className="flex flex-col gap-1">
                <Label htmlFor="mb-smtp-port">SMTP Port</Label>
                <Input
                  id="mb-smtp-port"
                  className="font-mono text-xs"
                  value={smtpPort}
                  onChange={(e) => setSmtpPort(e.target.value)}
                />
              </div>
              <div className="flex flex-col gap-1">
                <Label htmlFor="mb-smtp-mode">SMTP TLS</Label>
                <Select value={smtpMode} onValueChange={(v) => setSmtpMode(v as "ssl" | "starttls")}>
                  <SelectTrigger id="mb-smtp-mode">
                    <SelectValue />
                  </SelectTrigger>
                  <SelectContent>
                    <SelectItem value="ssl">SSL (465)</SelectItem>
                    <SelectItem value="starttls">STARTTLS (587)</SelectItem>
                  </SelectContent>
                </Select>
              </div>
            </div>
            <div className="flex flex-col gap-1">
              <Label htmlFor="mb-proxy">Optional Proxy URL (for VPSs that block outbound ports 465/587/993)</Label>
              <Input
                id="mb-proxy"
                autoComplete="off"
                className="font-mono text-xs"
                placeholder="socks5h://user:pass@proxy:1080 or http://proxy:8080"
                value={proxyUrl}
                onChange={(e) => setProxyUrl(e.target.value)}
              />
            </div>
            <div className="flex items-center justify-between pt-1">
              <Label htmlFor="mb-plus" className="text-xs">
                Supports +tag plus-aliases (e.g. info+userA@domain)
              </Label>
              <Switch id="mb-plus" checked={plusAliases} onCheckedChange={setPlusAliases} />
            </div>
          </div>
          <DialogFooter>
            <Button variant="outline" onClick={() => setOpen(false)}>
              Cancel
            </Button>
            <Button disabled={saving} onClick={() => void handleSave()}>
              {saving ? "Saving..." : "Save Mailbox"}
            </Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>
    </>
  );
}
