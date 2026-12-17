"use client";

import * as React from "react";

import {
  CheckCircle2Icon,
  ExternalLinkIcon,
  KeyRoundIcon,
  Loader2Icon,
  PlugZapIcon,
  PlusIcon,
  PowerOffIcon,
  RefreshCwIcon,
  ShieldIcon,
  Trash2Icon,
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
import { api } from "@/lib/api";
import type { H1Gateway, H1GatewayList } from "@/lib/types";

export function H1GatewaysCard() {
  const [data, setData] = React.useState<H1GatewayList | null>(null);
  const [loading, setLoading] = React.useState(true);
  const [emailInput, setEmailInput] = React.useState("");
  const [savingEmail, setSavingEmail] = React.useState(false);
  const [busyId, setBusyId] = React.useState<string | null>(null);

  // Add dialog state
  const [adding, setAdding] = React.useState(false);
  const [newName, setNewName] = React.useState("");
  const [newTeam, setNewTeam] = React.useState("");
  const [newDomains, setNewDomains] = React.useState("");
  const [newHandles, setNewHandles] = React.useState("");

  // Manual token fallback dialog state
  const [tokenTarget, setTokenTarget] = React.useState<H1Gateway | null>(null);
  const [tokenInput, setTokenInput] = React.useState("");

  const load = React.useCallback(async (refresh = false) => {
    setLoading(true);
    try {
      const res = await api.gateways.list(refresh);
      setData(res);
      setEmailInput(res.email || "");
    } catch (e) {
      toast.error((e as Error).message || "Failed to load HackerOne Gateways");
    } finally {
      setLoading(false);
    }
  }, []);

  React.useEffect(() => {
    void load(false);
  }, [load]);

  async function saveEmail() {
    setSavingEmail(true);
    try {
      const res = await api.gateways.setEmail(emailInput.trim());
      setEmailInput(res.email);
      toast.success("HackerOne Gateway email saved");
    } catch (e) {
      toast.error((e as Error).message);
    } finally {
      setSavingEmail(false);
    }
  }

  async function handleAutoConnect(gw: H1Gateway) {
    setBusyId(gw.id);
    const toastId = toast.loading(`Auto-connecting ${gw.name} via Playwright + IMAP OTP...`);
    try {
      const res = await api.gateways.connect(gw.id, emailInput.trim() || undefined);
      toast.success(`${gw.name} Online (${res.warp_trace || "warp=on"})`, { id: toastId });
      await load(true);
    } catch (e) {
      toast.error(`${gw.name}: ${(e as Error).message}`, { id: toastId });
      await load(false);
    } finally {
      setBusyId(null);
    }
  }

  async function handleDisconnect(gw: H1Gateway) {
    setBusyId(gw.id);
    try {
      await api.gateways.disconnect(gw.id);
      toast.success(`${gw.name} disconnected`);
      await load(false);
    } catch (e) {
      toast.error((e as Error).message);
    } finally {
      setBusyId(null);
    }
  }

  async function handleSubmitToken() {
    if (!tokenTarget || !tokenInput.trim()) return;
    setBusyId(tokenTarget.id);
    try {
      const res = await api.gateways.submitToken(tokenTarget.id, tokenInput.trim());
      toast.success(`${res.gateway.name} connected (${res.gateway.warp_trace || "warp=on"})`);
      setTokenTarget(null);
      setTokenInput("");
      await load(false);
    } catch (e) {
      toast.error((e as Error).message);
    } finally {
      setBusyId(null);
    }
  }

  async function handleAddGateway() {
    if (!newName.trim() || !newTeam.trim()) {
      toast.error("Name and Cloudflare team name are required");
      return;
    }
    try {
      await api.gateways.upsert({
        name: newName.trim(),
        team_name: newTeam.trim(),
        match_domains: newDomains
          .split(",")
          .map((s) => s.trim())
          .filter(Boolean),
        program_handles: newHandles
          .split(",")
          .map((s) => s.trim())
          .filter(Boolean),
      });
      toast.success(`Added gateway ${newName.trim()}`);
      setAdding(false);
      setNewName("");
      setNewTeam("");
      setNewDomains("");
      setNewHandles("");
      await load(false);
    } catch (e) {
      toast.error((e as Error).message);
    }
  }

  async function handleDelete(gw: H1Gateway) {
    setBusyId(gw.id);
    try {
      await api.gateways.remove(gw.id);
      toast.success(`Removed ${gw.name}`);
      await load(false);
    } catch (e) {
      toast.error((e as Error).message);
    } finally {
      setBusyId(null);
    }
  }

  return (
    <>
      <Card className="mb-4 break-inside-avoid md:mb-6">
        <CardHeader>
          <div className="flex flex-wrap items-center justify-between gap-2">
            <CardTitle className="flex items-center gap-2 text-base">
              <ShieldIcon className="size-4" />
              HackerOne Gateways (Auto WARP)
            </CardTitle>
            <div className="flex items-center gap-1.5">
              <Button
                variant="ghost"
                size="icon-sm"
                aria-label="Refresh gateways"
                disabled={loading}
                onClick={() => void load(true)}
              >
                <RefreshCwIcon className={loading ? "size-3.5 animate-spin" : "size-3.5"} />
              </Button>
              <Button variant="outline" size="sm" className="h-7 gap-1 text-xs" onClick={() => setAdding(true)}>
                <PlusIcon className="size-3.5" />
                Add team
              </Button>
            </div>
          </div>
          <CardDescription>
            Zero-touch Cloudflare WARP sidecars per HackerOne Gateway program. Tasks matching a program&apos;s domains
            automatically enroll via Playwright + IMAP 6-digit PIN and route isolated SOCKS5 traffic without touching
            VPS SSH or other tasks.
          </CardDescription>
        </CardHeader>
        <CardContent className="flex flex-col gap-3">
          <div className="flex flex-wrap items-center gap-2">
            <Badge variant={data?.imap_ready ? "default" : "destructive"} className="text-[11px]">
              {data?.imap_ready ? "IMAP Auto-PIN Ready" : "IMAP Not Configured"}
            </Badge>
            <Badge variant={data?.image_ready ? "secondary" : "destructive"} className="text-[11px]">
              {data?.image_ready ? "obsidra-warp:local Ready" : "obsidra-warp:local Missing"}
            </Badge>
          </div>

          <div className="flex flex-col gap-1.5">
            <Label htmlFor="h1-gateway-email" className="text-xs text-muted-foreground">
              HackerOne alias email (defaults to your @wearehackerone.com alias; PINs read from your IMAP inbox)
            </Label>
            <div className="flex items-center gap-2">
              <Input
                id="h1-gateway-email"
                type="email"
                placeholder="you@example.com"
                value={emailInput}
                disabled={savingEmail}
                onChange={(e) => setEmailInput(e.target.value)}
              />
              <Button type="button" size="sm" variant="outline" disabled={savingEmail} onClick={() => void saveEmail()}>
                Save
              </Button>
            </div>
          </div>

          <div className="flex flex-col divide-y rounded-md border">
            {(data?.gateways ?? []).map((gw) => {
              const isBusy = busyId === gw.id;
              const isOnline = gw.status === "online";
              return (
                <div key={gw.id} className="flex flex-wrap items-center justify-between gap-2 p-2.5 text-xs">
                  <div className="min-w-0 flex-1">
                    <div className="flex flex-wrap items-center gap-2">
                      <span className="font-medium text-foreground">{gw.name}</span>
                      {isOnline ? (
                        <Badge className="gap-1 bg-emerald-600/20 text-emerald-400 hover:bg-emerald-600/20">
                          <CheckCircle2Icon className="size-3" />
                          Online
                        </Badge>
                      ) : (
                        <Badge variant="outline" className="text-[10px]">
                          {gw.status === "auth_needed" ? "Auth Needed" : gw.status}
                        </Badge>
                      )}
                    </div>
                    <div className="mt-0.5 flex flex-wrap items-center gap-2 font-mono text-[11px] text-muted-foreground">
                      <span>{gw.team_name}</span>
                      {gw.match_domains?.length ? <span>· {gw.match_domains.join(", ")}</span> : null}
                      {gw.warp_trace && isOnline ? <span className="text-emerald-400">· {gw.warp_trace}</span> : null}
                    </div>
                    {gw.last_error && !isOnline ? (
                      <p className="mt-1 line-clamp-2 text-[11px] text-destructive">{gw.last_error}</p>
                    ) : null}
                  </div>
                  <div className="flex items-center gap-1">
                    {isOnline ? (
                      <Button
                        size="sm"
                        variant="outline"
                        className="h-7 gap-1 text-xs"
                        disabled={isBusy}
                        onClick={() => void handleDisconnect(gw)}
                      >
                        {isBusy ? <Loader2Icon className="size-3 animate-spin" /> : <PowerOffIcon className="size-3" />}
                        Stop
                      </Button>
                    ) : (
                      <Button
                        size="sm"
                        className="h-7 gap-1 text-xs"
                        disabled={isBusy || !data?.image_ready}
                        onClick={() => void handleAutoConnect(gw)}
                      >
                        {isBusy ? <Loader2Icon className="size-3 animate-spin" /> : <PlugZapIcon className="size-3" />}
                        Auto-Connect
                      </Button>
                    )}
                    <Button
                      size="icon-sm"
                      variant="ghost"
                      title="Manual token fallback"
                      aria-label={`Manual token for ${gw.name}`}
                      disabled={isBusy}
                      onClick={() => {
                        setTokenTarget(gw);
                        setTokenInput("");
                      }}
                    >
                      <KeyRoundIcon className="size-3.5" />
                    </Button>
                    <Button
                      size="icon-sm"
                      variant="ghost"
                      className="text-muted-foreground hover:text-destructive"
                      aria-label={`Delete ${gw.name}`}
                      disabled={isBusy}
                      onClick={() => void handleDelete(gw)}
                    >
                      <Trash2Icon className="size-3.5" />
                    </Button>
                  </div>
                </div>
              );
            })}
            {!loading && (data?.gateways?.length ?? 0) === 0 ? (
              <div className="p-4 text-center text-xs text-muted-foreground">No HackerOne Gateways configured yet.</div>
            ) : null}
          </div>
        </CardContent>
      </Card>

      {/* Add Gateway Dialog */}
      <Dialog open={adding} onOpenChange={setAdding}>
        <DialogContent>
          <DialogHeader>
            <DialogTitle>Add HackerOne Gateway Team</DialogTitle>
            <DialogDescription>
              Paste the Cloudflare team name from HackerOne Settings → Gateway. Obsidra will auto-match tasks targeting
              its domains.
            </DialogDescription>
          </DialogHeader>
          <div className="flex flex-col gap-3">
            <div className="flex flex-col gap-1">
              <Label htmlFor="gw-name">Program Name</Label>
              <Input id="gw-name" placeholder="eBay" value={newName} onChange={(e) => setNewName(e.target.value)} />
            </div>
            <div className="flex flex-col gap-1">
              <Label htmlFor="gw-team">Cloudflare Team Name</Label>
              <Input
                id="gw-team"
                className="font-mono"
                placeholder="3804c15d803e609727ba"
                value={newTeam}
                onChange={(e) => setNewTeam(e.target.value)}
              />
            </div>
            <div className="flex flex-col gap-1">
              <Label htmlFor="gw-domains">Auto-Match Domains (comma-separated)</Label>
              <Input
                id="gw-domains"
                className="font-mono"
                placeholder="ebay.com, ebayinc.com"
                value={newDomains}
                onChange={(e) => setNewDomains(e.target.value)}
              />
            </div>
            <div className="flex flex-col gap-1">
              <Label htmlFor="gw-handles">HackerOne Handles (optional, comma-separated)</Label>
              <Input
                id="gw-handles"
                className="font-mono"
                placeholder="ebay"
                value={newHandles}
                onChange={(e) => setNewHandles(e.target.value)}
              />
            </div>
          </div>
          <DialogFooter>
            <Button variant="outline" onClick={() => setAdding(false)}>
              Cancel
            </Button>
            <Button onClick={() => void handleAddGateway()}>Save Gateway</Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>

      {/* Manual Token Fallback Dialog */}
      <Dialog open={tokenTarget !== null} onOpenChange={(o) => !o && setTokenTarget(null)}>
        <DialogContent>
          <DialogHeader>
            <DialogTitle>Manual WARP Token — {tokenTarget?.name}</DialogTitle>
            <DialogDescription>
              Fallback if Cloudflare presents an interactive challenge. Open the auth page, complete sign-in, copy the{" "}
              <code>com.cloudflare.warp://...</code> link, and paste it within 30 seconds.
            </DialogDescription>
          </DialogHeader>
          {tokenTarget ? (
            <div className="flex flex-col gap-3">
              <Button variant="outline" size="sm" asChild className="w-fit gap-1.5">
                <a href={`https://${tokenTarget.team_name}.cloudflareaccess.com/warp`} target="_blank" rel="noreferrer">
                  <ExternalLinkIcon className="size-3.5" />
                  Open {tokenTarget.team_name}.cloudflareaccess.com/warp
                </a>
              </Button>
              <div className="flex flex-col gap-1">
                <Label htmlFor="gw-token">Callback Token URL</Label>
                <Input
                  id="gw-token"
                  className="font-mono text-xs"
                  placeholder="com.cloudflare.warp://.../auth?token=..."
                  value={tokenInput}
                  onChange={(e) => setTokenInput(e.target.value)}
                />
              </div>
            </div>
          ) : null}
          <DialogFooter>
            <Button variant="outline" onClick={() => setTokenTarget(null)}>
              Cancel
            </Button>
            <Button disabled={!tokenInput.trim() || busyId !== null} onClick={() => void handleSubmitToken()}>
              Enroll & Connect
            </Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>
    </>
  );
}
