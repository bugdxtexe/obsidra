"use client";

import * as React from "react";

import { KeyRoundIcon, Loader2Icon, RefreshCwIcon, ShieldAlertIcon, ShieldCheckIcon } from "lucide-react";
import { toast } from "sonner";

import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { api } from "@/lib/api";
import type { VSPhoneAuthStatus } from "@/lib/types";

export function VSPhoneAuthCard() {
  const [status, setStatus] = React.useState<VSPhoneAuthStatus | null>(null);
  const [loading, setLoading] = React.useState(true);
  const [loadError, setLoadError] = React.useState("");
  const [userId, setUserId] = React.useState("");
  const [accessKey, setAccessKey] = React.useState("");
  const [secretKey, setSecretKey] = React.useState("");
  const [saving, setSaving] = React.useState(false);
  const [syncing, setSyncing] = React.useState(false);

  const load = React.useCallback(async () => {
    setLoading(true);
    try {
      const next = await api.mobile.devices();
      setStatus(next);
      setUserId(next.vsphone_user_id ?? "");
      setLoadError("");
    } catch (e) {
      setLoadError((e as Error).message || "Failed to load VSPhone auth status");
    } finally {
      setLoading(false);
    }
  }, []);

  React.useEffect(() => {
    void load();
  }, [load]);

  async function save() {
    if (saving) return;
    const uid = userId.trim();
    const ak = accessKey.trim();
    const sk = secretKey.trim();
    if (!uid && !ak && !sk) {
      toast.error("Enter a VSPhone User ID or both Access Key and Secret Key");
      return;
    }
    if ((ak && !sk) || (!ak && sk)) {
      toast.error("Enter both Access Key and Secret Key together");
      return;
    }
    const body: {
      vsphone_user_id?: string;
      vsphone_access_key?: string;
      vsphone_secret_key?: string;
    } = {};
    if (uid) body.vsphone_user_id = uid;
    if (ak && sk) {
      body.vsphone_access_key = ak;
      body.vsphone_secret_key = sk;
    }
    setSaving(true);
    try {
      await api.mobile.saveSettings(body);
      setAccessKey("");
      setSecretKey("");
      toast.success(ak ? "VSPhone AK/SK saved" : "VSPhone User ID saved");
      await load();
    } catch (e) {
      toast.error((e as Error).message || "Could not save VSPhone credentials");
    } finally {
      setSaving(false);
    }
  }

  async function syncFleet() {
    if (syncing) return;
    setSyncing(true);
    try {
      const res = await api.mobile.syncFleet();
      toast.success(`VSPhone fleet synced (${res.synced_count}/${res.total_cloud_devices})`);
      await load();
    } catch (e) {
      toast.error((e as Error).message || "VSPhone fleet sync failed");
      await load();
    } finally {
      setSyncing(false);
    }
  }

  const host = status?.host_device_agent;
  const cloudCount = host?.cloud_count ?? 0;
  const connected = host?.cloud_connected_count ?? 0;
  const authMode = host?.vsphone_pad_adb_auth;
  const authError = host?.vsphone_auth_error || host?.auth_error || "";
  const loginExpired = host?.vsphone_login_expired === true;
  const blocking = status?.blocking_issues ?? [];
  const akskReady = status?.vsphone_openapi_configured === true;
  const tokenReady = status?.vsphone_web_token_configured === true || status?.vsphone_token_set === true;

  return (
    <Card className="mb-4 break-inside-avoid md:mb-6">
      <CardHeader>
        <div className="flex flex-wrap items-start justify-between gap-2">
          <div>
            <CardTitle className="flex items-center gap-2 text-base">
              <KeyRoundIcon className="size-4" />
              VSPhone cloud auth
            </CardTitle>
            <CardDescription className="mt-1 text-sm">
              VSPhone Access Key / Secret Key (AK/SK) is the durable signing credential for cloud-phone provisioning
              and fleet sync. It does not expire like the web login token. The web token is optional and only needed
              for console-only controls. Saved keys are never shown again.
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
            <ShieldAlertIcon className="size-4" />
            <span>{loadError}</span>
            <Button size="sm" variant="outline" className="h-6 px-2 text-xs" onClick={() => void load()}>
              Retry
            </Button>
          </div>
        )}

        {status && (
          <div className="flex flex-wrap items-center gap-2">
            <Badge variant={akskReady ? "secondary" : "outline"}>
              {akskReady ? "AK/SK configured" : "AK/SK missing"}
            </Badge>
            <Badge variant={tokenReady ? "secondary" : "outline"}>
              {tokenReady ? (loginExpired ? "web login expired" : "web token configured") : "no web token"}
            </Badge>
            <Badge variant={connected > 0 ? "secondary" : "outline"}>
              cloud {connected}/{cloudCount} connected
            </Badge>
            {authMode && <Badge variant="outline">pad ADB auth: {authMode}</Badge>}
            {status.recommended_runtime && (
              <Badge variant="outline">recommended: {status.recommended_runtime}</Badge>
            )}
          </div>
        )}

        {authError && (
          <div className="rounded border border-rose-500/40 p-2 text-xs text-rose-600 dark:text-rose-400">
            Last VSPhone auth error: {authError}
          </div>
        )}
        {blocking.length > 0 && (
          <div className="flex flex-col gap-1 rounded border border-amber-500/40 p-2 text-xs text-amber-700 dark:text-amber-300">
            {blocking.map((line) => (
              <div key={line}>{line}</div>
            ))}
          </div>
        )}

        <div className="grid gap-2 sm:grid-cols-3">
          <label className="flex flex-col gap-1 text-[11px] text-muted-foreground">
            VSPhone User ID (optional)
            <Input
              value={userId}
              autoComplete="off"
              placeholder="59334283"
              className="h-8 font-mono text-xs"
              disabled={loading || saving}
              onChange={(e) => setUserId(e.target.value)}
            />
          </label>
          <label className="flex flex-col gap-1 text-[11px] text-muted-foreground">
            Access Key
            <Input
              type="password"
              value={accessKey}
              autoComplete="off"
              placeholder={akskReady ? "Saved — enter new AK to replace" : "VSPhone Access Key"}
              className="h-8 font-mono text-xs"
              disabled={loading || saving}
              onChange={(e) => setAccessKey(e.target.value)}
            />
          </label>
          <label className="flex flex-col gap-1 text-[11px] text-muted-foreground">
            Secret Key
            <Input
              type="password"
              value={secretKey}
              autoComplete="off"
              placeholder={akskReady ? "Saved — enter new SK to replace" : "VSPhone Secret Key"}
              className="h-8 font-mono text-xs"
              disabled={loading || saving}
              onChange={(e) => setSecretKey(e.target.value)}
            />
          </label>
        </div>
        <div className="flex flex-wrap items-center gap-2">
          <Button size="sm" variant="outline" className="h-8" disabled={loading || saving} onClick={() => void save()}>
            {saving ? <Loader2Icon className="animate-spin" /> : <ShieldCheckIcon />}
            {saving ? "Saving…" : "Save AK/SK"}
          </Button>
          <Button size="sm" variant="outline" className="h-8" disabled={loading || syncing || (!akskReady && !tokenReady)} onClick={() => void syncFleet()}>
            {syncing ? <Loader2Icon className="animate-spin" /> : <RefreshCwIcon />}
            {syncing ? "Syncing…" : "Sync VSPhone fleet"}
          </Button>
          <span className="text-[11px] text-muted-foreground">
            Partial AK/SK is not treated as configured; supply both signing keys.
          </span>
        </div>
      </CardContent>
    </Card>
  );
}
