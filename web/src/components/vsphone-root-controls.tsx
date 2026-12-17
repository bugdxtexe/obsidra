"use client";

import * as React from "react";

import {
  EyeIcon,
  EyeOffIcon,
  Loader2Icon,
  RefreshCwIcon,
  RotateCwIcon,
  SearchIcon,
  ShieldAlertIcon,
  ShieldCheckIcon,
  ShieldOffIcon,
} from "lucide-react";
import { toast } from "sonner";

import { Button } from "@/components/ui/button";
import { Checkbox } from "@/components/ui/checkbox";
import { Input } from "@/components/ui/input";
import { api } from "@/lib/api";

interface InstalledAppItem {
  app_name: string;
  package_name: string;
}

export function VSPhoneRootControls({
  padCode,
  adbPackages,
  onLogAction,
}: {
  padCode: string;
  adbPackages: string[];
  onLogAction?: (text: string) => void;
}) {
  const [apps, setApps] = React.useState<InstalledAppItem[]>([]);
  const [loadingApps, setLoadingApps] = React.useState(false);
  const [search, setSearch] = React.useState("");
  const [selected, setSelected] = React.useState<Set<string>>(new Set());
  const [busy, setBusy] = React.useState<string>("");

  const mergedApps = React.useMemo(() => {
    const byPkg = new Map<string, InstalledAppItem>();
    for (const a of apps) {
      if (a.package_name) byPkg.set(a.package_name, a);
    }
    for (const pkg of adbPackages) {
      if (pkg && !byPkg.has(pkg)) {
        byPkg.set(pkg, { app_name: pkg, package_name: pkg });
      }
    }
    const list = Array.from(byPkg.values()).sort((a, b) => a.app_name.localeCompare(b.app_name));
    const q = search.trim().toLowerCase();
    if (!q) return list;
    return list.filter(
      (item) => item.app_name.toLowerCase().includes(q) || item.package_name.toLowerCase().includes(q),
    );
  }, [apps, adbPackages, search]);

  const fetchVSApps = React.useCallback(async () => {
    if (!padCode) return;
    setLoadingApps(true);
    try {
      const res = await api.mobile.vsphoneInstalledApps(padCode);
      setApps(res.apps ?? []);
    } catch (e) {
      toast.error((e as Error).message || "Failed to fetch installed apps");
    } finally {
      setLoadingApps(false);
    }
  }, [padCode]);

  React.useEffect(() => {
    setSelected(new Set());
    if (padCode) {
      void fetchVSApps();
    }
  }, [padCode, fetchVSApps]);

  function togglePkg(pkg: string) {
    setSelected((prev) => {
      const next = new Set(prev);
      if (next.has(pkg)) next.delete(pkg);
      else next.add(pkg);
      return next;
    });
  }

  function toggleAllVisible() {
    const allSelected = mergedApps.length > 0 && mergedApps.every((a) => selected.has(a.package_name));
    setSelected((prev) => {
      const next = new Set(prev);
      for (const a of mergedApps) {
        if (allSelected) next.delete(a.package_name);
        else next.add(a.package_name);
      }
      return next;
    });
  }

  async function handlePerAppRoot(rootStatus: 0 | 1) {
    const pkgs = Array.from(selected);
    if (pkgs.length === 0) {
      toast.error("Select at least one installed app first");
      return;
    }
    setBusy(rootStatus === 1 ? "open-root" : "close-root");
    try {
      await api.mobile.vsphoneSwitchRoot({
        pad_code: padCode,
        root_status: rootStatus,
        global_root: false,
        packages: pkgs,
      });
      const label = rootStatus === 1 ? "Opened ROOT" : "Closed ROOT";
      toast.success(`${label} for ${pkgs.length} app(s) on ${padCode}`);
      onLogAction?.(`${label}: ${pkgs.join(", ")}`);
    } catch (e) {
      toast.error((e as Error).message || "Failed to switch ROOT");
    } finally {
      setBusy("");
    }
  }

  async function handleHide(remove: boolean) {
    const pkgs = Array.from(selected);
    if (pkgs.length === 0) {
      toast.error("Select at least one installed app first");
      return;
    }
    setBusy(remove ? "unhide" : "hide");
    try {
      await api.mobile.vsphoneHideApps(padCode, pkgs, remove);
      const label = remove ? "Unhid" : "Hid";
      toast.success(`${label} ${pkgs.length} app(s) on ${padCode}`);
      onLogAction?.(`${label}: ${pkgs.join(", ")}`);
    } catch (e) {
      toast.error((e as Error).message || "Failed to update app hiding");
    } finally {
      setBusy("");
    }
  }

  async function handleRestart() {
    setBusy("restart");
    try {
      await api.mobile.vsphoneRestart(padCode);
      toast.success(`Reboot requested for ${padCode}`);
      onLogAction?.(`Rebooted pad ${padCode}`);
    } catch (e) {
      toast.error((e as Error).message || "Failed to reboot pad");
    } finally {
      setBusy("");
    }
  }

  const allVisibleSelected = mergedApps.length > 0 && mergedApps.every((a) => selected.has(a.package_name));

  return (
    <div className="flex flex-col gap-2.5 rounded-md border border-border bg-muted/20 p-3">
      <div className="flex items-center justify-between gap-2">
        <span className="text-xs font-semibold text-foreground">ROOT &amp; App Controls</span>
        <div className="flex items-center gap-1">
          <Button
            size="sm"
            variant="ghost"
            className="h-6 gap-1 px-2 text-[11px]"
            disabled={loadingApps}
            onClick={() => void fetchVSApps()}
          >
            <RefreshCwIcon className={`size-3 ${loadingApps ? "animate-spin" : ""}`} />
            Refresh
          </Button>
          <Button
            size="sm"
            variant="ghost"
            className="h-6 gap-1 px-2 text-[11px]"
            disabled={busy !== ""}
            onClick={() => void handleRestart()}
          >
            {busy === "restart" ? <Loader2Icon className="size-3 animate-spin" /> : <RotateCwIcon className="size-3" />}
            Reboot
          </Button>
        </div>
      </div>

      <div className="flex items-start gap-2 rounded border border-amber-500/30 bg-amber-500/10 px-2.5 py-1.5 text-[11px] text-amber-300">
        <ShieldAlertIcon className="mt-0.5 size-3.5 shrink-0" />
        <span>Ensure the app is installed before toggling ROOT, otherwise it will be invalid.</span>
      </div>

      <div className="relative">
        <SearchIcon className="pointer-events-none absolute top-1/2 left-2.5 size-3.5 -translate-y-1/2 text-muted-foreground" />
        <Input
          autoComplete="off"
          className="h-7 pl-8 font-mono text-xs"
          placeholder="Search installed apps..."
          value={search}
          onChange={(e) => setSearch(e.target.value)}
        />
      </div>

      <div className="max-h-52 overflow-auto rounded border border-border bg-background/50">
        <div className="sticky top-0 z-10 flex items-center gap-2 border-b border-border bg-muted/80 px-2.5 py-1.5 text-[11px] font-medium text-muted-foreground backdrop-blur-xs">
          <Checkbox
            checked={allVisibleSelected}
            onCheckedChange={() => toggleAllVisible()}
            aria-label="Select all visible apps"
          />
          <span className="w-12 shrink-0 font-mono">
            ({selected.size}/{mergedApps.length})
          </span>
          <span className="flex-1">App Name</span>
          <span className="flex-1">Package Name</span>
        </div>
        {loadingApps && mergedApps.length === 0 ? (
          <div className="flex items-center justify-center gap-2 py-6 font-mono text-xs text-muted-foreground">
            <Loader2Icon className="size-3.5 animate-spin" /> Loading installed apps…
          </div>
        ) : mergedApps.length === 0 ? (
          <div className="py-6 text-center font-mono text-xs text-muted-foreground">No installed apps found.</div>
        ) : (
          <div className="divide-y divide-border/50">
            {mergedApps.map((item) => {
              const checked = selected.has(item.package_name);
              return (
                <button
                  key={item.package_name}
                  type="button"
                  onClick={() => togglePkg(item.package_name)}
                  className="flex w-full items-center gap-2 px-2.5 py-1.5 text-left text-xs hover:bg-muted/40"
                >
                  <Checkbox checked={checked} tabIndex={-1} />
                  <span className="w-12 shrink-0" />
                  <span className="flex-1 truncate text-foreground" title={item.app_name}>
                    {item.app_name}
                  </span>
                  <span
                    className="flex-1 truncate font-mono text-[11px] text-muted-foreground"
                    title={item.package_name}
                  >
                    {item.package_name}
                  </span>
                </button>
              );
            })}
          </div>
        )}
      </div>

      <div className="flex flex-wrap items-center gap-1.5 pt-0.5">
        <Button
          size="sm"
          className="h-7 gap-1 bg-amber-500 text-xs text-black hover:bg-amber-400"
          disabled={selected.size === 0 || busy !== ""}
          onClick={() => void handlePerAppRoot(0)}
        >
          {busy === "close-root" ? (
            <Loader2Icon className="size-3 animate-spin" />
          ) : (
            <ShieldOffIcon className="size-3" />
          )}
          Close ROOT ({selected.size})
        </Button>
        <Button
          size="sm"
          variant="outline"
          className="h-7 gap-1 text-xs"
          disabled={selected.size === 0 || busy !== ""}
          onClick={() => void handlePerAppRoot(1)}
        >
          {busy === "open-root" ? (
            <Loader2Icon className="size-3 animate-spin" />
          ) : (
            <ShieldCheckIcon className="size-3" />
          )}
          Open ROOT
        </Button>
        <Button
          size="sm"
          variant="outline"
          className="h-7 gap-1 text-xs"
          disabled={selected.size === 0 || busy !== ""}
          onClick={() => void handleHide(false)}
        >
          {busy === "hide" ? <Loader2Icon className="size-3 animate-spin" /> : <EyeOffIcon className="size-3" />}
          Hide
        </Button>
        <Button
          size="sm"
          variant="ghost"
          className="h-7 gap-1 text-xs"
          disabled={selected.size === 0 || busy !== ""}
          onClick={() => void handleHide(true)}
        >
          {busy === "unhide" ? <Loader2Icon className="size-3 animate-spin" /> : <EyeIcon className="size-3" />}
          Unhide
        </Button>
      </div>
    </div>
  );
}
