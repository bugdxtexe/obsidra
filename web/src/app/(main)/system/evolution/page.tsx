"use client";

import * as React from "react";

import { PageHeader } from "@/components/page-header";
import { Button } from "@/components/ui/button";
import { api } from "@/lib/api";

type MetricState = "ok" | "partial" | "insufficient" | "empty" | "error" | "legacy";

interface KpiView {
  metric_key: string;
  display_name?: string;
  status?: string;
  value?: number | null;
  reason?: string;
  state?: MetricState;
}

interface DashboardView {
  generated_at?: string;
  automation?: { paused?: boolean; pause_read_error?: string; dreamer_mode?: string; critic_mode?: string };
  kpis?: KpiView[];
  snapshots?: Record<string, unknown>[];
  schedules?: Record<string, unknown>[];
  alert_rules?: Record<string, unknown>[];
  firing_alerts?: Record<string, unknown>[];
  recent_audit?: Record<string, unknown>[];
  counts?: Record<string, number>;
}

function kpiKind(kpi: KpiView | null | undefined): MetricState {
  if (!kpi) return "legacy";
  if (kpi.status === "insufficient_data") return "insufficient";
  if (kpi.value === null || kpi.value === undefined) return "empty";
  if (kpi.status === "partial") return "partial";
  if (Number.isNaN(Number(kpi.value))) return "error";
  return "ok";
}

function kpiLabel(kind: MetricState): string {
  switch (kind) {
    case "ok":
      return "OK";
    case "partial":
      return "Partial";
    case "insufficient":
      return "Insufficient data";
    case "empty":
      return "No value";
    case "error":
      return "Invalid value";
    default:
      return "Legacy / missing";
  }
}

export default function EvolutionCenterPage() {
  const [data, setData] = React.useState<DashboardView | null>(null);
  const [error, setError] = React.useState("");
  const [busy, setBusy] = React.useState(false);
  const [message, setMessage] = React.useState("");

  const load = React.useCallback(async () => {
    setError("");
    try {
      const raw = (await api.rsiOps.dashboard()) as unknown as DashboardView;
      setData(raw);
    } catch (e) {
      setError(e instanceof Error ? e.message : "Failed to load Evolution Center");
      setData(null);
    }
  }, []);

  React.useEffect(() => {
    void load();
  }, [load]);

  const paused = data?.automation?.paused === true;

  const togglePause = async () => {
    setBusy(true);
    try {
      await api.rsiOps.setPaused(!paused, paused ? "operator resumed automation" : "operator paused automation");
      setMessage(paused ? "Automation resumed" : "Automation paused");
      await load();
    } catch (e) {
      setMessage(e instanceof Error ? e.message : "Pause update failed");
    } finally {
      setBusy(false);
    }
  };

  const takeSnapshot = async () => {
    setBusy(true);
    try {
      await api.rsiOps.manualSnapshot(1, "operator");
      setMessage("Manual snapshot created");
      await load();
    } catch (e) {
      setMessage(e instanceof Error ? e.message : "Manual snapshot failed");
    } finally {
      setBusy(false);
    }
  };

  const retryAlert = async (id: number) => {
    setBusy(true);
    try {
      await api.rsiOps.retryAlert(id);
      setMessage(`Alert ${id} delivery retry queued`);
      await load();
    } catch (e) {
      setMessage(e instanceof Error ? e.message : "Alert retry failed");
    } finally {
      setBusy(false);
    }
  };

  return (
    <div className="flex h-full flex-col gap-4 p-4">
      <PageHeader
        title="Evolution Center"
        description="RSI capability, evaluation, memory and operating cadence. Advisory data only; operator controls are audited."
      />
      <div className="flex flex-wrap items-center gap-2">
        <Button variant="outline" onClick={() => void load()} disabled={busy}>
          Refresh
        </Button>
        <Button variant={paused ? "default" : "outline"} onClick={() => void togglePause()} disabled={busy}>
          {paused ? "Resume automation" : "Pause automation"}
        </Button>
        <Button variant="outline" onClick={() => void takeSnapshot()} disabled={busy}>
          Take manual snapshot
        </Button>
        <span className="text-xs text-muted-foreground">
          Dreamer: {data?.automation?.dreamer_mode || "off"} · Critic: {data?.automation?.critic_mode || "shadow"}
          {paused ? " · Automation paused" : ""}
        </span>
      </div>
      {message && <div className="rounded border p-2 text-sm">{message}</div>}
      {error && (
        <div className="rounded border border-red-500/40 p-3 text-sm text-red-500">
          {error} —{" "}
          <button type="button" className="underline" onClick={() => void load()}>
            retry
          </button>
        </div>
      )}
      {!data && !error && <div className="text-sm text-muted-foreground">Loading Evolution Center…</div>}
      {data && (
        <>
          {data.automation?.pause_read_error && (
            <div className="rounded border border-amber-500/40 p-2 text-xs text-amber-600">
              {data.automation.pause_read_error}
            </div>
          )}
          <section>
            <h2 className="mb-2 text-sm font-semibold">KPIs</h2>
            <div className="grid gap-3 md:grid-cols-3 lg:grid-cols-5">
              {(data.kpis || []).map((kpi) => {
                const kind = kpiKind(kpi);
                return (
                  <div key={kpi.metric_key} className="rounded border p-3">
                    <div className="text-xs text-muted-foreground">{kpi.display_name || kpi.metric_key}</div>
                    <div className="mt-1 text-lg font-semibold">
                      {(kind === "ok" || kind === "partial") && kpi.value !== null && kpi.value !== undefined
                        ? String(kpi.value)
                        : "—"}
                    </div>
                    <div className="text-xs">{kpiLabel(kind)}</div>
                    {kpi.reason && <div className="mt-1 text-xs text-muted-foreground">{kpi.reason}</div>}
                  </div>
                );
              })}
              {(data.kpis || []).length === 0 && (
                <div className="text-sm text-muted-foreground">No KPI definitions returned (legacy/empty).</div>
              )}
            </div>
          </section>
          <section className="grid gap-4 md:grid-cols-2">
            <div className="rounded border p-3">
              <h2 className="mb-2 text-sm font-semibold">Capability snapshots ({data.snapshots?.length || 0})</h2>
              {(data.snapshots || []).slice(0, 5).map((s, i) => (
                <div key={String(s.id ?? i)} className="border-b py-1 text-xs last:border-b-0">
                  #{String(s.id ?? "?")} · {String(s.trigger || "manual")} · {String(s.window_key || "—")} ·{" "}
                  {String(s.generated_by || "")}
                </div>
              ))}
              {(data.snapshots || []).length === 0 && (
                <div className="text-xs text-muted-foreground">No snapshots yet.</div>
              )}
            </div>
            <div className="rounded border p-3">
              <h2 className="mb-2 text-sm font-semibold">Firing alerts ({data.firing_alerts?.length || 0})</h2>
              {(data.firing_alerts || []).map((a, i) => (
                <div
                  key={String(a.id ?? i)}
                  className="flex items-center justify-between border-b py-1 text-xs last:border-b-0"
                >
                  <span>
                    {String(a.severity || "warning")} · {String(a.dedupe_key || "")}
                  </span>
                  <Button
                    variant="outline"
                    className="h-6 px-2 text-xs"
                    disabled={busy}
                    onClick={() => void retryAlert(Number(a.id))}
                  >
                    Retry
                  </Button>
                </div>
              ))}
              {(data.firing_alerts || []).length === 0 && (
                <div className="text-xs text-muted-foreground">No firing alerts.</div>
              )}
            </div>
            <div className="rounded border p-3">
              <h2 className="mb-2 text-sm font-semibold">Schedules ({data.schedules?.length || 0})</h2>
              {(data.schedules || []).map((s, i) => (
                <div key={String(s.id ?? i)} className="border-b py-1 text-xs last:border-b-0">
                  {String(s.name || "")} · {String(s.cadence || "")} {String(s.at_time || "")}{" "}
                  {String(s.timezone || "")} · {s.enabled ? "enabled" : "disabled"}
                </div>
              ))}
              {(data.schedules || []).length === 0 && (
                <div className="text-xs text-muted-foreground">No schedules configured.</div>
              )}
            </div>
            <div className="rounded border p-3">
              <h2 className="mb-2 text-sm font-semibold">Recent audit</h2>
              {(data.recent_audit || []).slice(0, 8).map((a, i) => (
                <div key={String(a.id ?? i)} className="border-b py-1 text-xs last:border-b-0">
                  {String(a.action || "")} · {String(a.object_kind || "")}/{String(a.object_id || "")} ·{" "}
                  {String(a.actor || "")}
                </div>
              ))}
              {(data.recent_audit || []).length === 0 && (
                <div className="text-xs text-muted-foreground">No audit rows yet.</div>
              )}
            </div>
          </section>
        </>
      )}
    </div>
  );
}
