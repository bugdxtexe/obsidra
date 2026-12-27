"use client";

import * as React from "react";

import { RefreshCwIcon, WalletIcon } from "lucide-react";
import { toast } from "sonner";

import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Input } from "@/components/ui/input";
import { api } from "@/lib/api";
import type { TaskBudgetData } from "@/lib/types";
import { cn } from "@/lib/utils";

export function TaskBudgetCard({ taskId }: { taskId: string }) {
  const [data, setData] = React.useState<TaskBudgetData | null>(null);
  const [loading, setLoading] = React.useState(true);
  const [saving, setSaving] = React.useState(false);
  const [error, setError] = React.useState("");
  const [maxIntents, setMaxIntents] = React.useState("0");
  const [maxCost, setMaxCost] = React.useState("0");
  // Only allow a write after a successful load for THIS task. Without this, a
  // failed GET (or a fast task switch) leaves the default/previous values
  // editable and Save would overwrite the task's caps with 0/0 or another task's budget.
  const [loadedTaskId, setLoadedTaskId] = React.useState<string | null>(null);
  const requestSeq = React.useRef(0);

  const load = React.useCallback(async () => {
    const seq = ++requestSeq.current;
    setLoading(true);
    try {
      const next = await api.taskBudget(taskId);
      if (seq !== requestSeq.current) return;
      setData(next);
      setMaxIntents(String(next.effective.max_intents || 0));
      setMaxCost(String(next.effective.max_cost_usd || 0));
      setError("");
      setLoadedTaskId(taskId);
    } catch (cause) {
      if (seq !== requestSeq.current) return;
      setData(null);
      setLoadedTaskId(null);
      setError(cause instanceof Error ? cause.message : "Could not load the task budget.");
    } finally {
      if (seq === requestSeq.current) setLoading(false);
    }
  }, [taskId]);

  React.useEffect(() => {
    setData(null);
    setLoadedTaskId(null);
    setError("");
    setMaxIntents("0");
    setMaxCost("0");
    void load();
    return () => {
      requestSeq.current += 1;
    };
  }, [load]);

  const save = async () => {
    if (loadedTaskId !== taskId || loading || !data) {
      toast.error("Load the task budget before saving.");
      return;
    }
    if (maxIntents.trim() === "" || maxCost.trim() === "") {
      toast.error("Budget caps are required; use 0 for unlimited.");
      return;
    }
    const intents = Number(maxIntents);
    const cost = Number(maxCost);
    if (!Number.isInteger(intents) || intents < 0 || !Number.isFinite(cost) || cost < 0) {
      toast.error("Budget caps must be non-negative numbers.");
      return;
    }
    setSaving(true);
    try {
      await api.setTaskBudget(taskId, { max_intents: intents, max_cost_usd: cost, reason: "set from task overview" });
      toast.success("Task budget updated.");
      await load();
    } catch (cause) {
      toast.error(cause instanceof Error ? cause.message : "Could not update the task budget.");
    } finally {
      setSaving(false);
    }
  };

  const usage = data?.usage;
  const effective = data?.effective;
  return (
    <Card>
      <CardHeader className="pb-3">
        <div className="flex flex-wrap items-start justify-between gap-2">
          <div>
            <CardTitle className="flex items-center gap-2 text-base">
              <WalletIcon className="size-4 text-primary" />
              Task Budget
            </CardTitle>
            <CardDescription className="mt-0.5 text-xs">
              Intent and planner-estimated cost caps enforced at intent creation. Wall-clock timeout remains the task
              timeout control; tool-call and wall-second budget caps are not metered here.
            </CardDescription>
          </div>
          <div className="flex items-center gap-1.5">
            {usage?.exhausted && <Badge variant="destructive">budget exhausted</Badge>}
            <Button
              size="sm"
              variant="ghost"
              className="h-6 px-2 text-xs"
              disabled={loading}
              onClick={() => void load()}
            >
              <RefreshCwIcon className={cn("size-3", loading && "animate-spin")} />
              Refresh
            </Button>
          </div>
        </div>
      </CardHeader>
      <CardContent className="flex flex-col gap-3 text-xs">
        {error && <p className="text-rose-600 dark:text-rose-400">{error}</p>}
        {usage && effective && (
          <div className="flex flex-wrap items-center gap-1.5">
            <Badge variant="secondary" className="font-mono tabular-nums">
              intents {usage.used_intents} / {effective.max_intents || "∞"}
            </Badge>
            <Badge variant="secondary" className="font-mono tabular-nums">
              est. cost ${Number(usage.used_cost_usd || 0).toFixed(2)} /{" "}
              {effective.max_cost_usd ? `$${Number(effective.max_cost_usd).toFixed(2)}` : "∞"}
            </Badge>
            {usage.exhausted_kinds && usage.exhausted_kinds.length > 0 && (
              <span className="text-muted-foreground">exhausted: {usage.exhausted_kinds.join(", ")}</span>
            )}
          </div>
        )}
        <div className="flex flex-wrap items-end gap-2">
          <label className="flex flex-col gap-1 text-[11px] text-muted-foreground">
            Max intents (0 = unlimited)
            <Input
              type="number"
              min={0}
              step={1}
              value={maxIntents}
              onChange={(event) => setMaxIntents(event.target.value)}
              className="h-7 w-28 font-mono text-xs"
            />
          </label>
          <label className="flex flex-col gap-1 text-[11px] text-muted-foreground">
            Max est. cost USD (0 = unlimited)
            <Input
              type="number"
              min={0}
              step="0.01"
              value={maxCost}
              onChange={(event) => setMaxCost(event.target.value)}
              className="h-7 w-32 font-mono text-xs"
            />
          </label>
          <Button
            size="sm"
            variant="outline"
            className="h-7"
            disabled={saving || loading || loadedTaskId !== taskId || !data}
            onClick={() => void save()}
          >
            {saving ? "Saving…" : "Save budget"}
          </Button>
        </div>
      </CardContent>
    </Card>
  );
}
