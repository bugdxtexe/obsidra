"use client";

import * as React from "react";

import { RefreshCwIcon } from "lucide-react";

import { ExplorationGraph } from "@/components/exploration-graph";
import { Button } from "@/components/ui/button";
import { Card, CardContent } from "@/components/ui/card";
import { usePolling } from "@/hooks/use-polling";
import { api } from "@/lib/api";
import type { Edge, TaskNode } from "@/lib/types";

export function GraphTab({ taskId }: { taskId: string }) {
  const [nodes, setNodes] = React.useState<TaskNode[]>([]);
  const [edges, setEdges] = React.useState<Edge[]>([]);
  const [refreshing, setRefreshing] = React.useState(false);
  // Signature of the last graph data: skip setState when polling returns the same data, so the graph
  // is not rebuilt for nothing (and not interrupted mid-drag by polling). Only render fields count.
  const sigRef = React.useRef("");

  const load = React.useCallback(
    (force = false) => {
      if (force) setRefreshing(true);
      api
        .explorationGraph(taskId)
        .then((g) => {
          const ns = g.nodes ?? [];
          const es = g.edges ?? [];
          const sig = JSON.stringify([
            ns.map((n) => [n.id, n.type, n.state, n.priority, n.payload]),
            es.map((e) => [e.src, e.dst, e.rel]),
          ]);
          if (!force && sig === sigRef.current) return; // No change → do not rebuild
          sigRef.current = sig;
          setNodes(ns);
          setEdges(es);
        })
        .catch(() => {
          /* keep last good data */
        })
        .finally(() => {
          if (force) setRefreshing(false);
        });
    },
    [taskId],
  );

  // biome-ignore lint/correctness/useExhaustiveDependencies: load identity changes with taskId; the reset must run per task.
  React.useEffect(() => {
    sigRef.current = ""; // Task changed: force the next refresh
  }, [load]);

  usePolling(
    async (signal) => {
      if (signal.aborted) return;
      load(false);
    },
    { intervalMs: 5000 },
  );

  const runningCount = nodes.filter((n) => !n.inherited && n.type === "intent" && n.state === "running").length;
  const findingCount = nodes.filter((n) => n.type === "finding").length;

  return (
    <Card className="overflow-hidden">
      <div className="flex flex-wrap items-center justify-between gap-2 border-b bg-muted/30 px-3 py-1.5 text-xs">
        <div className="flex flex-wrap items-center gap-3 text-muted-foreground">
          <span className="font-mono tabular-nums">
            <strong className="text-foreground">{nodes.length}</strong> nodes ·{" "}
            <strong className="text-foreground">{edges.length}</strong> causal edges
          </span>
          {runningCount > 0 && (
            <span className="inline-flex items-center gap-1.5 text-blue-600 dark:text-blue-400">
              <span className="size-1.5 rounded-full bg-blue-500" />
              {runningCount} live {runningCount === 1 ? "intent" : "intents"}
            </span>
          )}
          {findingCount > 0 && (
            <span className="inline-flex items-center gap-1 font-medium text-rose-600 dark:text-rose-400">
              {findingCount} {findingCount === 1 ? "finding node" : "finding nodes"}
            </span>
          )}
        </div>
        <Button size="sm" variant="ghost" className="h-6 px-2 text-xs" disabled={refreshing} onClick={() => load(true)}>
          <RefreshCwIcon className={`size-3 ${refreshing ? "animate-spin" : ""}`} />
          Refresh
        </Button>
      </div>
      <CardContent className="p-0">
        <ExplorationGraph nodes={nodes} edges={edges} className="h-[74vh]" />
      </CardContent>
    </Card>
  );
}
