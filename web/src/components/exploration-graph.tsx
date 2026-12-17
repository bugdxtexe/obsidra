"use client";
"use no memo";

import * as React from "react";

import {
  Background,
  BackgroundVariant,
  Controls,
  Handle,
  MarkerType,
  MiniMap,
  type NodeProps,
  Panel,
  Position,
  ReactFlow,
  ReactFlowProvider,
  type Edge as RFEdge,
  type Node as RFNode,
  useEdgesState,
  useNodesState,
} from "@xyflow/react";
import "@xyflow/react/dist/style.css";

import {
  Bug,
  Compass,
  Filter,
  Flag,
  FlaskConical,
  Layers,
  Lightbulb,
  type LucideIcon,
  Search,
  Target,
  X,
} from "lucide-react";

import { payloadSummary } from "@/components/content/content-model";
import { ContentValue } from "@/components/content/content-value";
import { StructuredContent } from "@/components/content/structured-content";
import { EvidenceViewer } from "@/components/evidence/evidence-viewer";
import { StatusBadge } from "@/components/status-badge";
import { Badge } from "@/components/ui/badge";
import { ScrollArea } from "@/components/ui/scroll-area";
import { Sheet, SheetContent, SheetHeader, SheetTitle } from "@/components/ui/sheet";
import { type Tone, toneClasses } from "@/lib/status";
import type { Edge, ExploreKind, TaskNode } from "@/lib/types";
import { cn } from "@/lib/utils";

export const relLabel: Record<string, string> = {
  spawns: "Spawns",
  derived_from: "Intent chain",
  yields: "Yields",
  proves: "Proves",
};

export const relColor: Record<string, string> = {
  spawns: "#00ffa3",
  derived_from: "#a855f7",
  yields: "#ff9a3d",
  proves: "#ff3860",
};

type TypeMeta = {
  label: string;
  icon: LucideIcon;
  iconBg: string;
  chip: string;
  hex: string;
};

const typeMeta: Record<ExploreKind, TypeMeta> = {
  task: {
    label: "Root task",
    icon: Flag,
    iconBg: "bg-slate-500",
    chip: "bg-slate-500/15 text-slate-600 dark:text-slate-300",
    hex: "#64748b",
  },
  begin: {
    label: "Origin",
    icon: Flag,
    iconBg: "bg-slate-500",
    chip: "bg-slate-500/15 text-slate-600 dark:text-slate-300",
    hex: "#64748b",
  },
  goal: {
    label: "Goal",
    icon: Target,
    iconBg: "bg-emerald-400 shadow-[0_0_10px_rgb(0_255_163/0.7)]",
    chip: "bg-emerald-500/15 text-emerald-600 shadow-[0_0_10px_-2px_rgb(0_255_163/0.45)] dark:text-emerald-300",
    hex: "#00ffa3",
  },
  hint: {
    label: "Hint",
    icon: Lightbulb,
    iconBg: "bg-violet-500 shadow-[0_0_10px_rgb(168_85_247/0.7)]",
    chip: "bg-violet-500/15 text-violet-600 shadow-[0_0_10px_-2px_rgb(168_85_247/0.5)] dark:text-violet-300",
    hex: "#a855f7",
  },
  intent: {
    label: "Intent",
    icon: Compass,
    iconBg: "bg-blue-500 shadow-[0_0_10px_rgb(59_130_246/0.7)]",
    chip: "bg-blue-500/15 text-blue-600 shadow-[0_0_10px_-2px_rgb(59_130_246/0.5)] dark:text-blue-300",
    hex: "#4f8ff7",
  },
  fact: {
    label: "Fact",
    icon: FlaskConical,
    iconBg: "bg-amber-400 shadow-[0_0_10px_rgb(255_154_61/0.75)]",
    chip: "bg-amber-500/15 text-amber-600 shadow-[0_0_10px_-2px_rgb(255_154_61/0.5)] dark:text-amber-300",
    hex: "#ff9a3d",
  },
  finding: {
    label: "Finding",
    icon: Bug,
    iconBg: "bg-rose-500 shadow-[0_0_10px_rgb(255_56_96/0.75)]",
    chip: "bg-rose-500/15 text-rose-600 shadow-[0_0_10px_-2px_rgb(255_56_96/0.55)] dark:text-rose-300",
    hex: "#ff3860",
  },
  digest: {
    label: "Digest",
    icon: Layers,
    iconBg: "bg-teal-400 shadow-[0_0_10px_rgb(45_212_191/0.7)]",
    chip: "bg-teal-500/15 text-teal-600 shadow-[0_0_10px_-2px_rgb(45_212_191/0.45)] dark:text-teal-300",
    hex: "#2dd4bf",
  },
};

// The task root is an origin fact (kind='fact', state='origin'); render it as "Origin".
function viewKind(n: TaskNode): ExploreKind {
  return n.type === "fact" && n.state === "origin" ? "begin" : n.type;
}

function prioTone(p: number): Tone {
  return p >= 8 ? "red" : p >= 5 ? "amber" : "slate";
}

const summaryFields: Record<ExploreKind, string[]> = {
  task: ["summary", "description"],
  begin: ["summary", "description"],
  goal: ["text"],
  hint: [],
  intent: ["summary"],
  fact: ["summary"],
  finding: ["name", "summary"],
  digest: ["body"],
};

function nodeSummary(n: TaskNode): string {
  const raw = n.payload ?? "";
  const fields = summaryFields[viewKind(n)] ?? [];
  return fields.length && raw.trim() ? payloadSummary(raw, fields) : raw;
}

// digestMemberIds reads the fact/intent ids a digest folds from its payload
// (member_ids.{facts,intents}); ids are numbers in JSON, node ids are strings.
function digestMemberIds(n: TaskNode): string[] {
  if (n.type !== "digest" || !n.payload) return [];
  try {
    const p = JSON.parse(n.payload) as {
      member_ids?: { facts?: Array<string | number>; intents?: Array<string | number> };
    };
    return [...(p.member_ids?.facts ?? []), ...(p.member_ids?.intents ?? [])].map(String);
  } catch {
    return [];
  }
}

// collapseDigestGraph contracts each active digest's covered members into the
// digest super-node: the members are dropped from the rendered set and every
// edge touching a member is rewired onto its digest (member→member internal
// edges collapse to a self-loop and are dropped; the resulting edges are
// deduped by src+rel+dst). covers edges are structural and never drawn.
// Superseded digests (no covers edges) are dropped entirely. A graph with no
// active digest passes through unchanged. The full node list is kept by the
// caller so the detail drawer can still resolve a folded member by id.
function collapseDigestGraph(nodes: TaskNode[], edges: Edge[]): { viewNodes: TaskNode[]; viewEdges: Edge[] } {
  const activeDigests = new Set(nodes.filter((n) => n.type === "digest" && n.state === "active").map((n) => n.id));
  const memberToDigest = new Map<string, string>();
  for (const e of edges) {
    if (e.rel === "covers" && activeDigests.has(e.src)) memberToDigest.set(e.dst, e.src);
  }
  const viewNodes = nodes.filter((n) => (n.type === "digest" ? n.state === "active" : !memberToDigest.has(n.id)));
  const remap = (id: string) => memberToDigest.get(id) ?? id;
  const seen = new Set<string>();
  const rewired: Edge[] = [];
  // src+dst of every rewired yields edge, so the inverse derived_from can be dropped.
  const produced = new Set<string>();
  for (const e of edges) {
    if (e.rel === "covers") continue;
    const src = remap(e.src);
    const dst = remap(e.dst);
    if (src === dst) continue;
    const key = `${src}\u0000${e.rel}\u0000${dst}`;
    if (seen.has(key)) continue;
    seen.add(key);
    if (e.rel === "yields") produced.add(`${src} ${dst}`);
    rewired.push(src === e.src && dst === e.dst ? e : { ...e, src, dst });
  }
  // yields(A→B) and derived_from(B→A) are inverse relations: a finding is
  // yielded by one intent but derived_from other intents, so the raw graph has
  // no 2-cycle. Folding those distinct intents into one digest collapses both
  // onto the digest↔member pair, leaving a redundant reverse edge the layered
  // layout draws as an overlapping back-edge. Drop each derived_from whose
  // reverse yields exists, keeping the production direction (→member).
  const viewEdges = rewired.filter((e) => !(e.rel === "derived_from" && produced.has(`${e.dst} ${e.src}`)));
  return { viewNodes, viewEdges };
}

const COL_W = 360;
const ROW_H = 140;

type ExploreNodeData = {
  node: TaskNode;
  highlighted?: boolean;
  dimmed?: boolean;
  searchMatched?: boolean;
};
type ExploreRFNode = RFNode<ExploreNodeData, "explore">;

function pushMap(m: Map<string, string[]>, k: string, v: string) {
  const a = m.get(k);
  if (a) a.push(v);
  else m.set(k, [v]);
}

// computeLayout auto-layers nodes by longest path along edges (cycle-safe DFS
// break + barycenter ordering), so origin → … → finding reads left-to-right.
function computeLayout(nodes: TaskNode[], edges: Edge[]): Map<string, { x: number; y: number }> {
  const order = nodes.map((n) => n.id);
  const idset = new Set(order);
  const valid = edges.filter((e) => idset.has(e.src) && idset.has(e.dst));
  const key = (s: string, d: string) => `${s}->${d}`;

  const out = new Map<string, string[]>();
  for (const e of valid) pushMap(out, e.src, e.dst);

  const seen = new Map<string, 0 | 1 | 2>();
  const back = new Set<string>();
  for (const root of order) {
    if ((seen.get(root) ?? 0) !== 0) continue;
    const stack: Array<{ u: string; i: number }> = [{ u: root, i: 0 }];
    seen.set(root, 1);
    while (stack.length) {
      const top = stack[stack.length - 1];
      const nbrs = out.get(top.u) ?? [];
      if (top.i >= nbrs.length) {
        seen.set(top.u, 2);
        stack.pop();
        continue;
      }
      const v = nbrs[top.i++];
      const s = seen.get(v) ?? 0;
      if (s === 1) back.add(key(top.u, v));
      else if (s === 0) {
        seen.set(v, 1);
        stack.push({ u: v, i: 0 });
      }
    }
  }

  const dagSucc = new Map<string, string[]>();
  const indeg = new Map<string, number>(order.map((id) => [id, 0]));
  for (const e of valid) {
    if (back.has(key(e.src, e.dst))) continue;
    pushMap(dagSucc, e.src, e.dst);
    indeg.set(e.dst, (indeg.get(e.dst) ?? 0) + 1);
  }
  const layer = new Map<string, number>(order.map((id) => [id, 0]));
  const queue = order.filter((id) => (indeg.get(id) ?? 0) === 0);
  for (let qi = 0; qi < queue.length; qi++) {
    const u = queue[qi];
    for (const v of dagSucc.get(u) ?? []) {
      layer.set(v, Math.max(layer.get(v) ?? 0, (layer.get(u) ?? 0) + 1));
      const d = (indeg.get(v) ?? 0) - 1;
      indeg.set(v, d);
      if (d === 0) queue.push(v);
    }
  }

  const maxLayer = Math.max(0, ...layer.values());
  const columns: string[][] = Array.from({ length: maxLayer + 1 }, () => []);
  for (const id of order) columns[layer.get(id) ?? 0].push(id);

  const colIndexOf = new Map<string, number>();
  columns.forEach((ids, c) => ids.forEach((id) => colIndexOf.set(id, c)));
  const neighbors = new Map<string, string[]>();
  for (const e of valid) {
    const cs = colIndexOf.get(e.src);
    const cd = colIndexOf.get(e.dst);
    if (cs === undefined || cd === undefined || Math.abs(cs - cd) !== 1) continue;
    pushMap(neighbors, e.src, e.dst);
    pushMap(neighbors, e.dst, e.src);
  }
  const sweep = (dir: 1 | -1) => {
    const start = dir === 1 ? 1 : columns.length - 2;
    const end = dir === 1 ? columns.length : -1;
    for (let c = start; c !== end; c += dir) {
      const ref = c - dir;
      const refIndex = new Map(columns[ref].map((id, i) => [id, i]));
      const scored = columns[c].map((id, i) => {
        const ns = (neighbors.get(id) ?? [])
          .map((nid) => refIndex.get(nid))
          .filter((v): v is number => v !== undefined);
        const bary = ns.length ? ns.reduce((a, b) => a + b, 0) / ns.length : i;
        return { id, bary, i };
      });
      scored.sort((a, b) => a.bary - b.bary || a.i - b.i);
      columns[c] = scored.map((s) => s.id);
    }
  };
  for (let iter = 0; iter < 4; iter++) {
    sweep(1);
    sweep(-1);
  }

  const maxCount = Math.max(1, ...columns.map((c) => c.length));
  const midline = ((maxCount - 1) * ROW_H) / 2;
  const pos = new Map<string, { x: number; y: number }>();
  columns.forEach((ids, c) => {
    const startY = midline - ((ids.length - 1) * ROW_H) / 2;
    ids.forEach((id, i) => pos.set(id, { x: c * COL_W, y: startY + i * ROW_H }));
  });
  return pos;
}

// Dify-style node card with causal lineage highlight & dim transitions.
function ExploreNode({ data, selected }: NodeProps<ExploreRFNode>) {
  const n = data.node;
  const kind = viewKind(n);
  const meta = typeMeta[kind] ?? typeMeta.intent;
  const Icon = meta.icon;
  const showState = n.type === "goal" || n.type === "intent";
  const showPriority = (n.type === "goal" || n.type === "intent") && n.priority > 0;
  const isLive = !n.inherited && n.type === "intent" && n.state === "running";
  const isGoalMet = n.type === "goal" && n.state === "met";
  const isFinding = n.type === "finding";

  return (
    <div
      className={cn(
        "w-[240px] cursor-pointer rounded-2xl border-2 transition-all duration-200",
        selected
          ? "border-blue-500 scale-[1.02]"
          : data.searchMatched
            ? "border-primary ring-2 ring-primary/40 scale-[1.02]"
            : data.highlighted
              ? "border-primary/70 scale-[1.01]"
              : isFinding
                ? "border-rose-500/60"
                : isGoalMet
                  ? "border-emerald-500/60"
                  : isLive
                    ? "border-blue-400/70"
                    : "border-transparent",
        data.dimmed ? "opacity-25 scale-[0.98]" : "opacity-100",
      )}
    >
      <div className="group relative rounded-[14px] border border-black/[0.06] bg-white shadow-sm transition-shadow hover:shadow-lg dark:border-white/10 dark:bg-neutral-900">
        <Handle
          type="target"
          position={Position.Left}
          className="!size-2 !border-2 !border-neutral-300 !bg-white opacity-0 transition-opacity group-hover:opacity-100 dark:!border-neutral-600 dark:!bg-neutral-800"
        />
        <div className="flex items-center gap-2 px-3 pt-3 pb-1.5">
          <span className={cn("flex size-6 shrink-0 items-center justify-center rounded-lg shadow-sm", meta.iconBg)}>
            <Icon className="size-3.5 text-white" />
          </span>
          <span className="grow truncate text-[13px] font-semibold text-neutral-700 dark:text-neutral-100">
            {meta.label}
          </span>
          {isLive && (
            <span className="relative flex size-2 shrink-0">
              <span className="absolute inline-flex size-full animate-ping rounded-full bg-blue-400 opacity-70" />
              <span className="relative inline-flex size-2 rounded-full bg-blue-500" />
            </span>
          )}
          {showPriority && (
            <span
              className={cn(
                "shrink-0 rounded-md px-1.5 py-0.5 text-[10px] font-semibold tabular-nums",
                toneClasses[prioTone(n.priority)],
              )}
            >
              P{n.priority}
            </span>
          )}
        </div>
        <div className="line-clamp-3 px-3 pb-2 text-[13px] leading-snug text-neutral-600 dark:text-neutral-300">
          {nodeSummary(n) || meta.label}
        </div>
        <div className="flex items-center justify-between gap-2 px-3 pb-2.5">
          {n.inherited && n.source_task_id ? (
            <Badge
              variant="outline"
              className="max-w-32 truncate"
              title={`Inherited from task #${n.source_task_id}, read-only`}
            >
              Source #{n.source_task_id}
            </Badge>
          ) : showState ? (
            <StatusBadge
              domain={n.type === "goal" ? "goal" : "intent"}
              value={n.state}
              dot
              className="px-1.5 py-0 text-[10px]"
            />
          ) : (
            <span className="text-[10px] text-neutral-600 dark:text-neutral-300">{meta.label}</span>
          )}
          <span className="shrink-0 font-mono text-[10px] text-neutral-600 dark:text-neutral-300">#{n.id}</span>
        </div>
        <Handle
          type="source"
          position={Position.Right}
          className="!size-2 !border-2 !border-neutral-300 !bg-white opacity-0 transition-opacity group-hover:opacity-100 dark:!border-neutral-600 dark:!bg-neutral-800"
        />
      </div>
    </div>
  );
}

const nodeTypes = { explore: ExploreNode };

function DetailRow({ label, children }: { label: string; children: React.ReactNode }) {
  return (
    <div className="flex items-start gap-3 py-1.5 text-sm">
      <span className="text-muted-foreground w-16 shrink-0 text-xs">{label}</span>
      <span className="text-foreground min-w-0 flex-1 break-words">{children}</span>
    </div>
  );
}

function findingPayload(
  node: TaskNode,
): { name?: string; summary?: string; severity?: string; vulnclass?: string; evidence?: string } | null {
  if (node.type !== "finding" || !node.payload) return null;
  try {
    const obj = JSON.parse(node.payload) as Record<string, unknown>;
    let evidence: string | undefined;
    const rawEvidence = obj.evidence;
    if (typeof rawEvidence === "string") {
      evidence = rawEvidence;
    } else if (rawEvidence && typeof rawEvidence === "object") {
      // The graph stores evidence as {by, poc}. Unwrap the PoC instead of
      // re-stringifying the envelope: the drawer's Structured view would
      // otherwise show the whole JSON as one escaped string.
      const poc = (rawEvidence as Record<string, unknown>).poc;
      evidence = typeof poc === "string" ? poc : JSON.stringify(rawEvidence);
    } else if (typeof obj.poc === "string") {
      evidence = obj.poc;
    }
    return {
      name: typeof obj.name === "string" ? obj.name : undefined,
      summary: typeof obj.summary === "string" ? obj.summary : undefined,
      severity: typeof obj.severity === "string" ? obj.severity : undefined,
      vulnclass: typeof obj.vulnclass === "string" ? obj.vulnclass : undefined,
      evidence,
    };
  } catch {
    return null;
  }
}

/** Additional validation for node payload presentation in the graph drawer. */
export function nodePayloadContent(node: TaskNode): { text: string; isJson: boolean; label: string } {
  const summary = nodeSummary(node);
  const label =
    node.type === "goal"
      ? "Goal"
      : node.type === "intent"
        ? "Intent details"
        : node.type === "hint"
          ? "Hint details"
          : node.type === "fact"
            ? "Fact details"
            : "Node details";
  return { text: summary, isJson: summary.startsWith("{") || summary.startsWith("["), label };
}

function NodeDetailSheet({
  node,
  nodesById,
  onSelect,
  onOpenChange,
}: {
  node: TaskNode | null;
  nodesById: Map<string, TaskNode>;
  onSelect: (n: TaskNode) => void;
  onOpenChange: (open: boolean) => void;
}) {
  const meta = node ? (typeMeta[viewKind(node)] ?? typeMeta.intent) : null;
  const Icon = meta?.icon;
  const raw = node ? JSON.stringify(node, null, 2) : "";
  const finding = node ? findingPayload(node) : null;
  const content = node ? nodePayloadContent(node) : null;
  const memberIds = node ? digestMemberIds(node) : [];
  const members = memberIds.map((id) => nodesById.get(id)).filter((m): m is TaskNode => !!m);

  return (
    <Sheet open={node !== null} onOpenChange={onOpenChange}>
      <SheetContent side="right" className="flex w-full flex-col gap-0 p-0 data-[side=right]:sm:max-w-md">
        {node && meta && Icon && (
          <>
            <SheetHeader className="border-b p-4">
              <div className="flex items-center gap-2.5 pr-8">
                <span
                  className={cn("flex size-8 shrink-0 items-center justify-center rounded-lg shadow-sm", meta.iconBg)}
                >
                  <Icon className="size-4 text-white" />
                </span>
                <div className="min-w-0">
                  <SheetTitle className="leading-tight">{meta.label}</SheetTitle>
                  <span className="text-muted-foreground font-mono text-xs">{node.id}</span>
                </div>
                {node.inherited && node.source_task_id && (
                  <Badge variant="outline" className="ml-auto shrink-0">
                    Source task #{node.source_task_id} · read-only
                  </Badge>
                )}
              </div>
            </SheetHeader>

            <ScrollArea className="min-h-0 flex-1">
              <div className="flex w-full min-w-0 flex-col gap-4 p-4">
                <section>
                  <h4 className="text-muted-foreground mb-1 text-xs font-medium">Attributes</h4>
                  <DetailRow label="Type">{meta.label}</DetailRow>
                  <DetailRow label="State">
                    {node.type === "goal" || node.type === "intent" ? (
                      <StatusBadge
                        domain={node.type === "goal" ? "goal" : "intent"}
                        value={node.state}
                        dot
                        className="px-1.5 py-0 text-[10px]"
                      />
                    ) : (
                      <span className="font-mono text-xs">{node.state}</span>
                    )}
                  </DetailRow>
                  <DetailRow label="Priority">
                    <span className="tabular-nums">{node.priority}</span>
                  </DetailRow>
                  <DetailRow label="Origin">
                    <span className="font-mono text-xs">{node.origin}</span>
                  </DetailRow>
                  {node.inherited && node.source_task_id && (
                    <DetailRow label="Source task">
                      <span className="font-mono text-xs">#{node.source_task_id} (inherited, read-only)</span>
                    </DetailRow>
                  )}
                  <DetailRow label="Time">{new Date(node.ts).toLocaleString("en-US")}</DetailRow>
                </section>

                {node.type === "digest" && (
                  <>
                    {nodeSummary(node) && (
                      <section className="border-t pt-3">
                        <h4 className="text-muted-foreground mb-1.5 text-xs font-medium">Digest summary</h4>
                        <p className="text-foreground text-sm leading-relaxed break-words whitespace-pre-wrap">
                          {nodeSummary(node)}
                        </p>
                      </section>
                    )}
                    <section className="border-t pt-3">
                      <h4 className="text-muted-foreground mb-1.5 text-xs font-medium">
                        Digested nodes ({memberIds.length})
                      </h4>
                      <div className="flex flex-col gap-1.5">
                        {members.map((m) => {
                          const mMeta = typeMeta[viewKind(m)] ?? typeMeta.intent;
                          const MIcon = mMeta.icon;
                          return (
                            <button
                              key={m.id}
                              type="button"
                              onClick={() => onSelect(m)}
                              className="hover:bg-accent flex items-start gap-2 rounded-md border p-2 text-left transition-colors"
                            >
                              <span
                                className={cn(
                                  "mt-0.5 flex size-5 shrink-0 items-center justify-center rounded",
                                  mMeta.iconBg,
                                )}
                              >
                                <MIcon className="size-3 text-white" />
                              </span>
                              <span className="min-w-0 flex-1">
                                <span className="text-foreground line-clamp-2 text-xs leading-snug">
                                  {nodeSummary(m) || mMeta.label}
                                </span>
                                <span className="text-muted-foreground block font-mono text-[10px]">
                                  {mMeta.label} · #{m.id}
                                </span>
                              </span>
                            </button>
                          );
                        })}
                        {members.length < memberIds.length && (
                          <span className="text-muted-foreground text-[10px]">
                            Plus {memberIds.length - members.length} more member nodes not loaded with this graph
                          </span>
                        )}
                      </div>
                    </section>
                  </>
                )}

                {finding && (
                  <section className="border-t pt-3">
                    <div className="flex flex-wrap items-center gap-2">
                      {finding.severity && <StatusBadge domain="severity" value={finding.severity.toLowerCase()} dot />}
                      {finding.vulnclass && (
                        <Badge
                          variant="outline"
                          className="h-auto max-w-full whitespace-normal py-1 text-left leading-snug break-words"
                        >
                          {finding.vulnclass}
                        </Badge>
                      )}
                    </div>
                    {finding.name && <h3 className="mt-2 text-sm font-semibold leading-snug">{finding.name}</h3>}
                    {finding.summary && (
                      <p className="mt-1.5 text-xs leading-relaxed text-muted-foreground">{finding.summary}</p>
                    )}
                    {finding.evidence && (
                      <div className="mt-3">
                        <ContentValue
                          text={finding.evidence}
                          label="Finding evidence"
                          vulnclass={finding.vulnclass}
                          compact
                        />
                      </div>
                    )}
                  </section>
                )}

                {!finding && node.type !== "digest" && content?.text.trim() && (
                  <section className="border-t pt-3">
                    <div className="mb-2 flex items-center justify-between gap-2">
                      <h4 className="text-foreground text-xs font-medium">{content.label}</h4>
                      <span className="text-muted-foreground font-mono text-[9px] uppercase tracking-[0.1em]">
                        {meta.label} · {node.origin}
                      </span>
                    </div>
                    <ContentValue
                      text={content.text}
                      label={`${content.label} for ${meta.label} ${node.id}`}
                      maxHeight="max-h-[28rem]"
                    />
                  </section>
                )}

                <details className="border-t pt-3">
                  <summary className="cursor-pointer text-muted-foreground hover:text-foreground text-xs font-medium">
                    Raw node JSON
                  </summary>
                  <div className="mt-2">
                    <ContentValue text={raw} label={`Node ${node.id} JSON`} />
                  </div>
                </details>
              </div>
            </ScrollArea>
          </>
        )}
      </SheetContent>
    </Sheet>
  );
}

// computeLineageSet returns the seed node ids plus every upstream ancestor and
// downstream descendant reachable along directed edges, and the set of edge keys
// ("src->dst") that connect two nodes inside that causal lineage.
function computeLineageSet(seedIds: Set<string>, edges: Edge[]): { nodeIds: Set<string>; edgeKeys: Set<string> } {
  if (seedIds.size === 0) return { nodeIds: new Set(), edgeKeys: new Set() };
  const parents = new Map<string, string[]>();
  const children = new Map<string, string[]>();
  for (const e of edges) {
    pushMap(children, e.src, e.dst);
    pushMap(parents, e.dst, e.src);
  }
  const up = new Set<string>(seedIds);
  const upQueue = Array.from(seedIds);
  while (upQueue.length > 0) {
    const cur = upQueue.pop()!;
    for (const p of parents.get(cur) ?? []) {
      if (!up.has(p)) {
        up.add(p);
        upQueue.push(p);
      }
    }
  }
  const down = new Set<string>(seedIds);
  const downQueue = Array.from(seedIds);
  while (downQueue.length > 0) {
    const cur = downQueue.pop()!;
    for (const c of children.get(cur) ?? []) {
      if (!down.has(c)) {
        down.add(c);
        downQueue.push(c);
      }
    }
  }
  const nodeIds = new Set<string>([...up, ...down]);
  const edgeKeys = new Set<string>();
  for (const e of edges) {
    if ((up.has(e.src) && up.has(e.dst)) || (down.has(e.src) && down.has(e.dst))) {
      edgeKeys.add(`${e.src}->${e.dst}`);
    }
  }
  return { nodeIds, edgeKeys };
}

// ExplorationGraphInner renders the given nodes/edges as a React Flow canvas.
// Positions are auto-laid-out and preserved across prop updates (so a polling
// caller's graph doesn't jump); click a node to open its detail drawer.
function ExplorationGraphInner({
  nodes,
  edges,
  emptyHint = "No exploration data yet",
}: {
  nodes: TaskNode[];
  edges: Edge[];
  emptyHint?: string;
}) {
  const [rfNodes, setRfNodes, onNodesChange] = useNodesState<ExploreRFNode>([]);
  const [rfEdges, setRfEdges, onEdgesChange] = useEdgesState<RFEdge>([]);
  const [selected, setSelected] = React.useState<TaskNode | null>(null);
  const [hoveredId, setHoveredId] = React.useState<string | null>(null);
  const [kindFilter, setKindFilter] = React.useState<ExploreKind | null>(null);
  const [chainsOnly, setChainsOnly] = React.useState(false);
  const [searchQuery, setSearchQuery] = React.useState("");

  // Full node index (incl. folded members) so the digest drawer can resolve
  // covered members even though they are not rendered on the canvas.
  const nodesById = React.useMemo(() => new Map(nodes.map((n) => [n.id, n])), [nodes]);
  // Collapsed view: folded members removed, their edges rewired onto the digest.
  const { viewNodes: collapsedNodes, viewEdges: collapsedEdges } = React.useMemo(
    () => collapseDigestGraph(nodes, edges),
    [nodes, edges],
  );

  // Per-kind counts across the collapsed graph for interactive filter chips.
  const kindCounts = React.useMemo(() => {
    const counts: Record<ExploreKind, number> = {
      task: 0,
      begin: 0,
      goal: 0,
      intent: 0,
      fact: 0,
      finding: 0,
      hint: 0,
      digest: 0,
    };
    for (const n of collapsedNodes) {
      const k = viewKind(n);
      counts[k] = (counts[k] ?? 0) + 1;
    }
    return counts;
  }, [collapsedNodes]);

  // Chains & Active Frontier filter: keeps goals, findings, running/open intents,
  // and every ancestor/descendant connected to them, hiding dead-end leaf facts.
  const { viewNodes, viewEdges } = React.useMemo(() => {
    let baseNodes = collapsedNodes;
    if (chainsOnly) {
      const anchors = new Set<string>();
      for (const n of collapsedNodes) {
        const k = viewKind(n);
        if (
          k === "begin" ||
          k === "goal" ||
          k === "finding" ||
          (k === "intent" && (n.state === "running" || n.state === "open"))
        ) {
          anchors.add(n.id);
        }
      }
      const { nodeIds } = computeLineageSet(anchors, collapsedEdges);
      baseNodes = collapsedNodes.filter((n) => nodeIds.has(n.id));
    }
    if (kindFilter) {
      const matching = new Set(baseNodes.filter((n) => viewKind(n) === kindFilter).map((n) => n.id));
      const { nodeIds } = computeLineageSet(matching, collapsedEdges);
      baseNodes = baseNodes.filter((n) => nodeIds.has(n.id));
    }
    const allowed = new Set(baseNodes.map((n) => n.id));
    const filteredEdges = collapsedEdges.filter((e) => allowed.has(e.src) && allowed.has(e.dst));
    return { viewNodes: baseNodes, viewEdges: filteredEdges };
  }, [collapsedNodes, collapsedEdges, chainsOnly, kindFilter]);

  const isEmpty = viewNodes.length === 0;

  // Search matches across id, kind, state, summary, and raw payload.
  const searchMatches = React.useMemo(() => {
    const q = searchQuery.trim().toLowerCase();
    if (!q) return new Set<string>();
    const out = new Set<string>();
    for (const n of viewNodes) {
      const summary = nodeSummary(n).toLowerCase();
      const idMatch = `#${n.id}` === q || n.id.toLowerCase().includes(q);
      const payloadMatch = (n.payload ?? "").toLowerCase().includes(q);
      if (
        idMatch ||
        summary.includes(q) ||
        payloadMatch ||
        viewKind(n).includes(q) ||
        n.state.toLowerCase().includes(q)
      ) {
        out.add(n.id);
      }
    }
    return out;
  }, [viewNodes, searchQuery]);

  // Active causal lineage seed: hovered node > selected node > search matches.
  const activeLineage = React.useMemo(() => {
    const seeds = new Set<string>();
    if (hoveredId) {
      seeds.add(hoveredId);
    } else if (selected?.id) {
      seeds.add(selected.id);
    } else if (searchMatches.size > 0) {
      for (const id of searchMatches) seeds.add(id);
    }
    return computeLineageSet(seeds, viewEdges);
  }, [hoveredId, selected?.id, searchMatches, viewEdges]);

  const hasFocus = activeLineage.nodeIds.size > 0;

  React.useEffect(() => {
    setSelected((cur) => (cur ? (nodesById.get(cur.id) ?? cur) : cur));
    const liveTargets = new Set(
      viewNodes.filter((n) => !n.inherited && n.type === "intent" && n.state === "running").map((n) => n.id),
    );
    const layout = computeLayout(viewNodes, viewEdges);
    setRfNodes((prev) => {
      const prevPos = new Map(prev.map((p) => [p.id, p.position]));
      return viewNodes.map((n) => {
        const inLineage = activeLineage.nodeIds.has(n.id);
        const isMatched = searchMatches.has(n.id);
        return {
          id: n.id,
          type: "explore" as const,
          position: prevPos.get(n.id) ?? layout.get(n.id) ?? { x: 0, y: 0 },
          data: {
            node: n,
            highlighted: hasFocus && inLineage,
            dimmed: hasFocus && !inLineage,
            searchMatched: isMatched,
          },
          sourcePosition: Position.Right,
          targetPosition: Position.Left,
        };
      });
    });
    setRfEdges(
      viewEdges.map((e, i) => {
        const color = relColor[e.rel] ?? "#94a3b8";
        const edgeKey = `${e.src}->${e.dst}`;
        const onLineagePath = hasFocus && activeLineage.edgeKeys.has(edgeKey);
        const animated = liveTargets.has(e.dst) || onLineagePath;
        const dimmed = hasFocus && !onLineagePath;
        return {
          id: `e${i}-${e.src}-${e.dst}`,
          source: e.src,
          target: e.dst,
          label: relLabel[e.rel] ?? e.rel,
          type: "default",
          animated,
          labelShowBg: false,
          labelStyle: { fontSize: 10, fontWeight: 600, fill: color, opacity: dimmed ? 0.2 : 1 },
          style: {
            stroke: color,
            strokeWidth: onLineagePath ? 2.75 : 2,
            strokeOpacity: dimmed ? 0.14 : animated ? 0.95 : 0.55,
            transition: "stroke-opacity 180ms ease, stroke-width 180ms ease",
          },
          markerEnd: { type: MarkerType.ArrowClosed, color, width: 14, height: 14 },
        } satisfies RFEdge;
      }),
    );
  }, [viewNodes, viewEdges, nodesById, activeLineage, hasFocus, searchMatches, setRfNodes, setRfEdges]);

  return (
    <>
      <ReactFlow
        nodes={rfNodes}
        edges={rfEdges}
        onNodesChange={onNodesChange}
        onEdgesChange={onEdgesChange}
        onNodeClick={(_, node) => setSelected(node.data.node)}
        onNodeMouseEnter={(_, node) => setHoveredId(node.id)}
        onNodeMouseLeave={() => setHoveredId(null)}
        onPaneClick={() => setHoveredId(null)}
        nodeTypes={nodeTypes}
        fitView
        fitViewOptions={{ padding: 0.2 }}
        proOptions={{ hideAttribution: true }}
        onlyRenderVisibleElements
        minZoom={0.1}
        className="!bg-[#f0f2f7] dark:!bg-neutral-950"
      >
        <Background
          variant={BackgroundVariant.Dots}
          gap={16}
          size={1}
          className="text-neutral-400/50 dark:text-neutral-700/60"
        />
        <Controls
          showInteractive={false}
          className="!rounded-lg !border !shadow-sm [&>button]:!border-border [&>button]:!bg-card [&>button:hover]:!bg-accent [&_svg]:!fill-foreground"
        />
        <MiniMap
          pannable
          zoomable
          className="!bg-card !rounded-lg !border !shadow-sm"
          maskColor="rgb(148 163 184 / 0.18)"
          nodeColor={(node) => {
            const data = node.data as ExploreNodeData | undefined;
            const k = data?.node ? viewKind(data.node) : "intent";
            return typeMeta[k]?.hex ?? "#94a3b8";
          }}
          nodeStrokeWidth={0}
          nodeBorderRadius={4}
        />
        <Panel position="top-left">
          <div className="bg-card/95 flex max-w-[92vw] flex-col gap-2.5 rounded-lg border p-3 text-xs shadow-sm backdrop-blur sm:max-w-xl">
            {isEmpty && <span className="text-muted-foreground">{emptyHint}</span>}
            {/* Search & mode toolbar */}
            <div className="flex flex-wrap items-center gap-2">
              <div className="relative min-w-44 flex-1">
                <Search className="text-muted-foreground pointer-events-none absolute top-1/2 left-2 size-3.5 -translate-y-1/2" />
                <input
                  type="text"
                  value={searchQuery}
                  onChange={(e) => setSearchQuery(e.target.value)}
                  placeholder="Spotlight node, #id, endpoint, flag..."
                  className="border-input bg-background/80 focus:border-primary h-7 w-full rounded-md border pr-6 pl-7 text-xs outline-none transition-colors"
                />
                {searchQuery && (
                  <button
                    type="button"
                    onClick={() => setSearchQuery("")}
                    className="text-muted-foreground hover:text-foreground absolute top-1/2 right-1.5 -translate-y-1/2"
                    aria-label="Clear spotlight search"
                  >
                    <X className="size-3.5" />
                  </button>
                )}
              </div>
              {searchQuery.trim() && (
                <span className="text-muted-foreground font-mono text-[11px] tabular-nums">
                  {searchMatches.size} {searchMatches.size === 1 ? "match" : "matches"}
                </span>
              )}
              <button
                type="button"
                onClick={() => setChainsOnly((v) => !v)}
                className={cn(
                  "inline-flex h-7 items-center gap-1.5 rounded-md border px-2.5 text-[11px] font-medium transition-colors",
                  chainsOnly
                    ? "border-primary bg-primary/15 text-primary"
                    : "border-border bg-background/70 text-muted-foreground hover:text-foreground",
                )}
                title="Focus on goals, findings, active intents, and their causal lineage paths"
              >
                <Filter className="size-3" />
                Chains & Frontier
              </button>
              {(kindFilter !== null || chainsOnly || searchQuery.trim() !== "") && (
                <button
                  type="button"
                  onClick={() => {
                    setKindFilter(null);
                    setChainsOnly(false);
                    setSearchQuery("");
                  }}
                  className="text-muted-foreground hover:text-foreground text-[11px] underline"
                >
                  Reset
                </button>
              )}
            </div>

            {/* Interactive node-kind filter chips with live counts */}
            <div className="flex flex-wrap gap-1.5">
              {(["begin", "goal", "intent", "fact", "finding", "hint", "digest"] as ExploreKind[]).map((k) => {
                const m = typeMeta[k];
                const Icon = m.icon;
                const count = kindCounts[k] ?? 0;
                const active = kindFilter === k;
                return (
                  <button
                    type="button"
                    key={k}
                    onClick={() => setKindFilter((cur) => (cur === k ? null : k))}
                    className={cn(
                      "inline-flex items-center gap-1.5 rounded-md border px-2 py-0.5 text-[11px] transition-all",
                      active
                        ? "border-primary bg-primary/15 text-foreground font-semibold shadow-xs"
                        : count === 0
                          ? "border-transparent bg-muted/40 text-muted-foreground/50"
                          : "border-border/60 bg-background/60 text-foreground hover:border-primary/40 hover:bg-accent/40",
                    )}
                    title={`Filter lineage by ${m.label} (${count})`}
                  >
                    <span className={cn("flex size-3.5 items-center justify-center rounded", m.iconBg)}>
                      <Icon className="size-2.5 text-white" />
                    </span>
                    <span>{m.label}</span>
                    <span className="text-muted-foreground font-mono text-[10px] tabular-nums">{count}</span>
                  </button>
                );
              })}
            </div>

            {/* Edge legend + hover hint */}
            <div className="border-border/60 text-muted-foreground flex flex-wrap items-center justify-between gap-x-3 gap-y-1.5 border-t pt-2">
              <div className="flex flex-wrap gap-x-3 gap-y-1.5">
                {Object.entries(relLabel).map(([k, v]) => (
                  <span key={k} className="inline-flex items-center gap-1.5">
                    <span className="h-0.5 w-4 rounded-full" style={{ backgroundColor: relColor[k] }} />
                    {v}
                  </span>
                ))}
              </div>
              <span className="text-[10px] opacity-75">Hover any node to trace causal lineage</span>
            </div>
          </div>
        </Panel>
      </ReactFlow>
      <NodeDetailSheet
        node={selected}
        nodesById={nodesById}
        onSelect={setSelected}
        onOpenChange={(o) => !o && setSelected(null)}
      />
    </>
  );
}

// ExplorationGraph is the shared exploration / attack-path canvas - used by the task graph
// tab (full graph, polled) and the finding lineage view (origin→finding subgraph).
export function ExplorationGraph({
  nodes,
  edges,
  className,
  emptyHint,
}: {
  nodes: TaskNode[];
  edges: Edge[];
  className?: string;
  emptyHint?: string;
}) {
  return (
    <div className={cn("w-full overflow-hidden rounded-xl", className)}>
      <ReactFlowProvider>
        <ExplorationGraphInner nodes={nodes} edges={edges} emptyHint={emptyHint} />
      </ReactFlowProvider>
    </div>
  );
}
