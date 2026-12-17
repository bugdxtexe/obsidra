"use client";

import * as React from "react";

import { ChevronDownIcon } from "lucide-react";

import { Button } from "@/components/ui/button";
import {
  asRecord,
  type BountyRowChange,
  firstSeenHeadline,
  formatAbsolute,
  formatClock,
  formatCount,
  type ParsedScopeBaseline,
  type ParsedScopeChange,
  type ParsedTextDiff,
  parseBountyChanged,
  parseScopeBaselined,
  parseScopeChanged,
  parseTextDiff,
  scopeBaselineHeadline,
  scopeKey,
  withUniqueKeys,
} from "@/lib/program-detail";
import type { ProgramEvent, ProgramScopeFieldChange, ProgramScopeLike } from "@/lib/types";
import { cn } from "@/lib/utils";

import { BountyDiffTable } from "./bounty-diff-table";
import { AssetTypeChip, BountyMark, CHANGE_TEXT, ChangePill, type ChangeTone, SeverityChip } from "./scope-chips";

const EVENT_KIND_META: Record<string, { label: string; tone: string }> = {
  first_seen: {
    label: "first seen",
    tone: "border-cyan-400/45 bg-cyan-500/12 text-cyan-800 shadow-[0_0_10px_-2px_rgb(34_211_238/0.45)] dark:text-cyan-300",
  },
  scope_baselined: {
    label: "baseline",
    tone: "border-slate-500/25 bg-slate-500/10 text-slate-700 dark:text-slate-300",
  },
  launched: {
    label: "launched",
    tone: "border-emerald-400/45 bg-emerald-500/12 text-emerald-700 shadow-[0_0_10px_-2px_rgb(0_255_163/0.45)] dark:text-emerald-300",
  },
  paused: {
    label: "paused",
    tone: "border-amber-400/45 bg-amber-500/12 text-amber-800 shadow-[0_0_10px_-2px_rgb(255_154_61/0.5)] dark:text-amber-300",
  },
  reopened: {
    label: "reopened",
    tone: "border-cyan-400/45 bg-cyan-500/12 text-cyan-800 shadow-[0_0_10px_-2px_rgb(34_211_238/0.45)] dark:text-cyan-300",
  },
  scope_changed: { label: "scope", tone: "border-[var(--signal-line)] bg-[var(--signal-soft)] text-[var(--signal)]" },
  policy_changed: {
    label: "policy",
    tone: "border-violet-400/45 bg-violet-500/12 text-violet-700 shadow-[0_0_10px_-2px_rgb(168_85_247/0.5)] dark:text-violet-300",
  },
  bounty_changed: {
    label: "bounty",
    tone: "border-emerald-400/45 bg-emerald-500/12 text-emerald-700 shadow-[0_0_10px_-2px_rgb(0_255_163/0.45)] dark:text-emerald-300",
  },
  invited: { label: "invited", tone: "border-slate-500/25 bg-slate-500/10 text-slate-700 dark:text-slate-300" },
};

function EventKindBadge({ kind }: { kind: string }) {
  const meta = EVENT_KIND_META[kind];
  return (
    <span
      className={cn(
        "inline-flex shrink-0 items-center rounded-md border px-1.5 py-0.5 font-mono text-[10px] uppercase tracking-[0.08em]",
        meta?.tone ?? "border-border bg-muted/40 text-muted-foreground",
      )}
    >
      {meta?.label ?? kind}
    </span>
  );
}

function ScalarChips({ payload }: { payload: Record<string, unknown> }) {
  const entries = Object.entries(payload).filter(
    ([, value]) => typeof value === "string" || typeof value === "number" || typeof value === "boolean",
  );
  if (entries.length === 0) return null;
  return (
    <dl className="flex flex-wrap gap-1.5">
      {entries.map(([key, value]) => (
        <div
          key={key}
          className="inline-flex items-baseline gap-1.5 rounded-md border border-border bg-background/40 px-1.5 py-0.5"
        >
          <dt className="font-mono text-[10px] text-muted-foreground uppercase tracking-[0.08em]">{key}</dt>
          <dd className="font-mono text-[10px] text-foreground/85">{String(value)}</dd>
        </div>
      ))}
    </dl>
  );
}

function TextDiffView({ diff }: { diff: ParsedTextDiff }) {
  // Keys come from the running character offset so repeated runs of the same word stay stable.
  const keyed: { key: string; segment: ParsedTextDiff["segments"][number] }[] = [];
  let offset = 0;
  for (const segment of diff.segments) {
    keyed.push({ key: `${segment.op}-${offset}`, segment });
    offset += segment.text.length;
  }
  return (
    <div className="space-y-1.5">
      <p className="font-mono text-[10px] text-muted-foreground">
        +{diff.added} words added, -{diff.removed} words removed
      </p>
      <p className="max-h-72 overflow-y-auto whitespace-pre-wrap break-words text-xs leading-relaxed">
        {keyed.map(({ key, segment }) => (
          <span
            key={key}
            className={cn(
              segment.op === "insert" && "bg-emerald-500/15 text-emerald-700 dark:text-emerald-300",
              segment.op === "delete" &&
                "bg-rose-500/15 text-rose-700 line-through decoration-rose-400/70 dark:text-rose-300",
            )}
          >
            {segment.text}
          </span>
        ))}
      </p>
    </div>
  );
}

const LIST_CAP = 20;

type ScopeGroupKey = "added" | "readded" | "removed" | "edited";

const SCOPE_GROUPS: { key: ScopeGroupKey; title: string; tone: ChangeTone }[] = [
  { key: "added", title: "Added", tone: "added" },
  { key: "readded", title: "Re-added", tone: "readded" },
  { key: "removed", title: "Removed", tone: "removed" },
  { key: "edited", title: "Edited", tone: "edited" },
];

function ScopeLikeItem({ entry, removed }: { entry: ProgramScopeLike; removed: boolean }) {
  return (
    <li className="flex min-w-0 flex-wrap items-center gap-x-2 gap-y-1 py-1">
      <AssetTypeChip type={entry.asset_type} />
      <span
        className={cn("min-w-0 flex-1 truncate font-mono text-[11px]", removed && "text-muted-foreground line-through")}
        title={entry.identifier}
      >
        {entry.identifier}
      </span>
      <SeverityChip severity={entry.max_severity} />
      {entry.eligible_for_bounty && <BountyMark />}
    </li>
  );
}

function FieldChangeItem({ change }: { change: ProgramScopeFieldChange }) {
  return (
    <li className="font-mono text-[10px] leading-relaxed">
      <span className="text-muted-foreground">{change.field}: </span>
      {change.from ? (
        <del className="text-rose-700 decoration-rose-500/60 dark:text-rose-400">{change.from}</del>
      ) : (
        <span className="text-muted-foreground">(none)</span>
      )}
      <span className="text-muted-foreground"> to </span>
      {change.to ? (
        <ins className="text-emerald-700 no-underline dark:text-emerald-400">{change.to}</ins>
      ) : (
        <span className="text-muted-foreground">(none)</span>
      )}
    </li>
  );
}

function ScopeGroup({
  title,
  tone,
  count,
  listed,
  children,
  hiddenCount,
  expanded,
  onToggle,
}: {
  title: string;
  tone: ChangeTone;
  count: number;
  listed: number;
  children: React.ReactNode;
  hiddenCount: number;
  expanded: boolean;
  onToggle: () => void;
}) {
  return (
    <section>
      <h3 className={cn("font-mono text-[10px] uppercase tracking-[0.1em]", CHANGE_TEXT[tone])}>
        {title} ({formatCount(count)})
      </h3>
      <ul className="mt-1 divide-y divide-border/60">{children}</ul>
      {hiddenCount > 0 && (
        <Button type="button" variant="ghost" size="xs" className="mt-1 -ml-2 text-muted-foreground" onClick={onToggle}>
          {expanded ? `Show first ${LIST_CAP}` : `Show all ${formatCount(listed)}`}
        </Button>
      )}
      {count > listed && (
        <p className="mt-1 text-[11px] text-muted-foreground">
          {formatCount(count - listed)} more {count - listed === 1 ? "asset is" : "assets are"} not listed in this
          event.
        </p>
      )}
    </section>
  );
}

function ScopeChangeDetails({ change }: { change: ParsedScopeChange }) {
  const [expandedGroups, setExpandedGroups] = React.useState<ReadonlySet<ScopeGroupKey>>(new Set());

  function toggle(key: ScopeGroupKey) {
    setExpandedGroups((current) => {
      const next = new Set(current);
      if (next.has(key)) next.delete(key);
      else next.add(key);
      return next;
    });
  }

  return (
    <div className="space-y-3">
      {SCOPE_GROUPS.map(({ key, title, tone }) => {
        const count = change.counts[key];
        if (count === 0) return null;
        const expanded = expandedGroups.has(key);
        if (key === "edited") {
          const keyed = withUniqueKeys(change.edited, (edit) => edit.key);
          const shown = expanded ? keyed : keyed.slice(0, LIST_CAP);
          return (
            <ScopeGroup
              key={key}
              title={title}
              tone={tone}
              count={count}
              listed={keyed.length}
              hiddenCount={keyed.length - LIST_CAP}
              expanded={expanded}
              onToggle={() => toggle(key)}
            >
              {shown.map(({ key: itemKey, item: edit }) => (
                <li key={itemKey} className="py-1">
                  <div className="flex min-w-0 flex-wrap items-center gap-x-2 gap-y-1">
                    {edit.item && <AssetTypeChip type={edit.item.asset_type} />}
                    <span className="min-w-0 flex-1 truncate font-mono text-[11px]" title={edit.item?.identifier}>
                      {edit.item?.identifier ?? "Asset"}
                    </span>
                    <SeverityChip severity={edit.item?.max_severity} />
                    {edit.item?.eligible_for_bounty && <BountyMark />}
                  </div>
                  {edit.fields.length > 0 && (
                    <ul className="mt-0.5 space-y-0.5 pl-1">
                      {withUniqueKeys(edit.fields, (field) => field.field).map(({ key: fieldKey, item: field }) => (
                        <FieldChangeItem key={fieldKey} change={field} />
                      ))}
                    </ul>
                  )}
                </li>
              ))}
            </ScopeGroup>
          );
        }
        const entries = change[key];
        const keyed = withUniqueKeys(entries, (entry) => scopeKey(entry.asset_type, entry.identifier));
        const shown = expanded ? keyed : keyed.slice(0, LIST_CAP);
        return (
          <ScopeGroup
            key={key}
            title={title}
            tone={tone}
            count={count}
            listed={keyed.length}
            hiddenCount={keyed.length - LIST_CAP}
            expanded={expanded}
            onToggle={() => toggle(key)}
          >
            {shown.map(({ key: itemKey, item }) => (
              <ScopeLikeItem key={itemKey} entry={item} removed={key === "removed"} />
            ))}
          </ScopeGroup>
        );
      })}
    </div>
  );
}

function ScopeCountChips({ counts }: { counts: ParsedScopeChange["counts"] }) {
  const parts: { tone: ChangeTone; text: string }[] = [];
  if (counts.added > 0) parts.push({ tone: "added", text: `+${formatCount(counts.added)} added` });
  if (counts.readded > 0) parts.push({ tone: "readded", text: `${formatCount(counts.readded)} re-added` });
  if (counts.removed > 0) parts.push({ tone: "removed", text: `-${formatCount(counts.removed)} removed` });
  if (counts.edited > 0) parts.push({ tone: "edited", text: `${formatCount(counts.edited)} edited` });
  if (parts.length === 0) return null;
  return (
    <div className="mt-1.5 flex flex-wrap gap-1.5">
      {parts.map((part) => (
        <ChangePill key={part.tone} tone={part.tone}>
          {part.text}
        </ChangePill>
      ))}
    </div>
  );
}

function BaselineTypeChips({ baseline }: { baseline: ParsedScopeBaseline }) {
  if (baseline.byType.length === 0) return null;
  return (
    <ul className="mt-1.5 flex flex-wrap gap-1.5" aria-label="Baseline assets by type">
      {baseline.byType.map(({ type, count }) => (
        <li
          key={type}
          className="inline-flex items-baseline gap-1.5 rounded-md border border-border bg-background/40 px-1.5 py-0.5"
        >
          <span className="font-mono text-[10px] text-muted-foreground uppercase tracking-[0.06em]">{type}</span>{" "}
          <span className="font-mono text-[10px] text-foreground/85 tabular-nums">{formatCount(count)}</span>
        </li>
      ))}
    </ul>
  );
}

type EventDetail =
  | { type: "scope"; change: ParsedScopeChange }
  | { type: "bounty"; rows: BountyRowChange[] }
  | { type: "text"; diff: ParsedTextDiff }
  | { type: "baseline"; baseline: ParsedScopeBaseline }
  | { type: "scalars"; payload: Record<string, unknown> }
  | { type: "none" };

function readDetail(event: ProgramEvent, payload: Record<string, unknown> | null): EventDetail {
  if (!payload) return { type: "none" };
  switch (event.kind) {
    case "scope_changed":
      return { type: "scope", change: parseScopeChanged(payload) };
    case "scope_baselined": {
      const baseline = parseScopeBaselined(payload);
      return baseline ? { type: "baseline", baseline } : { type: "none" };
    }
    case "bounty_changed": {
      const { rows } = parseBountyChanged(payload);
      if (rows && rows.length > 0) return { type: "bounty", rows };
      const diff = parseTextDiff(payload);
      return diff ? { type: "text", diff } : { type: "none" };
    }
    case "policy_changed": {
      const diff = parseTextDiff(payload);
      return diff ? { type: "text", diff } : { type: "none" };
    }
    case "first_seen":
      return { type: "none" };
    default:
      return Object.keys(payload).length > 0 ? { type: "scalars", payload } : { type: "none" };
  }
}

function headlineOf(event: ProgramEvent, payload: Record<string, unknown> | null, detail: EventDetail): string {
  if (event.kind === "first_seen") return firstSeenHeadline(event, payload);
  if (detail.type === "baseline") {
    return scopeBaselineHeadline(detail.baseline.total, detail.baseline.bountyEligible);
  }
  return event.summary;
}

function hasExpandable(detail: EventDetail): boolean {
  if (detail.type === "scope") {
    const { counts } = detail.change;
    return counts.added + counts.readded + counts.removed + counts.edited > 0;
  }
  return detail.type === "bounty" || detail.type === "text" || detail.type === "scalars";
}

export const HistoryEventRow = React.memo(function HistoryEventRow({ event }: { event: ProgramEvent }) {
  const panelId = React.useId();
  const payload = React.useMemo(() => (event.payload ? asRecord(event.payload) : null), [event.payload]);
  const detail = React.useMemo(() => readDetail(event, payload), [event, payload]);
  // A bounty change is the table, so it opens by default; the other details stay behind the toggle.
  const [open, setOpen] = React.useState(detail.type === "bounty");
  const baseline = event.baseline === true || payload?.baseline === true || event.kind === "scope_baselined";
  const expandable = hasExpandable(detail);

  return (
    <li className="relative border-border border-l pb-4 pl-4 last:pb-0">
      <span
        className={cn(
          "absolute top-1.5 -left-[3px] size-1.5 rounded-full",
          baseline ? "border border-muted-foreground bg-background" : "bg-muted-foreground",
        )}
        aria-hidden="true"
      />
      <div className="flex flex-wrap items-center gap-x-2 gap-y-1">
        <time
          dateTime={event.occurred_at}
          title={formatAbsolute(event.occurred_at)}
          className="font-mono text-[10px] text-muted-foreground tabular-nums"
        >
          {formatClock(event.occurred_at)}
        </time>
        <EventKindBadge kind={event.kind} />
        {baseline && (
          <span className="rounded-md border border-dashed px-1.5 py-0.5 font-mono text-[10px] text-muted-foreground">
            tracking baseline
          </span>
        )}
      </div>
      <p className={cn("mt-1 text-sm leading-snug", baseline && "text-muted-foreground")}>
        {headlineOf(event, payload, detail)}
      </p>
      {detail.type === "scope" && <ScopeCountChips counts={detail.change.counts} />}
      {detail.type === "baseline" && <BaselineTypeChips baseline={detail.baseline} />}
      {expandable && (
        <Button
          type="button"
          variant="ghost"
          size="xs"
          className="mt-1 -ml-2 text-muted-foreground"
          aria-expanded={open}
          aria-controls={panelId}
          onClick={() => setOpen((current) => !current)}
        >
          <ChevronDownIcon className={cn("transition-transform", open && "rotate-180")} aria-hidden="true" />
          {open ? "Hide details" : "Details"}
        </Button>
      )}
      {expandable && open && (
        <div id={panelId} className="mt-1.5 rounded-lg border bg-muted/20 p-3">
          {detail.type === "scope" && <ScopeChangeDetails change={detail.change} />}
          {detail.type === "bounty" && <BountyDiffTable rows={detail.rows} />}
          {detail.type === "text" && <TextDiffView diff={detail.diff} />}
          {detail.type === "scalars" && <ScalarChips payload={detail.payload} />}
        </div>
      )}
    </li>
  );
});
