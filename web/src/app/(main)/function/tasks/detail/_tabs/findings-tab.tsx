"use client";

import * as React from "react";

import Link from "next/link";

import { ArrowDownIcon, ArrowUpIcon, ArrowUpRightIcon, ChevronRightIcon } from "lucide-react";
import { toast } from "sonner";

import { ContentValue } from "@/components/content/content-value";
import { EvidenceViewer } from "@/components/evidence/evidence-viewer";
import { StatusBadge } from "@/components/status-badge";
import { Badge } from "@/components/ui/badge";
import { Card, CardContent } from "@/components/ui/card";
import { Select, SelectContent, SelectGroup, SelectItem, SelectTrigger } from "@/components/ui/select";
import { usePolling } from "@/hooks/use-polling";
import { api } from "@/lib/api";
import { useStoredSortPreference } from "@/lib/sort-preference";
import { statusMeta } from "@/lib/status";
import type { Finding, FindingStatus } from "@/lib/types";
import { cn } from "@/lib/utils";

type FindingSortField = "time";

const FINDING_SORT_FIELDS: readonly FindingSortField[] = ["time"];
const FINDING_SORT_PREFERENCE_KEY = "obsidra_task_findings_sort";

function findingLabel(finding: Finding): string {
  if (finding.name?.trim()) return finding.name;
  if (finding.vulnclass?.trim()) return finding.vulnclass;
  return "Uncategorized";
}

const FINDING_STATUSES: FindingStatus[] = [
  "pending",
  "in_progress",
  "confirmed",
  "resolved",
  "fixed",
  "false_positive",
  "ignored",
  "duplicate",
  "risk_accepted",
  "quarantined",
];

// triageExplain renders the triager verdict for a non-confirmed state in ONE line, with
// the full rationale behind an explicit toggle. It used to print acceptance_reason (a
// multi-paragraph internal reasoning plus the appended "Missing evidence" list) verbatim
// at 11px inside the always-visible row, which buried the finding list under what looked
// like a wall of raw log output.
function TriageExplain({ f }: { f: Finding }) {
  const [open, setOpen] = React.useState(false);
  if (
    f.status !== "duplicate" &&
    f.status !== "needs_evidence" &&
    f.status !== "needs_review" &&
    f.status !== "quarantined"
  ) {
    return null;
  }
  const reason = (f.acceptance_reason ?? "").trim();
  // The triage tool appends missing-evidence items to the reason as a bullet list; split
  // them out so they read as a checklist instead of inline prose.
  const MARKER = "Missing evidence:";
  const markerAt = reason.indexOf(MARKER);
  const headline = (markerAt >= 0 ? reason.slice(0, markerAt) : reason).trim();
  // Structured verdict data first (missing_evidence column); the legacy shape glued the
  // checklist onto the reason prose, so fall back to parsing only for old rows.
  const missing =
    f.missing_evidence && f.missing_evidence.length > 0
      ? f.missing_evidence
      : (markerAt >= 0 ? reason.slice(markerAt + MARKER.length) : "")
          .split("\n")
          .map((line) => line.replace(/^[-\s]+/, "").trim())
          .filter(Boolean);
  const summary =
    headline
      .split("\n")
      .find((line) => line.trim() !== "")
      ?.trim() ?? "";
  const duplicate = f.status === "duplicate";
  const label =
    f.status === "duplicate"
      ? "Duplicate"
      : f.status === "needs_evidence"
        ? "Needs evidence"
        : f.status === "quarantined"
          ? "Quarantined"
          : "Needs review";
  const target = duplicate && f.duplicate_of ? ` of #${f.duplicate_of}` : "";
  const detailID = `finding-triage-detail-${f.id}`;
  return (
    <div
      className={cn(
        "mt-1 rounded border border-dashed px-2 py-1 text-[11px]",
        duplicate
          ? "border-muted-foreground/30 bg-muted/20 text-muted-foreground"
          : "border-amber-500/40 bg-amber-500/5 text-amber-900 dark:text-amber-200",
      )}
    >
      <div className="flex min-w-0 items-baseline gap-2">
        <span className="shrink-0 font-medium text-foreground">
          {label}
          {target}
          {duplicate && f.duplicate_of_name ? ` — ${f.duplicate_of_name}` : ""}
        </span>
        {summary ? (
          <span className="min-w-0 truncate" title={summary}>
            {summary}
          </span>
        ) : null}
        {reason || f.verification_note ? (
          <button
            type="button"
            onClick={() => setOpen((v) => !v)}
            aria-expanded={open}
            aria-controls={detailID}
            className="ml-auto shrink-0 font-medium underline underline-offset-2 hover:opacity-80"
          >
            {open ? "Hide" : "Details"}
          </button>
        ) : null}
      </div>
      {open && (
        <div id={detailID} className="mt-1 space-y-1 border-t border-current/10 pt-1">
          {headline ? <div className="whitespace-pre-wrap break-words">{headline}</div> : null}
          {missing.length > 0 ? (
            <ul className="list-disc space-y-0.5 pl-4">
              {missing.map((item, i) => (
                <li key={i} className="break-words">
                  {item}
                </li>
              ))}
            </ul>
          ) : null}
          {f.verification_note ? <div className="opacity-80">Verification: {f.verification_note}</div> : null}
        </div>
      )}
    </div>
  );
}

function Row({
  f,
  contextTaskId,
  onStatus,
}: {
  f: Finding;
  contextTaskId: string;
  onStatus: (f: Finding, next: FindingStatus) => void;
}) {
  const [open, setOpen] = React.useState(false);
  return (
    <div className="border-b last:border-b-0">
      <div className="flex w-full flex-wrap items-center gap-x-3 gap-y-2 px-4 py-3 text-sm hover:bg-accent/40">
        <button
          type="button"
          onClick={() => setOpen((o) => !o)}
          aria-expanded={open}
          aria-controls={`finding-details-${f.id}`}
          className="flex w-full min-w-0 items-center gap-3 text-left sm:w-auto sm:flex-1"
        >
          <ChevronRightIcon
            className={cn("size-4 shrink-0 text-muted-foreground transition-transform", open && "rotate-90")}
          />
          <StatusBadge domain="severity" value={f.severity} dot />
          <div className="flex min-w-0 flex-1 flex-col gap-1">
            <div className="flex min-w-0 items-start gap-2">
              {/* Two lines, like the global findings table and the retests tab: a one-line
                  truncate cut every finding title at the same prefix ("Unauthenticated…",
                  "SQLi at POST…"), which made distinct findings indistinguishable in the
                  list. The full title stays available on hover. */}
              <span className="line-clamp-2 min-w-0 break-words font-medium leading-snug" title={findingLabel(f)}>
                {findingLabel(f)}
              </span>
              {f.inherited && f.source_task_id && (
                <Badge variant="outline" className="shrink-0">
                  Source #{f.source_task_id} · read-only
                </Badge>
              )}
            </div>
            <span
              className="line-clamp-2 min-w-0 break-words text-xs text-muted-foreground leading-relaxed"
              title={f.summary}
            >
              {f.summary}
            </span>
            <TriageExplain f={f} />
            {/* Evidence/asset context lives BELOW the title, not beside it: on the right it
                squeezed the title into an ellipsis on every long headline, which is exactly
                what made the list unreadable. */}
            <div className="flex flex-wrap items-center gap-1.5">
              {(f.traffic_count ?? 0) > 0 && (
                <Badge variant="outline" className="shrink-0">
                  Traffic evidence: {f.traffic_count}
                </Badge>
              )}
              {f.assets?.slice(0, 3).map((a) => (
                <code
                  key={a.id}
                  className="max-w-[14rem] truncate rounded bg-muted px-1.5 py-0.5 font-mono text-[11px] text-muted-foreground"
                  title={`${a.type} · ${a.label}`}
                >
                  {a.label}
                </code>
              ))}
              {(f.assets?.length ?? 0) > 3 && (
                <span className="text-[11px] text-muted-foreground">+{(f.assets?.length ?? 0) - 3}</span>
              )}
            </div>
          </div>
        </button>
        <div className="ml-auto flex shrink-0 items-center gap-2">
          {f.finding_id && !f.inherited ? (
            <Select value={f.status} onValueChange={(v) => onStatus(f, v as FindingStatus)}>
              <SelectTrigger
                size="sm"
                aria-label={`Change status, currently ${statusMeta("finding", f.status).label}`}
                className="h-7 w-28 shrink-0 border-none px-1 shadow-none focus-visible:ring-0"
              >
                <StatusBadge domain="finding" value={f.status} dot />
              </SelectTrigger>
              <SelectContent position="popper" align="end">
                <SelectGroup>
                  {FINDING_STATUSES.map((st) => (
                    <SelectItem key={st} value={st}>
                      {statusMeta("finding", st).label}
                    </SelectItem>
                  ))}
                </SelectGroup>
              </SelectContent>
            </Select>
          ) : (
            <StatusBadge domain="finding" value={f.status} dot />
          )}
          <span className="hidden shrink-0 text-xs text-muted-foreground md:block">
            {new Date(f.ts).toLocaleString("en-US")}
          </span>
          {f.finding_id && (
            <Link
              href={
                f.inherited
                  ? `/function/findings/detail?id=${f.finding_id}&context_task=${contextTaskId}`
                  : `/function/findings/detail?id=${f.finding_id}`
              }
              className="text-muted-foreground hover:text-primary inline-flex shrink-0 items-center gap-0.5 text-xs"
              title="View finding details"
            >
              Details
              <ArrowUpRightIcon className="size-3" />
            </Link>
          )}
        </div>
      </div>
      {open && (
        <div id={`finding-details-${f.id}`} className="bg-muted/30 px-4 pb-4 pl-11">
          {f.evidence ? (
            <ContentValue
              text={f.evidence}
              label="Finding evidence"
              vulnclass={f.vulnclass}
              assets={f.assets}
              compact
            />
          ) : (
            <p className="text-sm text-muted-foreground">No evidence captured for this finding.</p>
          )}
        </div>
      )}
    </div>
  );
}

export function FindingsTab({ taskId }: { taskId: string }) {
  const [findings, setFindings] = React.useState<Finding[]>([]);
  // Duplicates are hidden by default: the canonical finding is the report, the
  // duplicate rows are audit trail. The toggle reveals them with their reason.
  const [showDuplicates, setShowDuplicates] = React.useState(false);
  // Without this, the empty state flashes before the first response and reads as "no findings".
  const [loaded, setLoaded] = React.useState(false);
  const [sortPreference, setSortPreference] = useStoredSortPreference(
    FINDING_SORT_PREFERENCE_KEY,
    FINDING_SORT_FIELDS,
    "time",
    "desc",
  );

  const load = React.useCallback(() => {
    api
      .findings(taskId)
      .then((fs) => {
        setFindings(fs);
      })
      .catch(() => {
        // Keep the last successful snapshot during transient refresh failures.
      })
      .finally(() => {
        setLoaded(true);
      });
  }, [taskId]);

  React.useEffect(() => {
    load();
  }, [load]);

  usePolling(
    async (signal) => {
      if (signal.aborted) return;
      load();
    },
    { intervalMs: 3000, immediate: false },
  );

  const onStatus = React.useCallback(async (f: Finding, next: FindingStatus) => {
    if (f.inherited || !f.finding_id || next === f.status) return;
    const prev = f.status;
    setFindings((cur) => cur.map((x) => (x.id === f.id ? { ...x, status: next } : x)));
    try {
      await api.setFindingStatus(f.finding_id, next);
      toast.success(`Marked as "${statusMeta("finding", next).label}"`);
    } catch (e) {
      setFindings((cur) => cur.map((x) => (x.id === f.id ? { ...x, status: prev } : x)));
      toast.error("Update failed: " + (e as Error).message);
    }
  }, []);

  const allItems = findings
    .filter((f) => f.task_id === taskId || f.inherited)
    .sort((a, b) => {
      const compared = Date.parse(a.ts) - Date.parse(b.ts);
      if (compared !== 0) return sortPreference.direction === "asc" ? compared : -compared;
      return b.id.localeCompare(a.id, undefined, { numeric: true });
    });
  const duplicateCount = allItems.filter((f) => f.status === "duplicate").length;
  const items = showDuplicates ? allItems : allItems.filter((f) => f.status !== "duplicate");

  return (
    <Card className="overflow-hidden py-0">
      <CardContent className="px-0">
        <div className="flex items-center border-b px-4 py-2 text-xs text-muted-foreground">
          <span className="min-w-0 flex-1">
            Findings
            {duplicateCount > 0 && (
              <button
                type="button"
                onClick={() => setShowDuplicates((v) => !v)}
                className="ml-2 rounded border border-border px-1.5 py-0.5 text-[11px] hover:bg-accent"
              >
                {showDuplicates ? "Hide" : "Show"} {duplicateCount} duplicate{duplicateCount === 1 ? "" : "s"}
              </button>
            )}
          </span>
          <button
            type="button"
            className="inline-flex items-center gap-1 outline-none focus-visible:underline"
            aria-label={`Found at: ${sortPreference.direction === "asc" ? "ascending" : "descending"}, click to reverse`}
            onClick={() =>
              setSortPreference((current) => ({
                field: "time",
                direction: current.direction === "asc" ? "desc" : "asc",
              }))
            }
          >
            <span>Found at</span>
            {sortPreference.direction === "asc" ? (
              <ArrowUpIcon className="size-3.5" />
            ) : (
              <ArrowDownIcon className="size-3.5" />
            )}
          </button>
        </div>
        {!loaded && (
          <p className="px-4 py-8 text-center text-sm text-muted-foreground" role="status">
            Loading findings for this task…
          </p>
        )}
        {loaded && items.map((f) => <Row key={f.id} f={f} contextTaskId={taskId} onStatus={onStatus} />)}
        {loaded && items.length === 0 && duplicateCount > 0 && (
          <p className="px-4 py-6 text-center text-sm text-muted-foreground">
            Every finding here is a duplicate of a canonical one. Use the toggle above to inspect them.
          </p>
        )}
        {loaded && items.length === 0 && duplicateCount === 0 && (
          <div className="px-4 py-8 text-center">
            <p className="text-sm font-medium">No confirmed findings yet</p>
            <p className="mx-auto mt-1 max-w-md text-xs text-muted-foreground leading-relaxed">
              A finding appears here when a worker reproduces an issue and files it; findings from directly linked tasks
              show a Source badge. Check the Sessions tab for the current run, or Retests for earlier findings.
            </p>
          </div>
        )}
      </CardContent>
    </Card>
  );
}
