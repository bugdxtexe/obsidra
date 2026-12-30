"use client";

import * as React from "react";

import Link from "next/link";

import {
  ArrowUpRightIcon,
  ChevronLeftIcon,
  ChevronRightIcon,
  FlaskConicalIcon,
  TrendingUpIcon,
  XIcon,
} from "lucide-react";

import { FindingDeepenDialog, type FindingFollowUpMode } from "@/components/finding-deepen-dialog";
import { FindingRetestPanel } from "@/components/finding-retest-panel";
import { StatusBadge } from "@/components/status-badge";
import { Alert, AlertDescription } from "@/components/ui/alert";
import { Button } from "@/components/ui/button";
import { Skeleton } from "@/components/ui/skeleton";
import { api } from "@/lib/api";
import type { Finding, FindingDeepenResponse, FindingsPage } from "@/lib/types";
import { cn } from "@/lib/utils";

const PAGE_SIZE = 20;

function findingLabel(finding: Finding) {
  return finding.name?.trim() || finding.vulnclass.trim() || "Uncategorized";
}

export function RetestsTab({ taskId }: { taskId: string }) {
  const [page, setPage] = React.useState(1);
  const [data, setData] = React.useState<FindingsPage | null>(null);
  const [selectedId, setSelectedId] = React.useState("");
  const [error, setError] = React.useState("");
  const [followUpMode, setFollowUpMode] = React.useState<FindingFollowUpMode | null>(null);
  const [followUpNote, setFollowUpNote] = React.useState<{
    findingKey: string;
    mode: FindingFollowUpMode;
    result: FindingDeepenResponse;
  } | null>(null);
  const [refreshVersion, setRefreshVersion] = React.useState(0);
  const refresh = React.useCallback(() => setRefreshVersion((version) => version + 1), []);

  // Only this task's own findings, including those without graph nodes.
  // Fetch history only for the selection, and wait for each poll to finish.
  React.useEffect(() => {
    let disposed = false;
    let timer: ReturnType<typeof setTimeout>;
    async function load() {
      try {
        const result = await api.findingsPage({ task: taskId, page, pageSize: PAGE_SIZE, sort: "time" });
        if (disposed) return;
        const lastPage = Math.max(1, Math.ceil(result.total / PAGE_SIZE));
        if (page > lastPage) {
          setPage(lastPage);
          return;
        }
        setData(result);
        setSelectedId((current) =>
          result.items.some((finding) => finding.id === current) ? current : (result.items[0]?.id ?? ""),
        );
        setError("");
      } catch (e) {
        if (!disposed) setError((e as Error).message);
      } finally {
        if (!disposed) timer = setTimeout(() => void load(), 3000);
      }
    }
    void refreshVersion; // Refresh triage immediately after a retest completes.
    void load();
    return () => {
      disposed = true;
      clearTimeout(timer);
    };
  }, [taskId, page, refreshVersion]);

  const loaded = data?.page === page;
  const findings = loaded ? data.items : [];
  const selected = findings.find((finding) => finding.id === selectedId);
  const selectedFindingId = selected?.finding_id || selected?.id || "";
  const canFollowUp = Boolean(selected?.finding_id);
  const singleFinding = findings.length === 1;

  function selectFinding(id: string) {
    setSelectedId(id);
    setFollowUpNote(null);
  }

  return (
    <div className="flex flex-col gap-4">
      {error ? (
        <Alert variant="destructive">
          <AlertDescription>
            Failed to load task findings: {error}
            <Button variant="outline" size="sm" onClick={refresh}>
              Retry
            </Button>
          </AlertDescription>
        </Alert>
      ) : null}
      <div
        className={
          singleFinding
            ? "flex min-w-0 flex-col gap-4"
            : "grid items-start gap-4 lg:grid-cols-[minmax(16rem,22rem)_minmax(0,1fr)]"
        }
      >
        {!singleFinding ? (
          <div className="min-w-0">
            <div className="mb-2 flex items-baseline justify-between gap-2">
              <h3 className="font-medium text-sm">Findings</h3>
              {data ? <span className="text-muted-foreground text-xs">{data.total}</span> : null}
            </div>
            <div className="flex max-h-[32rem] flex-col gap-0.5 overflow-y-auto">
              {!loaded && !error ? <Skeleton className="h-24 w-full" /> : null}
              {findings.map((finding) => (
                <button
                  key={finding.id}
                  type="button"
                  className={cn(
                    "w-full shrink-0 rounded-md px-2.5 py-2 text-left transition-colors",
                    finding.id === selectedId
                      ? "bg-muted text-foreground"
                      : "text-muted-foreground hover:bg-muted/50 hover:text-foreground",
                  )}
                  aria-label={`Select finding: ${findingLabel(finding)}`}
                  aria-pressed={finding.id === selectedId}
                  onClick={() => selectFinding(finding.id)}
                >
                  <span className="line-clamp-2 break-words font-medium text-sm">{findingLabel(finding)}</span>
                  <span className="mt-1.5 flex flex-wrap items-center gap-2">
                    <StatusBadge domain="severity" value={finding.severity} dot />
                    <StatusBadge domain="finding" value={finding.status} dot />
                  </span>
                </button>
              ))}
              {loaded && findings.length === 0 ? (
                <p className="text-muted-foreground text-sm">No findings to follow up on yet.</p>
              ) : null}
            </div>
            {data && data.total > PAGE_SIZE ? (
              <div className="mt-2 flex items-center justify-between gap-2">
                <Button
                  variant="outline"
                  size="icon-sm"
                  aria-label="Previous findings page"
                  disabled={page === 1}
                  onClick={() => setPage(page - 1)}
                >
                  <ChevronLeftIcon />
                </Button>
                <span className="text-muted-foreground text-xs">
                  Page {page} / {Math.ceil(data.total / PAGE_SIZE)}
                </span>
                <Button
                  variant="outline"
                  size="icon-sm"
                  aria-label="Next findings page"
                  disabled={page * PAGE_SIZE >= data.total}
                  onClick={() => setPage(page + 1)}
                >
                  <ChevronRightIcon />
                </Button>
              </div>
            ) : null}
          </div>
        ) : null}
        {selected ? (
          <div className="flex min-w-0 flex-col gap-4">
            <div className="flex flex-col gap-2">
              <div className="flex flex-wrap items-start justify-between gap-2">
                <h2 className="min-w-0 flex-1 break-words font-medium">{findingLabel(selected)}</h2>
                <div className="flex flex-wrap items-center gap-2">
                  <Button asChild variant="ghost" size="sm">
                    <Link href={`/function/findings/detail?id=${selectedFindingId}`}>
                      Finding details <ArrowUpRightIcon data-icon="inline-end" />
                    </Link>
                  </Button>
                </div>
              </div>
              <p className="line-clamp-3 break-words text-muted-foreground text-sm">{selected.summary}</p>
              {followUpNote?.findingKey === selected.id ? (
                <Alert>
                  <AlertDescription className="flex items-start justify-between gap-3">
                    <span>
                      {followUpNote.mode === "escalate" ? "Escalation" : "Deepen"} intent #
                      {followUpNote.result.intent_id} {followUpNote.result.queued ? "queued" : "created"} in task #
                      {followUpNote.result.task_id} as {followUpNote.result.state} — track it in the Sessions tab. The
                      finding itself is unchanged
                      {followUpNote.mode === "escalate" ? " until the triager confirms the escalation proposal" : ""}.
                    </span>
                    <Button
                      variant="ghost"
                      size="icon-sm"
                      className="shrink-0"
                      aria-label="Dismiss follow-up confirmation"
                      onClick={() => setFollowUpNote(null)}
                    >
                      <XIcon />
                    </Button>
                  </AlertDescription>
                </Alert>
              ) : null}
            </div>
            {followUpMode && selected.finding_id ? (
              <FindingDeepenDialog
                findingId={selected.finding_id}
                findingName={findingLabel(selected)}
                taskId={selected.task_id || taskId}
                mode={followUpMode}
                onClose={() => setFollowUpMode(null)}
                onCreated={(result, mode) => {
                  setFollowUpNote({ findingKey: selected.id, mode, result });
                  refresh();
                }}
              />
            ) : null}
            <FindingRetestPanel
              key={selected.id}
              findingId={selected.finding_id || selected.id}
              findingName={findingLabel(selected)}
              onCompleted={refresh}
              title="Follow up"
              description="Deepen, escalate, or retest this finding. Each action runs separately and preserves the original finding."
              actions={
                <>
                  <Button
                    variant="outline"
                    size="sm"
                    disabled={!canFollowUp}
                    title={
                      canFollowUp
                        ? "Create a priority-10 deepen intent for this finding"
                        : "Deepen needs a standalone finding record"
                    }
                    onClick={() => setFollowUpMode("deepen")}
                  >
                    <FlaskConicalIcon data-icon="inline-start" /> Deepen
                  </Button>
                  <Button
                    variant="outline"
                    size="sm"
                    disabled={!canFollowUp}
                    title={
                      canFollowUp
                        ? "Create a priority-10 escalation intent for this finding"
                        : "Escalate needs a standalone finding record"
                    }
                    onClick={() => setFollowUpMode("escalate")}
                  >
                    <TrendingUpIcon data-icon="inline-start" /> Escalate
                  </Button>
                </>
              }
            />
          </div>
        ) : null}
      </div>
    </div>
  );
}
