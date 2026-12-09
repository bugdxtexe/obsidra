"use client";

import * as React from "react";

import Link from "next/link";

import {
  ArrowUpRightIcon,
  ChevronLeftIcon,
  ChevronRightIcon,
  FlaskConicalIcon,
  ScanSearchIcon,
  TrendingUpIcon,
  XIcon,
} from "lucide-react";
import { toast } from "sonner";

import { FindingDeepenDialog, type FindingFollowUpMode } from "@/components/finding-deepen-dialog";
import { FindingRetestPanel } from "@/components/finding-retest-panel";
import { Markdown } from "@/components/markdown";
import { StatusBadge } from "@/components/status-badge";
import { Alert, AlertDescription } from "@/components/ui/alert";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardFooter, CardHeader, CardTitle } from "@/components/ui/card";
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogHeader,
  DialogTitle,
} from "@/components/ui/dialog";
import { Empty, EmptyDescription, EmptyHeader, EmptyTitle } from "@/components/ui/empty";
import { Separator } from "@/components/ui/separator";
import { Skeleton } from "@/components/ui/skeleton";
import { Spinner } from "@/components/ui/spinner";
import { api } from "@/lib/api";
import type { Finding, FindingDeepenResponse, FindingsPage, MissedReviewResponse } from "@/lib/types";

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
  const [review, setReview] = React.useState<MissedReviewResponse | null>(null);
  const [reviewOpen, setReviewOpen] = React.useState(false);
  const [reviewLoading, setReviewLoading] = React.useState(false);

  async function runMissedReview() {
    if (reviewLoading) return;
    setReviewLoading(true);
    try {
      const result = await api.missedReview(taskId);
      setReview(result);
      setReviewOpen(true);
      if (result.actions_created.length > 0) refresh();
    } catch (e) {
      toast.error(`Missed-opportunities review failed: ${(e as Error).message}`);
    } finally {
      setReviewLoading(false);
    }
  }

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
      <div className="flex justify-end">
        <Button variant="outline" size="sm" onClick={() => void runMissedReview()} disabled={reviewLoading}>
          {reviewLoading ? <Spinner data-icon="inline-start" /> : <ScanSearchIcon data-icon="inline-start" />}
          {reviewLoading ? "Reviewing hunt evidence…" : "Run missed-opportunities review"}
        </Button>
      </div>
      <div className="grid items-start gap-4 lg:grid-cols-[minmax(16rem,22rem)_minmax(0,1fr)]">
        <Card className="min-w-0">
          <CardHeader>
            <CardTitle>Select a finding{data ? ` · ${data.total}` : ""}</CardTitle>
            <CardDescription>Review retest history for this task findings, start a retest, or deepen / escalate one.</CardDescription>
          </CardHeader>
          <CardContent className="flex max-h-[32rem] flex-col overflow-y-auto">
            {!loaded && !error ? <Skeleton className="h-24 w-full" /> : null}
            {findings.map((finding, index) => (
              <React.Fragment key={finding.id}>
                {index > 0 ? <Separator className="my-1" /> : null}
                <Button
                  variant={finding.id === selectedId ? "secondary" : "ghost"}
                  className="h-auto w-full shrink-0 flex-col items-start gap-2 whitespace-normal py-3 text-left"
                  aria-label={`Select finding: ${findingLabel(finding)}`}
                  aria-pressed={finding.id === selectedId}
                  onClick={() => selectFinding(finding.id)}
                >
                  <span className="line-clamp-2 break-words">{findingLabel(finding)}</span>
                  <span className="flex flex-wrap items-center gap-2">
                    <StatusBadge domain="severity" value={finding.severity} dot />
                    <StatusBadge domain="finding" value={finding.status} dot />
                  </span>
                </Button>
              </React.Fragment>
            ))}
            {loaded && findings.length === 0 ? (
              <Empty>
                <EmptyHeader>
                  <EmptyTitle>No findings to follow up on</EmptyTitle>
                  <EmptyDescription>Once this task finds something, retest, deepen, or escalate it here.</EmptyDescription>
                </EmptyHeader>
              </Empty>
            ) : null}
          </CardContent>
          {data && data.total > PAGE_SIZE ? (
            <CardFooter className="justify-between gap-2">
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
            </CardFooter>
          ) : null}
        </Card>
        {selected ? (
          <div className="flex min-w-0 flex-col gap-4">
            <div className="flex flex-col gap-2">
              <div className="flex flex-wrap items-start justify-between gap-2">
                <h2 className="min-w-0 flex-1 break-words font-medium">{findingLabel(selected)}</h2>
                <div className="flex flex-wrap items-center gap-2">
                  <Button
                    variant="outline"
                    size="sm"
                    disabled={!canFollowUp}
                    title={canFollowUp ? "Create a priority-10 deepen intent for this finding" : "Deepen needs a standalone finding record"}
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
                      {followUpNote.mode === "escalate" ? "Escalation" : "Deepen"} intent #{followUpNote.result.intent_id}{" "}
                      {followUpNote.result.queued ? "queued" : "created"} in task #{followUpNote.result.task_id} as{" "}
                      {followUpNote.result.state} — track it in the Sessions tab. The finding itself is unchanged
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
            />
          </div>
        ) : null}
      </div>
      <Dialog open={reviewOpen} onOpenChange={setReviewOpen}>
        <DialogContent className="max-w-3xl">
          <DialogHeader>
            <DialogTitle>
              Missed-opportunities review{review ? ` — verdict: ${review.verdict}` : ""}
            </DialogTitle>
            <DialogDescription>
              Independent post-hunt review of this task’s evidence. Validated P1/P2 follow-ups were written back as
              hints for the planner.
            </DialogDescription>
          </DialogHeader>
          {review ? (
            <div className="flex max-h-[65vh] flex-col gap-4 overflow-y-auto pr-1">
              <Markdown text={review.report} />
              {review.actions_created.length > 0 ? (
                <div className="flex flex-col gap-1.5">
                  <span className="text-sm font-medium">Follow-ups created</span>
                  {review.actions_created.map((action) => (
                    <Alert key={action.hint_id ?? action.summary}>
                      <AlertDescription>
                        <span className="font-medium">{action.priority}</span> — {action.summary}
                        {action.hint_id ? <span className="text-muted-foreground"> (hint #{action.hint_id})</span> : null}
                      </AlertDescription>
                    </Alert>
                  ))}
                </div>
              ) : null}
              {review.actions_skipped.length > 0 ? (
                <div className="flex flex-col gap-1">
                  <span className="text-muted-foreground text-sm">Skipped by validation</span>
                  {review.actions_skipped.map((skipped) => (
                    <p key={skipped.summary} className="text-muted-foreground text-xs">
                      {skipped.summary} <span className="italic">({skipped.reason})</span>
                    </p>
                  ))}
                </div>
              ) : null}
            </div>
          ) : null}
        </DialogContent>
      </Dialog>
    </div>
  );
}
