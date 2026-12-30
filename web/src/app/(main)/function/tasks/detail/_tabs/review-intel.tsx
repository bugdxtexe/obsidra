"use client";

import * as React from "react";

import { BugIcon, CheckCircle2Icon, ListChecksIcon, ShieldAlertIcon } from "lucide-react";

import { StatusBadge } from "@/components/status-badge";
import { Badge } from "@/components/ui/badge";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { api } from "@/lib/api";
import type { TaskIntel, TaskReview } from "@/lib/types";

function IntelStat({ label, value }: { label: string; value: React.ReactNode }) {
  return (
    <div className="rounded-md border px-3 py-2">
      <div className="text-xs text-muted-foreground">{label}</div>
      <div className="text-lg font-semibold tabular-nums">{value}</div>
    </div>
  );
}

// Task intelligence and the settlement review sit together: the review is only
// recorded once the task settles, the rollup is always current.
export function ReviewIntelSection({ taskId }: { taskId: string }) {
  const [intel, setIntel] = React.useState<TaskIntel | null>(null);
  const [review, setReview] = React.useState<TaskReview | null>(null);

  React.useEffect(() => {
    let cancelled = false;
    void api
      .taskIntel(taskId)
      .then((value) => {
        if (!cancelled) setIntel(value);
      })
      .catch(() => {
        /* the rollup is informative; a failure must not break the tab */
      });
    void api
      .taskReview(taskId)
      .then((value) => {
        if (!cancelled) setReview(value);
      })
      .catch(() => {
        /* 404 = not settled yet */
      });
    return () => {
      cancelled = true;
    };
  }, [taskId]);

  const classes = intel ? Object.entries(intel.findings_by_class).sort((a, b) => b[1] - a[1]) : [];

  return (
    <div className="grid grid-cols-1 gap-4 sm:grid-cols-2">
      <Card>
        <CardHeader>
          <CardTitle className="flex items-center gap-2 text-base">
            <BugIcon className="size-4 text-primary" /> Task intelligence
          </CardTitle>
          <CardDescription>
            {intel
              ? `Graph and findings at a glance, ${intel.finding_cases} distinct issue${intel.finding_cases === 1 ? "" : "s"}.`
              : "Loading the task rollup."}
          </CardDescription>
        </CardHeader>
        <CardContent className="flex flex-col gap-3">
          {intel && (
            <>
              <div className="grid grid-cols-2 gap-2">
                {/* Once the task settled, the Settlement review card shows findings,
                    goals and facts; the rollup only adds the distinct-issue count. */}
                {!review && (
                  <>
                    <IntelStat label="Qualifying findings" value={intel.qualifying_findings} />
                    <IntelStat label="Goals" value={`${intel.met_goals}/${intel.met_goals + intel.open_goals}`} />
                    <IntelStat label="Confirmed facts" value={intel.confirmed_facts} />
                  </>
                )}
                <IntelStat label="Distinct issues" value={intel.finding_cases} />
              </div>
              {classes.length > 0 && (
                <div className="flex flex-wrap gap-1.5">
                  {classes.map(([vulnclass, count]) => (
                    <Badge key={vulnclass} variant="secondary" className="font-mono text-[11px]">
                      {vulnclass || "uncategorized"} x{count}
                    </Badge>
                  ))}
                </div>
              )}
            </>
          )}
        </CardContent>
      </Card>

      {review && (
        <Card>
          <CardHeader>
            <CardTitle className="flex items-center gap-2 text-base">
              <ShieldAlertIcon className="size-4 text-primary" /> Settlement review
              <StatusBadge domain="task" value={review.status} dot />
            </CardTitle>
            <CardDescription>
              Recorded {new Date(review.reviewed_at).toLocaleString()} when the task reached a terminal state.
            </CardDescription>
          </CardHeader>
          <CardContent className="flex flex-col gap-3">
            <div className="grid grid-cols-2 gap-2">
              <IntelStat label="Qualifying findings" value={review.qualifying_findings} />
              <IntelStat label="False positives" value={review.false_positives} />
              <IntelStat label="Goals" value={`${review.met_goals} met, ${review.open_goals} open`} />
              <IntelStat label="Confirmed facts" value={review.confirmed_facts} />
            </div>
            <p className="flex items-center gap-1.5 text-xs text-muted-foreground">
              {review.open_goals > 0 ? (
                <>
                  <ListChecksIcon className="size-3.5" /> Work was still open when the task settled.
                </>
              ) : (
                <>
                  <CheckCircle2Icon className="size-3.5" /> No open goals at settlement.
                </>
              )}
            </p>
          </CardContent>
        </Card>
      )}
    </div>
  );
}
