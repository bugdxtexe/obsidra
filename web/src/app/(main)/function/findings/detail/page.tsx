"use client";

import * as React from "react";

import Link from "next/link";
import { useSearchParams } from "next/navigation";

import { ArrowLeftIcon, ArrowUpRightIcon, ShieldAlertIcon } from "lucide-react";
import { toast } from "sonner";

import { ContentValue } from "@/components/content/content-value";
import { CopyButton } from "@/components/copy-button";
import { EvidenceViewer } from "@/components/evidence/evidence-viewer";
import { FindingRetestPanel } from "@/components/finding-retest-panel";
import { FindingTrafficPanel } from "@/components/finding-traffic-panel";
import { Markdown } from "@/components/markdown";
import { StatusBadge } from "@/components/status-badge";
import { Alert, AlertDescription } from "@/components/ui/alert";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { Select, SelectContent, SelectGroup, SelectItem, SelectTrigger } from "@/components/ui/select";
import { Separator } from "@/components/ui/separator";
import { SidebarTrigger } from "@/components/ui/sidebar";
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui/tabs";
import { api } from "@/lib/api";
import { statusMeta } from "@/lib/status";
import type { Finding, FindingStatus, Severity } from "@/lib/types";

import { FindingLineageView } from "./lineage";
import { FindingProofArtifacts } from "./proof-artifacts";

const SEVERITIES: Severity[] = ["critical", "high", "medium", "low"];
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

function fmtTime(ts: string) {
  return new Date(ts).toLocaleString("en-US");
}

// FieldRow is one label/value line in the right-hand status panel.
function FieldRow({ label, children }: { label: string; children: React.ReactNode }) {
  return (
    <div className="flex items-start justify-between gap-3 py-2.5">
      <span className="shrink-0 pt-0.5 text-xs text-muted-foreground">{label}</span>
      <div className="flex min-w-0 flex-col items-end gap-1 text-right text-sm">{children}</div>
    </div>
  );
}

function FindingDetailInner() {
  const searchParams = useSearchParams();
  const id = searchParams.get("id") ?? "";
  const contextTaskId = searchParams.get("context_task") ?? "";
  const [finding, setFinding] = React.useState<Finding | null>(null);
  const [loaded, setLoaded] = React.useState(false);
  const [tab, setTab] = React.useState("overview");

  const load = React.useCallback(() => {
    if (!id) {
      setLoaded(true);
      return;
    }
    api
      .getFinding(id, contextTaskId || undefined)
      .then((f) => setFinding(f))
      .catch(() => setFinding(null))
      .finally(() => setLoaded(true));
  }, [contextTaskId, id]);
  React.useEffect(() => {
    load();
  }, [load]);

  // Verdict provenance: who set the current state, when, and every recorded transition.
  const [events, setEvents] = React.useState<
    {
      id: string;
      kind: string;
      actor: string;
      from_status?: string;
      to_status?: string;
      note?: string;
      created_at: string;
    }[]
  >([]);
  React.useEffect(() => {
    if (!finding?.finding_id) {
      setEvents([]);
      return;
    }
    let alive = true;
    api
      .findingEvents(String(finding.finding_id))
      .then((res) => {
        if (alive) setEvents(res.events ?? []);
      })
      .catch(() => {
        if (alive) setEvents([]);
      });
    return () => {
      alive = false;
    };
  }, [finding?.finding_id]);

  const changeSeverity = React.useCallback(
    async (next: Severity) => {
      if (!finding || finding.inherited || next === finding.severity) return;
      const prev = finding.severity;
      setFinding({ ...finding, severity: next });
      try {
        const updated = await api.setFindingSeverity(id, next);
        setFinding(updated);
        toast.success(`Severity set to "${statusMeta("severity", next).label}"`);
      } catch (e) {
        setFinding((cur) => (cur ? { ...cur, severity: prev } : cur));
        toast.error("Update failed: " + (e as Error).message);
      }
    },
    [finding, id],
  );

  const changeStatus = React.useCallback(
    async (next: FindingStatus) => {
      if (!finding || finding.inherited || next === finding.status) return;
      const prev = finding.status;
      setFinding({ ...finding, status: next });
      try {
        const updated = await api.setFindingStatus(id, next);
        setFinding(updated);
        toast.success(`Status set to "${statusMeta("finding", next).label}"`);
      } catch (e) {
        setFinding((cur) => (cur ? { ...cur, status: prev } : cur));
        toast.error("Update failed: " + (e as Error).message);
      }
    },
    [finding, id],
  );

  // Split the structured verdict out of the legacy reason shape: new rows carry the checklist in
  // missing_evidence, old rows still have it glued onto the reason text.
  const markerAt = (finding?.acceptance_reason ?? "").indexOf("Missing evidence:");
  const reasonHeadline = (finding?.acceptance_reason ?? "").slice(0, markerAt >= 0 ? markerAt : undefined).trim();
  const missingEvidence =
    finding?.missing_evidence && finding.missing_evidence.length > 0
      ? finding.missing_evidence
      : (markerAt >= 0 ? (finding?.acceptance_reason ?? "").slice(markerAt + "Missing evidence:".length) : "")
          .split("\n")
          .map((line) => line.replace(/^[-\s]+/, "").trim())
          .filter(Boolean);

  if (!finding) {
    return (
      <div className="flex flex-1 flex-col items-center justify-center gap-3 p-10 text-center">
        <p className="text-muted-foreground">{loaded ? `Finding ${id} not found` : "Loading..."}</p>
        {loaded && (
          <Button asChild variant="outline">
            <Link href="/function/findings">
              <ArrowLeftIcon /> Back to findings
            </Link>
          </Button>
        )}
      </div>
    );
  }

  const title = finding.name || finding.vulnclass || "Uncategorized";

  return (
    <Tabs value={tab} onValueChange={setTab} className="flex flex-1 flex-col gap-0">
      {/* Sticky header */}
      <header className="sticky top-0 z-10 flex flex-col gap-2 border-b bg-background/95 px-4 py-2.5 backdrop-blur lg:px-6">
        <div className="flex flex-wrap items-center gap-2">
          <SidebarTrigger className="-ml-1" />
          <Button asChild variant="ghost" size="icon" className="size-7">
            <Link href="/function/findings" aria-label="Back to findings">
              <ArrowLeftIcon aria-hidden="true" />
            </Link>
          </Button>
          <ShieldAlertIcon className="size-4 text-muted-foreground" />
          <h1 className="max-w-md truncate text-sm font-semibold" title={title}>
            {title}
          </h1>
          <code className="rounded bg-muted px-1.5 py-0.5 font-mono text-xs text-muted-foreground">#{finding.id}</code>
          <Separator orientation="vertical" className="mx-1 h-4" />
          <StatusBadge domain="severity" value={finding.severity} dot />
          <StatusBadge domain="finding" value={finding.status} dot />
          {finding.inherited && finding.source_task_id && (
            <Badge variant="outline">Source hunt #{finding.source_task_id} · read-only</Badge>
          )}
        </div>
        <TabsList>
          <TabsTrigger value="overview">Overview</TabsTrigger>
          <TabsTrigger value="lineage">Lineage</TabsTrigger>
        </TabsList>
      </header>

      {/* Tab content */}
      <div className="flex-1 p-4 lg:p-6">
        {/* Overview: left (summary + evidence) / right (status) */}
        <TabsContent value="overview" className="mt-0">
          <div className="grid gap-4 lg:grid-cols-3">
            {/* Left column */}
            <div className="flex flex-col gap-4 lg:col-span-2">
              <Card>
                <CardHeader>
                  <CardTitle className="text-sm">Summary</CardTitle>
                </CardHeader>
                <CardContent>
                  <p className="text-sm leading-relaxed whitespace-pre-wrap [overflow-wrap:anywhere]">
                    {finding.summary ? finding.summary : "(no summary)"}
                  </p>
                </CardContent>
              </Card>
              <FindingRetestPanel key={`retest-${id}`} findingId={id} readOnly={finding.inherited} onCompleted={load} />
              <Card>
                <CardHeader>
                  <CardTitle className="text-sm">Evidence / PoC</CardTitle>
                </CardHeader>
                <CardContent>
                  {finding.evidence ? (
                    <ContentValue
                      text={finding.evidence}
                      label="Finding evidence"
                      vulnclass={finding.vulnclass}
                      assets={finding.assets}
                    />
                  ) : (
                    <p className="text-sm text-muted-foreground">(no evidence)</p>
                  )}
                </CardContent>
              </Card>
              <FindingTrafficPanel
                key={`traffic-${id}`}
                findingId={id}
                contextTask={contextTaskId || undefined}
                readOnly={finding.inherited}
                onChanged={load}
              />
              {/* Below evidence: detailed report (Markdown) */}
              <Card>
                <CardHeader className="flex flex-row items-center justify-between">
                  <CardTitle className="text-sm">Detailed report</CardTitle>
                  {finding.report && <CopyButton text={finding.report} successMessage="Detailed report copied" />}
                </CardHeader>
                <CardContent>
                  {finding.report_stale ? (
                    <Alert>
                      <AlertDescription>
                        Traffic evidence changed; the detailed report needs an update.
                      </AlertDescription>
                    </Alert>
                  ) : null}
                  {finding.report ? (
                    <Markdown text={finding.report} />
                  ) : (
                    <p className="text-sm text-muted-foreground">No detailed report yet.</p>
                  )}
                </CardContent>
              </Card>
            </div>

            {/* Right column: status */}
            <Card className="h-fit lg:sticky lg:top-24">
              <CardHeader>
                <CardTitle className="text-sm">Triage</CardTitle>
              </CardHeader>
              <CardContent className="divide-y">
                {/* Finding ID */}
                <FieldRow label="Finding ID">
                  <code className="rounded bg-muted px-1.5 py-0.5 font-mono text-xs text-muted-foreground">
                    #{finding.id}
                  </code>
                </FieldRow>

                {/* Severity */}
                <FieldRow label="Severity">
                  {finding.inherited ? (
                    <StatusBadge domain="severity" value={finding.severity} dot />
                  ) : (
                    <Select value={finding.severity} onValueChange={(v) => changeSeverity(v as Severity)}>
                      <SelectTrigger
                        size="sm"
                        aria-label={`Change severity, currently ${statusMeta("severity", finding.severity).label}`}
                        className="h-7 w-auto border-none px-1 shadow-none focus-visible:ring-0"
                      >
                        <StatusBadge domain="severity" value={finding.severity} dot />
                      </SelectTrigger>
                      <SelectContent position="popper" align="end">
                        <SelectGroup>
                          {SEVERITIES.map((sv) => (
                            <SelectItem key={sv} value={sv}>
                              {statusMeta("severity", sv).label}
                            </SelectItem>
                          ))}
                        </SelectGroup>
                      </SelectContent>
                    </Select>
                  )}
                </FieldRow>

                {/* Status */}
                <FieldRow label="Status">
                  {finding.inherited ? (
                    <StatusBadge domain="finding" value={finding.status} dot />
                  ) : (
                    <Select value={finding.status} onValueChange={(v) => changeStatus(v as FindingStatus)}>
                      <SelectTrigger
                        size="sm"
                        aria-label={`Change status, currently ${statusMeta("finding", finding.status).label}`}
                        className="h-7 w-auto border-none px-1 shadow-none focus-visible:ring-0"
                      >
                        <StatusBadge domain="finding" value={finding.status} dot />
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
                  )}
                </FieldRow>

                {/* Triage reason / verification: the verdict rationale (e.g. why a finding was
                    quarantined), who recorded it and when, plus the structured missing-evidence
                    checklist. The reason used to be the only place the checklist existed (glued
                    onto the prose), and an operator status change left no record at all. */}
                {reasonHeadline || missingEvidence.length > 0 || finding.verification_note ? (
                  <div className="py-2">
                    <div className="text-xs font-medium text-muted-foreground">
                      Triage reason
                      {finding.triage_actor ? ` · by ${finding.triage_actor}` : ""}
                      {finding.triage_at ? ` · ${new Date(finding.triage_at).toLocaleString("en-US")}` : ""}
                      {finding.verification_status ? ` · verification: ${finding.verification_status}` : ""}
                      {finding.poe_level ? ` · POE L${finding.poe_level}` : ""}
                    </div>
                    {reasonHeadline ? (
                      <div className="mt-1 whitespace-pre-wrap break-words text-xs leading-relaxed">
                        {reasonHeadline}
                      </div>
                    ) : null}
                    {missingEvidence.length > 0 ? (
                      <ul className="mt-1 list-disc space-y-0.5 pl-4 text-xs leading-relaxed">
                        {missingEvidence.map((item, i) => (
                          <li key={i} className="break-words">
                            {item}
                          </li>
                        ))}
                      </ul>
                    ) : null}
                    {finding.verification_note ? (
                      <div className="mt-1 text-xs text-muted-foreground">
                        Verification: {finding.verification_note}
                      </div>
                    ) : null}
                  </div>
                ) : null}

                {finding.finding_id && (
                  <FindingProofArtifacts
                    findingId={finding.finding_id}
                    refreshKey={`${finding.evidence_version ?? 0}-${finding.status}-${finding.poe_level ?? 0}`}
                  />
                )}

                {/* History: every recorded transition with actor and note. */}
                {events.length > 0 ? (
                  <details className="py-2">
                    <summary className="cursor-pointer text-xs font-medium text-muted-foreground">
                      History ({events.length})
                    </summary>
                    <ul className="mt-1 space-y-1 text-xs leading-relaxed">
                      {events.slice(0, 12).map((ev) => (
                        <li key={ev.id} className="break-words">
                          <span className="text-muted-foreground">
                            {new Date(ev.created_at).toLocaleString("en-US")} · {ev.actor} · {ev.kind}
                          </span>
                          {ev.from_status || ev.to_status ? (
                            <span>
                              {" "}
                              {ev.from_status ?? "?"} → {ev.to_status ?? "?"}
                            </span>
                          ) : null}
                          {ev.note ? <span className="text-muted-foreground"> — {ev.note}</span> : null}
                        </li>
                      ))}
                    </ul>
                  </details>
                ) : null}

                {/* Finding type */}
                <FieldRow label="Type">
                  {finding.vulnclass ? (
                    <code className="rounded bg-muted px-1.5 py-0.5 font-mono text-xs">{finding.vulnclass}</code>
                  ) : (
                    <span className="text-muted-foreground">n/a</span>
                  )}
                </FieldRow>

                {/* Assets */}
                <FieldRow label="Assets">
                  {finding.assets && finding.assets.length > 0 ? (
                    <div className="flex flex-wrap justify-end gap-1">
                      {finding.assets.map((a) => (
                        <code
                          key={a.id}
                          className="max-w-[16rem] truncate rounded bg-muted px-1.5 py-0.5 font-mono text-xs"
                          title={`${a.type} · ${a.label}`}
                        >
                          {a.label}
                        </code>
                      ))}
                    </div>
                  ) : (
                    <span className="text-muted-foreground">n/a</span>
                  )}
                </FieldRow>

                {/* Task */}
                <FieldRow label="Hunt">
                  {finding.task_id ? (
                    <Link
                      href={`/function/tasks/detail?id=${finding.task_id}`}
                      className="inline-flex max-w-[16rem] items-center gap-1 text-primary hover:underline"
                      title={finding.task_description}
                    >
                      <span className="truncate">{finding.task_description || `#${finding.task_id}`}</span>
                      <ArrowUpRightIcon className="size-3 shrink-0" />
                    </Link>
                  ) : (
                    <span className="text-muted-foreground">(hunt deleted)</span>
                  )}
                </FieldRow>

                {/* Found at */}
                <FieldRow label="Found at">
                  <span className="tabular-nums">{fmtTime(finding.ts)}</span>
                </FieldRow>
              </CardContent>
            </Card>
          </div>
        </TabsContent>

        {/* Lineage: the attack path from the task initial node down to this finding */}
        <TabsContent value="lineage" className="mt-0">
          <FindingLineageView findingId={finding.id} />
        </TabsContent>
      </div>
    </Tabs>
  );
}

// useSearchParams must sit under a Suspense boundary for static export.
export default function FindingDetailPage() {
  return (
    <React.Suspense fallback={null}>
      <FindingDetailInner />
    </React.Suspense>
  );
}
