"use client";

import * as React from "react";

import {
  ArrowRightIcon,
  BracesIcon,
  CheckCircle2Icon,
  FileArchiveIcon,
  FileTextIcon,
  LayoutListIcon,
  Link2Icon,
  ShieldAlertIcon,
} from "lucide-react";

import { parseJsonDocument, parseProbeSegments } from "@/components/content/content-model";
import { ScrollableJson } from "@/components/content/json-value";
import { ProbeSegmentsList } from "@/components/content/probe-output-viewer";
import { HighlightedLine, TextBlock } from "@/components/content/text-block";
import { CopyButton } from "@/components/copy-button";
import { StatusBadge } from "@/components/status-badge";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { cn } from "@/lib/utils";

import { type EvidenceModel, type EvidenceStep, type PocFlow, parseEvidence } from "./evidence-model";

interface EvidenceViewerProps {
  text: string;
  vulnclass?: string;
  assets?: { id: string; label: string; type: string }[];
  /** Compact mode is used inside an expanded finding row. */
  compact?: boolean;
}

function MethodBadge({ method }: { method: string }) {
  return (
    <Badge
      variant="outline"
      className={cn(
        "min-w-12 justify-center font-mono text-[9px]",
        method === "WSS" &&
          "border-cyan-400/45 bg-cyan-500/12 text-cyan-800 shadow-[0_0_10px_-2px_rgb(34_211_238/0.5)] dark:text-cyan-300",
        method === "POST" &&
          "border-violet-400/45 bg-violet-500/12 text-violet-800 shadow-[0_0_10px_-2px_rgb(168_85_247/0.5)] dark:text-violet-300",
        method === "GET" && "border-border bg-muted text-muted-foreground",
      )}
    >
      {method}
    </Badge>
  );
}

function ActorBadge({ actor }: { actor: EvidenceStep["actor"] }) {
  return (
    <span
      className={cn(
        "inline-flex items-center rounded-md border px-1.5 py-0.5 font-mono text-[9px] uppercase tracking-[0.08em]",
        actor === "Attacker" || actor === "Impact"
          ? "border-rose-400/45 bg-rose-500/12 text-rose-700 shadow-[0_0_10px_-2px_rgb(255_56_96/0.55)] dark:text-rose-300"
          : actor === "System"
            ? "border-cyan-400/45 bg-cyan-500/12 text-cyan-800 shadow-[0_0_10px_-2px_rgb(34_211_238/0.5)] dark:text-cyan-300"
            : actor === "Victim + attacker"
              ? "border-amber-400/45 bg-amber-500/12 text-amber-800 shadow-[0_0_10px_-2px_rgb(255_154_61/0.5)] dark:text-amber-300"
              : "border-border bg-muted text-muted-foreground",
      )}
    >
      {actor}
    </span>
  );
}

function RawLines({ lines }: { lines: string[] }) {
  return (
    <details className="group/raw mt-2">
      <summary className="inline-flex cursor-pointer items-center gap-1.5 rounded-md px-1 py-0.5 text-[10px] text-muted-foreground transition-colors hover:text-foreground focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring">
        <BracesIcon className="size-3" aria-hidden="true" />
        Raw step evidence
      </summary>
      <div className="mt-2">
        <TextBlock text={lines.join("\n")} label="Raw step evidence" lineNumbers maxHeight="max-h-56" />
      </div>
    </details>
  );
}

function TimelineStep({ step, index, model }: { step: EvidenceStep; index: number; model: EvidenceModel }) {
  return (
    <li className="relative grid grid-cols-[1.75rem_minmax(0,1fr)] gap-3 pb-5 last:pb-0">
      {index < model.steps.length - 1 && (
        <span className="absolute top-8 bottom-0 left-[0.84rem] w-px bg-border" aria-hidden="true" />
      )}
      <span
        className={cn(
          "relative z-10 flex size-7 items-center justify-center rounded-full border bg-card font-mono text-[10px] font-semibold text-muted-foreground",
          step.actor === "Impact" &&
            "border-rose-400/50 bg-rose-500/12 text-rose-700 shadow-[0_0_12px_-2px_rgb(255_56_96/0.6)] dark:text-rose-300",
        )}
        aria-hidden="true"
      >
        {index + 1}
      </span>
      <div className="min-w-0 pt-0.5">
        <div className="flex flex-wrap items-center gap-x-2 gap-y-1.5">
          <ActorBadge actor={step.actor} />
          {step.time && <time className="font-mono text-[9px] text-muted-foreground tabular-nums">{step.time}</time>}
        </div>
        <h4 className="mt-1.5 text-[13px] leading-snug font-medium text-foreground [overflow-wrap:anywhere]">
          {step.title}
        </h4>
        <p className="mt-1 text-[11px] leading-relaxed text-muted-foreground [overflow-wrap:anywhere]">
          {step.summary}
        </p>

        {(step.request ?? step.response) && (
          <div className="mt-2.5 flex flex-col gap-1.5 rounded-lg border border-border/70 bg-muted/20 p-2.5">
            {step.request && (
              <div className="flex min-w-0 items-start gap-2">
                <span className="mt-0.5 shrink-0 font-mono text-[8px] uppercase tracking-[0.1em] text-muted-foreground">
                  REQ
                </span>
                <code className="min-w-0 font-mono text-[10px] break-all text-foreground/90">{step.request}</code>
              </div>
            )}
            {step.response && (
              <div className="flex min-w-0 items-start gap-2">
                <span className="mt-0.5 shrink-0 font-mono text-[8px] uppercase tracking-[0.1em] text-muted-foreground">
                  RES
                </span>
                <span className="min-w-0 text-[10px] leading-relaxed text-muted-foreground">{step.response}</span>
              </div>
            )}
          </div>
        )}

        {index === 0 && model.capacity && (
          <div className="mt-2.5 max-w-md">
            <div className="flex items-center justify-between font-mono text-[9px] text-muted-foreground tabular-nums">
              <span>Regional capacity</span>
              <span>
                {model.capacity.used}/{model.capacity.total} used · {model.capacity.assignable} assignable
              </span>
            </div>
            <div
              className="mt-1.5 h-1 overflow-hidden rounded-full bg-muted"
              role="img"
              aria-label={`${model.capacity.used} of ${model.capacity.total} stream slots used`}
            >
              <div
                className="h-full rounded-full bg-gradient-to-r from-amber-400 to-yellow-300 shadow-[0_0_8px_rgb(255_176_32/0.55)]"
                style={{ width: `${(model.capacity.used / model.capacity.total) * 100}%` }}
              />
            </div>
          </div>
        )}

        {index === 1 && model.queueTokens.length > 0 && (
          <div className="mt-2.5 flex flex-wrap items-center gap-2">
            <span className="font-mono text-[9px] uppercase tracking-[0.08em] text-muted-foreground">
              Queue position
            </span>
            {model.queueTokens.map((token, tokenIndex) => (
              <React.Fragment key={`${token}-${tokenIndex}`}>
                {tokenIndex > 0 && <ArrowRightIcon className="size-3 text-muted-foreground" aria-hidden="true" />}
                <span className="flex size-6 items-center justify-center rounded-md border bg-background font-mono text-[10px] font-semibold tabular-nums">
                  {token}
                </span>
              </React.Fragment>
            ))}
            <span className="text-[9px] text-muted-foreground">{model.waitingFrames} waiting frames observed</span>
          </div>
        )}

        {step.machineUid && (
          <div className="mt-2.5 flex min-w-0 flex-wrap items-center gap-2 rounded-md border border-cyan-400/35 bg-cyan-500/8 px-2.5 py-2 shadow-[0_0_16px_-6px_rgb(34_211_238/0.45)]">
            <Link2Icon className="size-3.5 shrink-0 text-cyan-700 dark:text-cyan-300" aria-hidden="true" />
            <code className="min-w-0 flex-1 truncate font-mono text-[10px] text-foreground" title={step.machineUid}>
              {step.machineUid}
            </code>
            <CopyButton
              text={step.machineUid}
              successMessage="Machine UID copied"
              variant="ghost"
              className="h-6 px-1.5 text-[10px]"
            />
          </div>
        )}

        <RawLines lines={step.raw} />
      </div>
    </li>
  );
}

function QueueEvidence({ model, compact }: { model: EvidenceModel; compact: boolean }) {
  const queueRange = model.queueIds.length > 0 ? `${model.queueIds[0]}–${model.queueIds.at(-1)}` : "Observed live IDs";
  return (
    <div className="flex flex-col gap-5">
      <section aria-labelledby="evidence-attack-summary">
        <div className="flex flex-wrap items-center gap-2">
          <Badge variant="destructive">Unauthenticated</Badge>
          <Badge variant="outline">WebSocket + HTTP</Badge>
          {model.raw.includes("self-created") && <Badge variant="outline">Self-created identities</Badge>}
        </div>
        <h3 id="evidence-attack-summary" className="mt-2.5 text-base font-semibold tracking-[-0.01em]">
          {model.title}
        </h3>
        <p className="mt-1 text-[11px] leading-relaxed text-muted-foreground">
          A sequential waitlist ID exposes a victim&apos;s machine assignment and live TURN credentials to a cookie-less
          subscriber.
        </p>
      </section>

      <dl
        className={cn(
          "grid grid-cols-2 gap-px overflow-hidden rounded-lg border bg-border",
          !compact && "xl:grid-cols-4",
        )}
      >
        {[
          { label: "Victim entries", value: model.queueIds.length, hint: queueRange },
          { label: "Waiting frames", value: model.waitingFrames, hint: `Token ${model.queueTokens.join(" → ")}` },
          { label: "Late replays", value: model.lateSubscriptionCount, hint: "Fresh live machines" },
          { label: "Anonymous lookup", value: model.anonymousStatus ?? "n/a", hint: "TURN credentials returned" },
        ].map((metric) => (
          <div key={metric.label} className="bg-card px-3 py-3">
            <dt className="font-mono text-[8px] uppercase tracking-[0.12em] text-muted-foreground">{metric.label}</dt>
            <dd className="mt-1 text-xl leading-none font-semibold tabular-nums">{metric.value}</dd>
            <dd className="mt-1 truncate font-mono text-[9px] text-muted-foreground" title={metric.hint}>
              {metric.hint}
            </dd>
          </div>
        ))}
      </dl>

      <section aria-labelledby="evidence-endpoints">
        <h3 id="evidence-endpoints" className="font-mono text-[9px] uppercase tracking-[0.12em] text-muted-foreground">
          Affected endpoints
        </h3>
        <ul className="mt-2 divide-y divide-border/70 rounded-lg border px-3">
          {model.endpoints.map((endpoint) => (
            <li key={`${endpoint.method}-${endpoint.url}`} className="flex items-start gap-2.5 py-2.5">
              <MethodBadge method={endpoint.method} />
              <code className="min-w-0 flex-1 font-mono text-[10px] leading-relaxed break-all text-foreground/90">
                {endpoint.url}
              </code>
            </li>
          ))}
        </ul>
      </section>

      <section aria-labelledby="evidence-chain">
        <div className="mb-3 flex items-center justify-between gap-3">
          <h3 id="evidence-chain" className="font-mono text-[9px] uppercase tracking-[0.12em] text-muted-foreground">
            Attack chain
          </h3>
          <span className="font-mono text-[9px] text-muted-foreground">{model.steps.length} verified stages</span>
        </div>
        <ol>
          {model.steps.map((step, index) => (
            <TimelineStep key={step.id} step={step} index={index} model={model} />
          ))}
        </ol>
      </section>

      <section
        className="rounded-lg border border-rose-400/40 bg-rose-500/8 p-3.5 shadow-[0_0_20px_-6px_rgb(255_56_96/0.5)]"
        aria-labelledby="evidence-impact"
      >
        <div className="flex items-start gap-2.5">
          <ShieldAlertIcon className="mt-0.5 size-4 shrink-0 text-rose-700 dark:text-rose-300" aria-hidden="true" />
          <div>
            <h3 id="evidence-impact" className="text-[13px] font-medium text-rose-800 dark:text-rose-200">
              Media-plane session hijack
            </h3>
            <p className="mt-1 text-[11px] leading-relaxed text-muted-foreground">
              The anonymous session response includes a live TURN URI, username, password, and session ID for a machine
              assigned to the victim identity. The only required input is a guessed queue ID.
            </p>
          </div>
        </div>
      </section>

      <section aria-labelledby="evidence-validation">
        <h3 id="evidence-validation" className="font-mono text-[9px] uppercase tracking-[0.12em] text-muted-foreground">
          Validation coverage
        </h3>
        <div className="mt-2 flex flex-wrap gap-1.5">
          {model.queueIds.map((id) => (
            <code key={id} className="rounded-md border bg-muted/40 px-2 py-1 font-mono text-[10px] tabular-nums">
              {id}
            </code>
          ))}
        </div>
        <ul className="mt-3 flex flex-col gap-2 text-[11px] leading-relaxed text-muted-foreground">
          <li className="flex items-start gap-2">
            <CheckCircle2Icon
              className="mt-0.5 size-3.5 shrink-0 text-emerald-700 dark:text-emerald-400"
              aria-hidden="true"
            />
            All six sequential victim entries leaked a machine assignment.
          </li>
          <li className="flex items-start gap-2">
            <CheckCircle2Icon
              className="mt-0.5 size-3.5 shrink-0 text-emerald-700 dark:text-emerald-400"
              aria-hidden="true"
            />
            Three late re-subscriptions each returned a fresh live machine.
          </li>
          <li className="flex items-start gap-2">
            <CheckCircle2Icon
              className="mt-0.5 size-3.5 shrink-0 text-emerald-700 dark:text-emerald-400"
              aria-hidden="true"
            />
            Non-existent IDs are rejected as <code>unauthorized</code>, proving the leak requires a live queue entry.
          </li>
        </ul>
      </section>

      {model.artifacts.length > 0 && (
        <section className="rounded-lg border bg-muted/15 p-3" aria-labelledby="evidence-artifacts">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <h3
              id="evidence-artifacts"
              className="flex items-center gap-2 font-mono text-[9px] uppercase tracking-[0.12em] text-muted-foreground"
            >
              <FileArchiveIcon className="size-3.5" aria-hidden="true" />
              Raw artifacts · {model.artifacts.length}
            </h3>
            {model.artifactRoot && (
              <CopyButton
                text={model.artifactRoot}
                successMessage="Artifact path copied"
                variant="ghost"
                className="h-6 px-2 text-[10px]"
              />
            )}
          </div>
          {model.artifactRoot && (
            <code className="mt-2 block font-mono text-[10px] break-all text-muted-foreground">
              {model.artifactRoot}
            </code>
          )}
          <div className="mt-2 flex flex-wrap gap-1.5">
            {model.artifacts.map((name) => (
              <span
                key={name}
                className="inline-flex items-center gap-1.5 rounded-md border bg-background px-2 py-1 font-mono text-[9px] text-muted-foreground"
              >
                <FileTextIcon className="size-3" aria-hidden="true" />
                {name}
              </span>
            ))}
          </div>
        </section>
      )}
    </div>
  );
}

function PocFlowPanel({ flow }: { flow: PocFlow }) {
  return (
    <div className="flex flex-col gap-4">
      {flow.request && (
        <section className="rounded-lg border border-border/70 bg-muted/15 p-3">
          <div className="mb-2 flex items-center justify-between gap-2">
            <h4 className="font-mono text-[9px] uppercase tracking-[0.12em] text-muted-foreground">Request</h4>
            <CopyButton
              text={JSON.stringify(flow.request.body ?? {})}
              successMessage="Request arguments copied"
              variant="ghost"
              className="h-6 px-2 text-[10px]"
            />
          </div>
          <div className="flex items-start gap-2.5">
            <MethodBadge method={flow.request.method} />
            <code className="min-w-0 font-mono text-[11px] leading-relaxed break-all text-foreground">
              {flow.request.target}
            </code>
          </div>
          {flow.request.body !== undefined && (
            <div className="mt-2.5">
              <div className="mb-1.5 font-mono text-[9px] uppercase tracking-[0.1em] text-muted-foreground">
                Arguments
              </div>
              <ScrollableJson value={flow.request.body} label="Proof request arguments" className="max-h-64" />
            </div>
          )}
        </section>
      )}

      {flow.response && (
        <section className="rounded-lg border border-border/70 bg-muted/15 p-3">
          <div className="mb-2 flex flex-wrap items-center gap-2">
            <span className="font-mono text-[9px] uppercase tracking-[0.12em] text-muted-foreground">Response</span>
            <span className="font-mono text-sm font-semibold text-emerald-700 dark:text-emerald-400">
              HTTP {flow.response.status}
            </span>
            {flow.response.size && <span className="text-[10px] text-muted-foreground">{flow.response.size}</span>}
          </div>
          {flow.response.body !== undefined && (
            <ScrollableJson value={flow.response.body} label="Proof response body" className="max-h-64" />
          )}
        </section>
      )}

      {flow.controls.length > 0 && (
        <section>
          <h4 className="font-mono text-[9px] uppercase tracking-[0.12em] text-muted-foreground">
            Control cases <span className="text-foreground">{flow.controls.length}</span>
          </h4>
          <div className="mt-2 flex flex-col gap-2">
            {flow.controls.map((control, index) => (
              <div key={index} className="rounded-lg border bg-muted/15 p-3">
                <div className="mb-2 flex items-center justify-between gap-2">
                  <span className="text-[11px] font-medium">Control {index + 1}</span>
                  <Badge variant="outline">{control.outcome}</Badge>
                </div>
                <ScrollableJson value={control.body} label={`Control ${index + 1} arguments`} className="max-h-52" />
              </div>
            ))}
          </div>
        </section>
      )}

      {flow.observations.length > 0 && (
        <section>
          <h4 className="font-mono text-[9px] uppercase tracking-[0.12em] text-muted-foreground">
            Verification observations
          </h4>
          <ul className="mt-2 flex flex-col gap-2">
            {flow.observations.map((observation, index) => (
              <li key={index} className="flex items-start gap-2 text-[11px] leading-relaxed text-muted-foreground">
                <CheckCircle2Icon
                  className="mt-0.5 size-3.5 shrink-0 text-emerald-700 dark:text-emerald-400"
                  aria-hidden="true"
                />
                <span className="break-words">{observation}</span>
              </li>
            ))}
          </ul>
        </section>
      )}

      {flow.notes.length > 0 && (
        <div className="flex flex-col gap-1.5">
          {flow.notes.map((note, index) => (
            <p key={index} className="text-[11px] leading-relaxed break-words text-muted-foreground">
              {note}
            </p>
          ))}
        </div>
      )}

      {flow.artifacts.length > 0 && (
        <section className="rounded-lg border bg-muted/10 p-3">
          <h4 className="flex items-center gap-1.5 font-mono text-[9px] uppercase tracking-[0.12em] text-muted-foreground">
            <FileArchiveIcon className="size-3.5" aria-hidden="true" /> Raw artifacts
          </h4>
          <div className="mt-2 flex flex-wrap gap-1.5">
            {flow.artifacts.map((artifact, index) => (
              <code
                key={`${artifact}-${index}`}
                className="rounded border bg-background px-2 py-1 font-mono text-[10px] break-all"
              >
                {artifact}
              </code>
            ))}
          </div>
        </section>
      )}
    </div>
  );
}

function JsonEvidence({ model }: { model: EvidenceModel }) {
  const json = model.json;
  if (!json) return null;
  return (
    <div className="flex flex-col gap-4">
      <div className="flex flex-wrap items-center gap-2">
        {json.reporter && <Badge variant="outline">Reported by {json.reporter}</Badge>}
        {json.severity && <StatusBadge domain="severity" value={json.severity.toLowerCase()} dot />}
        {json.vulnclass && (
          <Badge
            variant="outline"
            className="h-auto max-w-full whitespace-normal py-1 text-left leading-snug break-words"
          >
            {json.vulnclass}
          </Badge>
        )}
      </div>
      {json.summary && <p className="text-[12px] leading-relaxed text-muted-foreground">{json.summary}</p>}
      {json.poc && (
        <section>
          <div className="mb-3 flex items-center justify-between gap-2">
            <h3 className="text-sm font-semibold">Proof of concept</h3>
            <CopyButton text={json.poc} successMessage="PoC copied" variant="ghost" className="h-6 px-2 text-[10px]" />
          </div>
          {model.flow?.request || model.flow?.response ? (
            <PocFlowPanel flow={model.flow} />
          ) : (
            <TextBlock text={json.poc} label="Proof of concept" prose />
          )}
        </section>
      )}
      {json.fields.length > 0 && (
        <dl className="grid grid-cols-1 gap-px overflow-hidden rounded-lg border bg-border sm:grid-cols-2">
          {json.fields.map((field) => (
            <div key={field.label} className="min-w-0 bg-card px-3 py-2.5">
              <dt className="font-mono text-[8px] uppercase tracking-[0.12em] text-muted-foreground">{field.label}</dt>
              <dd className="mt-1 break-words text-[11px] text-foreground/90">{field.value}</dd>
            </div>
          ))}
        </dl>
      )}
    </div>
  );
}

function statusPillClass(status: number): string {
  if (status >= 500)
    return "border-rose-400/45 bg-rose-500/12 text-rose-700 shadow-[0_0_10px_-2px_rgb(255_56_96/0.55)] dark:text-rose-300";
  if (status >= 400)
    return "border-amber-400/45 bg-amber-500/12 text-amber-700 shadow-[0_0_10px_-2px_rgb(255_154_61/0.5)] dark:text-amber-300";
  if (status >= 300)
    return "border-cyan-400/45 bg-cyan-500/12 text-cyan-700 shadow-[0_0_10px_-2px_rgb(34_211_238/0.5)] dark:text-cyan-300";
  if (status >= 200)
    return "border-emerald-400/45 bg-emerald-500/12 text-emerald-700 shadow-[0_0_10px_-2px_rgb(0_255_163/0.45)] dark:text-emerald-300";
  return "border-border bg-muted text-muted-foreground";
}

function TranscriptEvidence({ model }: { model: EvidenceModel }) {
  const blocks = model.transcript?.blocks ?? [];
  return (
    <ol className="flex flex-col gap-3">
      {blocks.map((block, index) => (
        <li
          key={`${index}-${block.command ?? block.title ?? ""}`}
          className="overflow-hidden rounded-lg border border-border/80 bg-card/70"
        >
          <div className="flex flex-wrap items-center gap-2 border-b bg-muted/20 px-3 py-1.5">
            <span className="shrink-0 font-mono text-[9px] text-muted-foreground tabular-nums">
              {String(index + 1).padStart(2, "0")}
            </span>
            {block.method && <MethodBadge method={block.method} />}
            <h3 className="min-w-0 flex-1 truncate text-xs font-medium text-foreground">
              {block.title ?? (index === 0 && !block.command ? "Context" : `Step ${index + 1}`)}
            </h3>
            {block.status !== undefined && (
              <span
                className={cn(
                  "inline-flex shrink-0 items-center rounded border px-1.5 py-0.5 font-mono text-[9px] font-semibold leading-none",
                  statusPillClass(block.status),
                )}
              >
                HTTP {block.status}
              </span>
            )}
            {block.command && (
              <CopyButton
                text={block.command}
                successMessage="Command copied"
                variant="ghost"
                className="h-5 px-1.5 text-[10px]"
              />
            )}
          </div>
          <div className="flex flex-col gap-2.5 p-3">
            {block.command && (
              <div className="flex items-start gap-2 rounded-md border bg-background px-2.5 py-2">
                <span className="mt-0.5 shrink-0 font-mono text-[10px] font-semibold text-signal" aria-hidden="true">
                  {block.method ? "›" : "$"}
                </span>
                <code className="min-w-0 font-mono text-[11px] leading-relaxed break-all text-foreground/95">
                  <HighlightedLine line={block.command} />
                </code>
              </div>
            )}
            {block.responseJson !== undefined ? (
              <div className="flex flex-col gap-1.5">
                <div className="font-mono text-[9px] uppercase tracking-[0.12em] text-muted-foreground">
                  Response payload
                </div>
                <ScrollableJson value={block.responseJson} label={`Step ${index + 1} response JSON`} />
              </div>
            ) : block.response ? (
              <div className="flex flex-col gap-1">
                <div className="font-mono text-[9px] uppercase tracking-[0.12em] text-muted-foreground">
                  Response / observation
                </div>
                <TextBlock
                  text={block.response}
                  label={`Step ${index + 1} response`}
                  lineNumbers={block.response.includes("\n")}
                  maxHeight="max-h-56"
                />
              </div>
            ) : null}
            {block.note && <p className="text-[11px] text-muted-foreground">{block.note}</p>}
          </div>
        </li>
      ))}
    </ol>
  );
}

function NarrativeBlockBody({ label, text }: { label: string; text: string }) {
  const trimmed = text.trim();
  const json = parseJsonDocument(trimmed);
  if (json.ok && json.value !== null && typeof json.value === "object") {
    return <ScrollableJson value={json.value} label={`${label} JSON`} className="mt-2.5" />;
  }
  const probe = parseProbeSegments(trimmed);
  if (probe) {
    return (
      <div className="mt-2.5">
        <ProbeSegmentsList segments={probe} label={label} />
      </div>
    );
  }
  const looksLikeCode =
    /^(?:HTTP\/[\d.]+\s+\d{3}|(?:GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS)\s+\S+\s+HTTP\/|cd |curl |python3? |bash |sh |for |if |export |cat |grep |awk |sed |#!\/)/m.test(
      trimmed,
    ) || trimmed.includes("\n  ");
  if (looksLikeCode) {
    return (
      <div className="mt-2.5">
        <TextBlock text={trimmed} label={label} lineNumbers={trimmed.includes("\n")} maxHeight="max-h-72" />
      </div>
    );
  }
  const lines = text.split("\n");
  return (
    <p className="mt-2.5 font-sans text-[13px] leading-6 break-words whitespace-pre-wrap text-foreground/90">
      {lines.map((line, index) => (
        <React.Fragment key={index}>
          <HighlightedLine line={line} />
          {index < lines.length - 1 ? "\n" : null}
        </React.Fragment>
      ))}
    </p>
  );
}

function GenericEvidence({ model }: { model: EvidenceModel }) {
  if (model.narrative) {
    return (
      <ol className="flex flex-col gap-3">
        {model.narrative.blocks.map((block, index) => (
          <li key={`${block.label ?? "context"}-${index}`} className="rounded-lg border bg-card/70 p-3.5">
            <div className="flex min-w-0 flex-wrap items-center gap-2 border-b pb-2">
              <span className="shrink-0 font-mono text-[9px] text-muted-foreground tabular-nums">
                {String(index + 1).padStart(2, "0")}
              </span>
              <span className="font-sans text-xs font-semibold text-foreground">{block.label ?? "Context"}</span>
              <CopyButton
                text={block.text}
                successMessage={`${block.label ?? "Context"} copied`}
                variant="ghost"
                className="ml-auto h-6 px-2 text-[10px]"
              />
            </div>
            <NarrativeBlockBody label={block.label ?? "Context"} text={block.text} />
          </li>
        ))}
      </ol>
    );
  }

  const blocks = model.raw.split(/\n\s*\n/).filter((block) => block.trim());
  return (
    <div className="flex flex-col gap-4">
      {model.endpoints.length > 0 && (
        <ul className="divide-y divide-border/70 rounded-lg border px-3">
          {model.endpoints.map((endpoint) => (
            <li key={`${endpoint.method}-${endpoint.url}`} className="flex items-start gap-2.5 py-2.5">
              <MethodBadge method={endpoint.method} />
              <code className="min-w-0 flex-1 font-mono text-[10px] break-all">{endpoint.url}</code>
            </li>
          ))}
        </ul>
      )}
      <div className="flex flex-col gap-3">
        {blocks.map((block, index) => (
          <section key={`${index}-${block.slice(0, 24)}`} className="rounded-lg border bg-card/70 p-3">
            <div className="mb-1.5 flex items-center justify-between gap-2">
              <span className="font-mono text-[9px] uppercase tracking-[0.12em] text-muted-foreground">
                Segment {String(index + 1).padStart(2, "0")}
              </span>
              <CopyButton
                text={block}
                successMessage={`Segment ${index + 1} copied`}
                variant="ghost"
                className="h-5 px-1.5 text-[10px]"
              />
            </div>
            <NarrativeBlockBody label={`Segment ${index + 1}`} text={block} />
          </section>
        ))}
      </div>
    </div>
  );
}

export function EvidenceViewer({ text, vulnclass, assets, compact = false }: EvidenceViewerProps) {
  const [view, setView] = React.useState<"formatted" | "raw">("formatted");
  const model = React.useMemo(() => parseEvidence(text), [text]);
  const displayedRaw = text;

  return (
    <div className="flex min-w-0 flex-col gap-4">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <fieldset className="inline-flex rounded-lg border bg-muted/20 p-0.5">
          <legend className="sr-only">Evidence view</legend>
          <Button
            type="button"
            size="sm"
            variant={view === "formatted" ? "secondary" : "ghost"}
            className="h-7 px-2.5 text-[11px]"
            aria-pressed={view === "formatted"}
            onClick={() => setView("formatted")}
          >
            <LayoutListIcon aria-hidden="true" /> Structured
          </Button>
          <Button
            type="button"
            size="sm"
            variant={view === "raw" ? "secondary" : "ghost"}
            className="h-7 px-2.5 text-[11px]"
            aria-pressed={view === "raw"}
            onClick={() => setView("raw")}
          >
            <BracesIcon aria-hidden="true" /> Raw
          </Button>
        </fieldset>
        <div className="flex items-center gap-1.5">
          <CopyButton
            text={displayedRaw}
            successMessage="Evidence copied"
            variant="ghost"
            className="h-7 px-2 text-[10px]"
          />
        </div>
      </div>

      {!compact && (vulnclass ?? (assets && assets.length > 0)) && (
        <div className="flex flex-wrap items-center gap-1.5 border-b pb-3">
          {vulnclass && <Badge variant="outline">Type: {vulnclass}</Badge>}
          {assets?.map((asset) => (
            <code
              key={asset.id}
              className="max-w-full truncate rounded-md bg-muted px-2 py-1 font-mono text-[10px] text-muted-foreground"
              title={`${asset.type} · ${asset.label}`}
            >
              {asset.label}
            </code>
          ))}
        </div>
      )}

      {view === "formatted" ? (
        model.narrative ? (
          <GenericEvidence model={model} />
        ) : model.kind === "queue" ? (
          <QueueEvidence model={model} compact={compact} />
        ) : model.kind === "json" ? (
          <JsonEvidence model={model} />
        ) : model.kind === "transcript" ? (
          <TranscriptEvidence model={model} />
        ) : (
          <GenericEvidence model={model} />
        )
      ) : (
        <TextBlock text={displayedRaw} label="Raw evidence" lineNumbers maxHeight="max-h-[60vh]" />
      )}
    </div>
  );
}
