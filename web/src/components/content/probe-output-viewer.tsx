"use client";

import * as React from "react";

import { BracesIcon, LayoutListIcon } from "lucide-react";

import { CopyButton } from "@/components/copy-button";
import { Button } from "@/components/ui/button";
import { cn } from "@/lib/utils";

import { type ProbeBadge, type ProbeSegment, parseProbeSegments } from "./content-model";
import { HttpMessageViewer } from "./http-message-viewer";
import { ScrollableJson } from "./json-value";
import { TextBlock } from "./text-block";

const BADGE_TONE: Record<ProbeBadge["tone"], string> = {
  ok: "border-emerald-400/45 bg-emerald-500/12 text-emerald-700 shadow-[0_0_10px_-2px_rgb(0_255_163/0.45)] dark:text-emerald-300",
  info: "border-cyan-400/45 bg-cyan-500/12 text-cyan-700 shadow-[0_0_10px_-2px_rgb(34_211_238/0.5)] dark:text-cyan-300",
  warn: "border-amber-400/45 bg-amber-500/12 text-amber-700 shadow-[0_0_10px_-2px_rgb(255_154_61/0.5)] dark:text-amber-300",
  error: "border-rose-400/45 bg-rose-500/12 text-rose-700 shadow-[0_0_10px_-2px_rgb(255_56_96/0.55)] dark:text-rose-300",
  neutral: "border-border bg-muted text-muted-foreground",
};

export function ProbeSegmentsList({
  segments,
  label,
  error = false,
}: {
  segments: ProbeSegment[];
  label: string;
  error?: boolean;
}) {
  return (
    <div className="flex min-w-0 flex-col gap-2.5">
      {segments.map((seg, index) => (
        <section
          key={`${seg.title ?? "seg"}-${index}`}
          className="overflow-hidden rounded-lg border border-border/80 bg-card/60"
        >
          {(seg.title || seg.badges.length > 0) && (
            <div className="flex min-w-0 flex-wrap items-center gap-2 border-b border-border/60 bg-muted/20 px-3 py-1.5">
              {segments.length > 1 && (
                <span className="shrink-0 font-mono text-[9px] text-muted-foreground tabular-nums">
                  {String(index + 1).padStart(2, "0")}
                </span>
              )}
              {seg.title && (
                <span className="min-w-0 truncate font-mono text-[11px] font-semibold text-foreground">
                  {seg.title}
                </span>
              )}
              <div className="ml-auto flex shrink-0 flex-wrap items-center gap-1">
                {seg.badges.map((badge, bi) => (
                  <span
                    key={`${badge.text}-${bi}`}
                    className={cn(
                      "inline-flex items-center rounded border px-1.5 py-0.5 font-mono text-[9px] font-semibold leading-none",
                      BADGE_TONE[badge.tone],
                    )}
                  >
                    {badge.text}
                  </span>
                ))}
              </div>
            </div>
          )}
          <div className="flex min-w-0 flex-col gap-2 p-2.5">
            {seg.blocks.map((blk, bi) => {
              if (blk.kind === "json") {
                return (
                  <ScrollableJson
                    key={bi}
                    value={blk.value}
                    label={`${seg.title ?? label} JSON`}
                  />
                );
              }
              if (blk.kind === "http") {
                return <HttpMessageViewer key={bi} raw={blk.raw} label={`${seg.title ?? label} HTTP`} compact />;
              }
              return (
                <TextBlock
                  key={bi}
                  text={blk.text}
                  label={seg.title ?? label}
                  error={error}
                  lineNumbers={blk.text.includes("\n")}
                  maxHeight="max-h-64"
                />
              );
            })}
          </div>
        </section>
      ))}
    </div>
  );
}

export function ProbeOutputViewer({
  text,
  label,
  error = false,
  hideChrome = false,
}: {
  text: string;
  label: string;
  error?: boolean;
  hideChrome?: boolean;
}) {
  const [raw, setRaw] = React.useState(false);
  const segments = React.useMemo(() => parseProbeSegments(text), [text]);

  if (!segments) {
    return <TextBlock text={text} label={label} error={error} lineNumbers={text.includes("\n")} />;
  }

  if (hideChrome) {
    return <ProbeSegmentsList segments={segments} label={label} error={error} />;
  }

  return (
    <section className="flex min-w-0 flex-col gap-2.5" aria-label={label}>
      <div className="flex flex-wrap items-center justify-between gap-2">
        <fieldset className="inline-flex rounded-lg border bg-muted/20 p-0.5">
          <legend className="sr-only">Output view</legend>
          <Button
            type="button"
            size="sm"
            variant={!raw ? "secondary" : "ghost"}
            className="h-7 px-2.5 text-[11px]"
            aria-pressed={!raw}
            onClick={() => setRaw(false)}
          >
            <LayoutListIcon aria-hidden="true" /> Structured
          </Button>
          <Button
            type="button"
            size="sm"
            variant={raw ? "secondary" : "ghost"}
            className="h-7 px-2.5 text-[11px]"
            aria-pressed={raw}
            onClick={() => setRaw(true)}
          >
            <BracesIcon aria-hidden="true" /> Raw
          </Button>
        </fieldset>
        <CopyButton text={text} successMessage={`${label} copied`} variant="ghost" className="h-7 px-2 text-[10px]" />
      </div>
      {raw ? (
        <TextBlock text={text} label={`${label} raw`} lineNumbers maxHeight="max-h-[60vh]" />
      ) : (
        <ProbeSegmentsList segments={segments} label={label} error={error} />
      )}
    </section>
  );
}
