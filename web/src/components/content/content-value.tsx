"use client";

import * as React from "react";

import { BracesIcon, CheckCircle2Icon, LayoutListIcon, TerminalIcon, XCircleIcon } from "lucide-react";

import { CopyButton } from "@/components/copy-button";
import { EvidenceViewer } from "@/components/evidence/evidence-viewer";
import { Button } from "@/components/ui/button";
import { cn } from "@/lib/utils";

import { detectContentKind, parseJsonDocument, parseProbeSegments, sectionKey } from "./content-model";
import { HttpMessageViewer } from "./http-message-viewer";
import { ScrollableJson } from "./json-value";
import { ProbeOutputViewer, ProbeSegmentsList } from "./probe-output-viewer";
import { StructuredContent } from "./structured-content";
import { TextBlock } from "./text-block";

export interface ContentSection {
  label: string;
  text: string;
  /** Rendering hint: "shell" forces monospace terminal display; "prose" uses readable sans; "auto" inspects the payload. */
  kind?: "shell" | "auto" | "prose";
  /** Semantic tone for section header (e.g. tool output pass/fail). */
  tone?: "ok" | "error" | "neutral";
}

interface ContentValueProps {
  /** Exact stored text. Never rewritten here; only presentation changes. */
  text: string;
  /** Accessible name and copy-toast label for this payload. */
  label: string;
  compact?: boolean;
  /** Finding context, when the payload is evidence. */
  vulnclass?: string;
  assets?: { id: string; label: string; type: string }[];
  /** Optional pre-structured sections (e.g. Tool Command + Output) so brackets inside payloads can never corrupt boundaries. */
  sections?: ContentSection[];
  className?: string;
  maxHeight?: string;
}

function isEvidenceEnvelope(text: string): boolean {
  return text.trimStart().startsWith("{") && /"(poc|evidence)"\s*:/.test(text);
}

function SectionBody({ section }: { section: ContentSection }) {
  const trimmed = section.text.trim();
  const isError = section.tone === "error";

  if (!trimmed || trimmed === "(empty)") {
    return <p className="font-mono text-[11px] italic text-muted-foreground">(empty)</p>;
  }

  if (section.kind === "shell") {
    return (
      <TextBlock
        text={section.text}
        label={section.label}
        lineNumbers={section.text.includes("\n")}
        maxHeight="max-h-72"
      />
    );
  }

  if (section.kind === "prose") {
    return (
      <TextBlock
        text={section.text}
        label={section.label}
        prose
        error={isError}
        maxHeight="max-h-96"
      />
    );
  }

  // Auto-detect inside the section so JSON tool args, JSON responses, HTTP dumps,
  // and multi-probe `=== ...` Bash outputs all get proper structured views.
  const json = parseJsonDocument(trimmed);
  if (json.ok && json.value !== null && typeof json.value === "object") {
    return <ScrollableJson value={json.value} label={`${section.label} JSON`} />;
  }

  const kind = detectContentKind(trimmed);
  if (kind === "http") {
    return <HttpMessageViewer raw={trimmed} label={section.label} compact />;
  }

  const probe = parseProbeSegments(trimmed);
  if (probe) {
    return <ProbeSegmentsList segments={probe} label={section.label} error={isError} />;
  }

  return (
    <TextBlock
      text={section.text}
      label={section.label}
      error={isError}
      lineNumbers={section.text.includes("\n")}
      maxHeight="max-h-96"
    />
  );
}

function SectionedView({
  sections,
  rawText,
  label,
  className,
}: {
  sections: ContentSection[];
  rawText: string;
  label: string;
  className?: string;
}) {
  const [view, setView] = React.useState<"structured" | "raw">("structured");
  // Stable per-section keys (FE-14): identity follows label+content, not array
  // position, so reordered/refreshed sections keep their DOM state. Truly
  // identical duplicate sections get an occurrence suffix to stay unique.
  const keys = React.useMemo(() => {
    const counts = new Map<string, number>();
    return sections.map((section) => {
      const base = sectionKey(section);
      const seen = counts.get(base) ?? 0;
      counts.set(base, seen + 1);
      return seen === 0 ? base : `${base}#${seen}`;
    });
  }, [sections]);

  return (
    <div className={cn("flex min-w-0 flex-col gap-3 py-1.5", className)}>
      <div className="flex flex-wrap items-center justify-between gap-2">
        <fieldset className="inline-flex rounded-lg border bg-muted/20 p-0.5">
          <legend className="sr-only">{label} view</legend>
          <Button
            type="button"
            size="sm"
            variant={view === "structured" ? "secondary" : "ghost"}
            className="h-6 px-2 text-[10px]"
            aria-pressed={view === "structured"}
            onClick={() => setView("structured")}
          >
            <LayoutListIcon aria-hidden="true" /> Structured
          </Button>
          <Button
            type="button"
            size="sm"
            variant={view === "raw" ? "secondary" : "ghost"}
            className="h-6 px-2 text-[10px]"
            aria-pressed={view === "raw"}
            onClick={() => setView("raw")}
          >
            <BracesIcon aria-hidden="true" /> Raw
          </Button>
        </fieldset>
        <CopyButton text={rawText} successMessage={`${label} copied`} variant="ghost" className="h-6 px-2 text-[10px]" />
      </div>

      {view === "raw" ? (
        <TextBlock text={rawText} label={`${label} raw`} lineNumbers maxHeight="max-h-[60vh]" />
      ) : (
        <ol className="flex min-w-0 flex-col gap-2.5">
          {sections.map((section, index) => {
            const isError = section.tone === "error";
            const isOk = section.tone === "ok";
            return (
              <li
                key={keys[index]}
                className={cn(
                  "overflow-hidden rounded-lg border bg-card/70",
                  isError && "border-destructive/35",
                )}
              >
                <div className="flex min-w-0 flex-wrap items-center gap-2 border-b bg-muted/20 px-3 py-1.5">
                  <span className="shrink-0 font-mono text-[9px] text-muted-foreground tabular-nums">
                    {String(index + 1).padStart(2, "0")}
                  </span>
                  {section.kind === "shell" && (
                    <TerminalIcon className="size-3 shrink-0 text-signal" aria-hidden="true" />
                  )}
                  <span className="font-sans text-xs font-medium text-foreground">{section.label}</span>
                  {isOk && (
                    <span className="inline-flex items-center gap-1 rounded border border-emerald-500/25 bg-emerald-500/10 px-1.5 py-0.5 font-mono text-[9px] font-medium text-emerald-700 dark:text-emerald-400">
                      <CheckCircle2Icon className="size-2.5" aria-hidden="true" /> OK
                    </span>
                  )}
                  {isError && (
                    <span className="inline-flex items-center gap-1 rounded border border-rose-500/30 bg-rose-500/10 px-1.5 py-0.5 font-mono text-[9px] font-medium text-rose-700 dark:text-rose-400">
                      <XCircleIcon className="size-2.5" aria-hidden="true" /> Error
                    </span>
                  )}
                  <CopyButton
                    text={section.text}
                    successMessage={`${section.label} copied`}
                    variant="ghost"
                    className="ml-auto h-5 px-1.5 text-[10px]"
                  />
                </div>
                <div className="p-2.5">
                  <SectionBody section={section} />
                </div>
              </li>
            );
          })}
        </ol>
      )}
    </div>
  );
}

/**
 * The single renderer for every payload the console displays.
 *
 * Detection lives in detectContentKind; this component maps a detected kind (or
 * pre-structured sections) to a renderer while keeping the exact original text
 * available in Raw mode.
 */
export function ContentValue({
  text,
  label,
  compact = false,
  vulnclass,
  assets,
  sections,
  className,
  maxHeight,
}: ContentValueProps) {
  const kind = React.useMemo(() => detectContentKind(text), [text]);

  if (sections && sections.length > 0) {
    return <SectionedView sections={sections} rawText={text} label={label} className={className} />;
  }

  if (kind === "http") {
    return <HttpMessageViewer raw={text} label={label} compact={compact} />;
  }

  if (kind === "json" && !isEvidenceEnvelope(text)) {
    return (
      <StructuredContent text={text} label={label} compact={compact} className={className} maxHeight={maxHeight} />
    );
  }

  if (kind === "probe") {
    return <ProbeOutputViewer text={text} label={label} />;
  }

  return <EvidenceViewer text={text} vulnclass={vulnclass} assets={assets} compact={compact} />;
}
