"use client";

import * as React from "react";

import {
  CheckIcon,
  ChevronDownIcon,
  ChevronRightIcon,
  ChevronsDownUpIcon,
  ChevronsUpDownIcon,
  CopyIcon,
  SearchIcon,
  XIcon,
} from "lucide-react";

import { CopyButton } from "@/components/copy-button";
import { Button } from "@/components/ui/button";
import { cn } from "@/lib/utils";

interface ScrollableJsonProps {
  value: unknown;
  label: string;
  className?: string;
  /** Hide the top toolbar when embedded tightly inside a small cell. */
  bare?: boolean;
}

function countNodes(value: unknown, cap = 200): number {
  if (value === null || typeof value !== "object") return 1;
  let total = 1;
  const children = Array.isArray(value) ? value : Object.values(value as Record<string, unknown>);
  for (const child of children) {
    total += countNodes(child, cap - total);
    if (total >= cap) return cap;
  }
  return total;
}

function matchesQuery(key: string | null, value: unknown, q: string): boolean {
  if (!q) return true;
  if (key && key.toLowerCase().includes(q)) return true;
  if (value === null || value === undefined) return "null".includes(q);
  if (typeof value !== "object") return String(value).toLowerCase().includes(q);
  if (Array.isArray(value)) return value.some((item) => matchesQuery(null, item, q));
  return Object.entries(value as Record<string, unknown>).some(([k, v]) => matchesQuery(k, v, q));
}

function summarizeContainer(value: unknown): string {
  if (Array.isArray(value)) {
    return `Array · ${value.length} ${value.length === 1 ? "item" : "items"}`;
  }
  if (value && typeof value === "object") {
    const n = Object.keys(value as Record<string, unknown>).length;
    return `Object · ${n} ${n === 1 ? "key" : "keys"}`;
  }
  return typeof value;
}

function inlinePreview(value: unknown): string {
  if (Array.isArray(value)) {
    if (value.length === 0) return "[]";
    const sample = value
      .slice(0, 2)
      .map((item) => {
        if (typeof item === "string") return `"${item.length > 22 ? `${item.slice(0, 22)}…` : item}"`;
        if (item === null || typeof item !== "object") return String(item);
        return Array.isArray(item) ? `[${item.length}]` : `{${Object.keys(item as object).length}}`;
      })
      .join(", ");
    return value.length > 2 ? `[${sample}, +${value.length - 2}]` : `[${sample}]`;
  }
  if (value && typeof value === "object") {
    const entries = Object.entries(value as Record<string, unknown>);
    if (entries.length === 0) return "{}";
    const sample = entries
      .slice(0, 2)
      .map(([k, v]) => {
        const rendered =
          typeof v === "string"
            ? `"${v.length > 18 ? `${v.slice(0, 18)}…` : v}"`
            : v === null || typeof v !== "object"
              ? String(v)
              : Array.isArray(v)
                ? `[${v.length}]`
                : `{${Object.keys(v as object).length}}`;
        return `${k}: ${rendered}`;
      })
      .join(", ");
    return entries.length > 2 ? `{ ${sample}, +${entries.length - 2} }` : `{ ${sample} }`;
  }
  return "";
}

function InlineCopyLeaf({ text }: { text: string }) {
  const [copied, setCopied] = React.useState(false);
  const timerRef = React.useRef<number | null>(null);

  React.useEffect(() => {
    return () => {
      if (timerRef.current !== null) {
        window.clearTimeout(timerRef.current);
      }
    };
  }, []);

  const onCopy = (e: React.MouseEvent) => {
    e.stopPropagation();
    void navigator.clipboard
      ?.writeText(text)
      .then(() => {
        setCopied(true);
        if (timerRef.current !== null) {
          window.clearTimeout(timerRef.current);
        }
        timerRef.current = window.setTimeout(() => {
          timerRef.current = null;
          setCopied(false);
        }, 1200);
      })
      .catch(() => undefined);
  };

  return (
    <button
      type="button"
      onClick={onCopy}
      title="Copy value"
      aria-label="Copy value"
      className="ml-1 inline-flex size-4 shrink-0 cursor-pointer items-center justify-center rounded text-muted-foreground opacity-0 transition-opacity hover:bg-muted hover:text-foreground group-hover/leaf:opacity-100 focus-visible:opacity-100 focus-visible:outline-none focus-visible:ring-1 focus-visible:ring-ring"
    >
      {copied ? <CheckIcon className="size-2.5 text-emerald-500" /> : <CopyIcon className="size-2.5" />}
    </button>
  );
}

export function ScrollableJson({ value, label, className, bare = false }: ScrollableJsonProps) {
  const [expandMode, setExpandMode] = React.useState<"auto" | "all" | "none">("auto");
  const [expandVersion, setExpandVersion] = React.useState(0);
  const [searchOpen, setSearchOpen] = React.useState(false);
  const [filterText, setFilterText] = React.useState("");

  const totalNodes = React.useMemo(() => countNodes(value), [value]);
  const prettyText = React.useMemo(() => {
    try {
      return JSON.stringify(value, null, 2);
    } catch {
      return String(value);
    }
  }, [value]);

  const query = filterText.trim().toLowerCase();
  const isContainer = value !== null && typeof value === "object";

  return (
    <div className={cn("min-w-0 overflow-hidden rounded-lg border border-border/80 bg-muted/15", className)}>
      {!bare && (
        <div className="flex min-w-0 flex-wrap items-center justify-between gap-1.5 border-b border-border/60 bg-muted/25 px-2.5 py-1">
          <span className="font-mono text-[9px] uppercase tracking-[0.1em] text-muted-foreground">
            {summarizeContainer(value)}
          </span>
          <div className="flex items-center gap-1">
            {isContainer && totalNodes > 5 && (
              <>
                {searchOpen ? (
                  <div className="relative flex items-center">
                    <SearchIcon className="pointer-events-none absolute left-1.5 size-2.5 text-muted-foreground" />
                    <input
                      type="text"
                      value={filterText}
                      onChange={(e) => setFilterText(e.target.value)}
                      placeholder="Filter keys/values…"
                      aria-label={`Filter ${label}`}
                      className="h-5 w-32 rounded border border-border bg-background pr-5 pl-5 font-mono text-[10px] text-foreground placeholder:text-muted-foreground focus:border-signal focus:outline-none"
                    />
                    <button
                      type="button"
                      onClick={() => {
                        setFilterText("");
                        setSearchOpen(false);
                      }}
                      className="absolute right-1 text-muted-foreground hover:text-foreground"
                      aria-label="Close filter"
                    >
                      <XIcon className="size-2.5" />
                    </button>
                  </div>
                ) : (
                  <Button
                    type="button"
                    variant="ghost"
                    size="sm"
                    className="h-5 px-1.5 font-mono text-[9px] text-muted-foreground hover:text-foreground"
                    onClick={() => setSearchOpen(true)}
                    title="Filter JSON keys and values"
                  >
                    <SearchIcon className="size-2.5" />
                    Filter
                  </Button>
                )}
                <Button
                  type="button"
                  variant="ghost"
                  size="sm"
                  className="h-5 px-1.5 font-mono text-[9px] text-muted-foreground hover:text-foreground"
                  onClick={() => {
                    setExpandMode((cur) => (cur === "all" ? "none" : "all"));
                    setExpandVersion((n) => n + 1);
                  }}
                  title={expandMode === "all" ? "Collapse nested nodes" : "Expand all nested nodes"}
                >
                  {expandMode === "all" ? (
                    <>
                      <ChevronsDownUpIcon className="size-2.5" /> Collapse
                    </>
                  ) : (
                    <>
                      <ChevronsUpDownIcon className="size-2.5" /> Expand
                    </>
                  )}
                </Button>
              </>
            )}
            <CopyButton
              text={prettyText}
              successMessage={`${label} copied`}
              variant="ghost"
              className="h-5 px-1.5 font-mono text-[9px]"
            />
          </div>
        </div>
      )}
      {/* biome-ignore lint/a11y/useSemanticElements: a scrollable structured JSON region is intentionally labelled */}
      <div
        role="region"
        aria-label={label}
        // biome-ignore lint/a11y/noNoninteractiveTabindex: keyboard scrolling and selection are intentional
        tabIndex={0}
        className="max-h-80 min-w-0 overflow-auto p-3 font-mono text-[11px] leading-relaxed focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-inset focus-visible:ring-ring"
      >
        <JsonValue
          key={`${expandMode}-${expandVersion}`}
          value={value}
          expandMode={query ? "all" : expandMode}
          query={query}
        />
      </div>
    </div>
  );
}

interface JsonValueProps {
  value: unknown;
  depth?: number;
  inline?: boolean;
  expandMode?: "auto" | "all" | "none";
  query?: string;
}

function JsonString({ value }: { value: string }) {
  const [expanded, setExpanded] = React.useState(false);
  const hasNewlines = value.includes("\n");
  const isLong = value.length > 240;

  if (hasNewlines) {
    const shown = !expanded && isLong ? `${value.slice(0, 240)}…` : value;
    return (
      <span className="group/leaf inline-flex max-w-full flex-col align-top">
        <span className="inline-flex items-start gap-1">
          <span className="whitespace-pre-wrap break-words rounded border border-border/50 bg-background/60 px-2 py-1 text-chart-2">
            {shown}
          </span>
          <InlineCopyLeaf text={value} />
        </span>
        {isLong && (
          <button
            type="button"
            onClick={() => setExpanded((e) => !e)}
            className="mt-1 self-start font-sans text-[10px] text-signal hover:underline"
          >
            {expanded ? "Collapse text" : `Show all (${value.length.toLocaleString()} chars)`}
          </button>
        )}
      </span>
    );
  }

  const shown = !expanded && isLong ? `${value.slice(0, 220)}…` : value;
  return (
    <span className="group/leaf inline-flex max-w-full items-baseline">
      <span className="break-all text-chart-2">
        &quot;{shown}&quot;
        {isLong && (
          <button
            type="button"
            onClick={() => setExpanded((e) => !e)}
            className="ml-1.5 font-sans text-[10px] text-signal hover:underline"
          >
            {expanded ? "less" : `+${(value.length - 220).toLocaleString()} chars`}
          </button>
        )}
      </span>
      <InlineCopyLeaf text={value} />
    </span>
  );
}

function JsonValue({ value, depth = 0, inline = false, expandMode = "auto", query = "" }: JsonValueProps) {
  if (value === null || value === undefined) return <span className="text-chart-3">null</span>;
  if (typeof value === "boolean") return <span className="font-medium text-chart-3">{String(value)}</span>;
  if (typeof value === "number") {
    return (
      <span className="group/leaf inline-flex items-baseline">
        <span className="text-amber-600 dark:text-amber-300">{String(value)}</span>
        <InlineCopyLeaf text={String(value)} />
      </span>
    );
  }
  if (typeof value === "string") {
    return <JsonString value={value} />;
  }
  if (Array.isArray(value)) {
    return <JsonArray items={value} depth={depth} inline={inline} expandMode={expandMode} query={query} />;
  }
  if (typeof value === "object") {
    return (
      <JsonObject
        value={value as Record<string, unknown>}
        depth={depth}
        inline={inline}
        expandMode={expandMode}
        query={query}
      />
    );
  }
  return <span>{String(value)}</span>;
}

function JsonObject({
  value,
  depth,
  inline,
  expandMode,
  query,
}: {
  value: Record<string, unknown>;
  depth: number;
  inline: boolean;
  expandMode: "auto" | "all" | "none";
  query: string;
}) {
  const allEntries = Object.entries(value);
  const entries = query ? allEntries.filter(([k, v]) => matchesQuery(k, v, query)) : allEntries;
  if (allEntries.length === 0) return <span className="text-muted-foreground">{"{}"}</span>;
  if (entries.length === 0) {
    return <span className="font-sans text-[11px] italic text-muted-foreground">No matching keys</span>;
  }

  return (
    <div className={cn(!inline && "block", depth > 0 && !inline && "border-l border-border/60 pl-3")}>
      <div className={cn("block", !inline && "space-y-0.5")}>
        {entries.map(([key, item]) => {
          const nested = item !== null && typeof item === "object";
          const hasChildren = nested && (Array.isArray(item) ? item.length > 0 : Object.keys(item).length > 0);
          if (hasChildren) {
            const defaultOpen = expandMode === "all" ? true : expandMode === "none" ? false : depth < 2;
            return (
              <details key={key} open={defaultOpen} className="group/json my-0.5">
                <summary className="inline-flex max-w-full cursor-pointer list-none items-baseline gap-1.5 rounded px-1 py-0.5 transition-colors hover:bg-muted/50 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring [&::-webkit-details-marker]:hidden">
                  <ChevronRightIcon
                    className="size-3 shrink-0 translate-y-0.5 text-muted-foreground group-open/json:hidden"
                    aria-hidden="true"
                  />
                  <ChevronDownIcon
                    className="hidden size-3 shrink-0 translate-y-0.5 text-signal group-open/json:inline"
                    aria-hidden="true"
                  />
                  <span className="shrink-0 font-medium text-primary">{key}</span>
                  <span className="text-muted-foreground">:</span>
                  <span className="shrink-0 rounded bg-muted/70 px-1 py-px text-[9px] text-muted-foreground">
                    {Array.isArray(item) ? `${item.length} items` : `${Object.keys(item).length} keys`}
                  </span>
                  <span className="truncate text-[10px] text-muted-foreground/75 group-open/json:hidden">
                    {inlinePreview(item)}
                  </span>
                </summary>
                <div className="ml-2.5 mt-0.5 border-l border-border/60 pl-3">
                  <JsonValue value={item} depth={depth + 1} expandMode={expandMode} query={query} />
                </div>
              </details>
            );
          }
          return (
            <div
              key={key}
              className="flex min-w-0 items-baseline gap-1.5 rounded px-1 py-0.5 leading-relaxed transition-colors hover:bg-muted/35"
            >
              <span className="shrink-0 font-medium text-primary">{key}</span>
              <span className="text-muted-foreground">:</span>
              <span className="min-w-0 flex-1 break-words">
                <JsonValue value={item} depth={depth + 1} expandMode={expandMode} query={query} />
              </span>
            </div>
          );
        })}
      </div>
    </div>
  );
}

function JsonArray({
  items,
  depth,
  inline,
  expandMode,
  query,
}: {
  items: unknown[];
  depth: number;
  inline: boolean;
  expandMode: "auto" | "all" | "none";
  query: string;
}) {
  if (items.length === 0) return <span className="text-muted-foreground">[]</span>;
  const indexed = items
    .map((item, idx) => ({ item, idx }))
    .filter(({ item }) => !query || matchesQuery(null, item, query));

  if (indexed.length === 0) {
    return <span className="font-sans text-[11px] italic text-muted-foreground">No matching items</span>;
  }

  return (
    <div className={cn(!inline && "block space-y-1")}>
      {indexed.map(({ item, idx }) => {
        const isObj = item !== null && typeof item === "object";
        if (isObj) {
          const defaultOpen = expandMode === "all" ? true : expandMode === "none" ? false : depth < 2 && idx < 4;
          return (
            <details
              key={idx}
              open={defaultOpen}
              className="group/json rounded-md border border-border/50 bg-background/40 px-2 py-1"
            >
              <summary className="inline-flex max-w-full cursor-pointer list-none items-baseline gap-1.5 text-[10px] hover:text-foreground [&::-webkit-details-marker]:hidden">
                <ChevronRightIcon className="size-3 shrink-0 translate-y-0.5 text-muted-foreground group-open/json:hidden" />
                <ChevronDownIcon className="hidden size-3 shrink-0 translate-y-0.5 text-signal group-open/json:inline" />
                <span className="shrink-0 font-mono text-muted-foreground tabular-nums">#{idx + 1}</span>
                <span className="truncate text-muted-foreground/85 group-open/json:hidden">{inlinePreview(item)}</span>
              </summary>
              <div className="mt-1">
                <JsonValue value={item} depth={depth + 1} expandMode={expandMode} query={query} />
              </div>
            </details>
          );
        }
        return (
          <div
            key={idx}
            className="flex min-w-0 items-baseline gap-2 rounded px-1 py-0.5 leading-relaxed hover:bg-muted/35"
          >
            <span className="shrink-0 select-none text-[10px] text-muted-foreground tabular-nums">{idx + 1}</span>
            <span className="min-w-0 flex-1 break-words">
              <JsonValue value={item} depth={depth + 1} expandMode={expandMode} query={query} />
            </span>
          </div>
        );
      })}
    </div>
  );
}

export { JsonValue };
