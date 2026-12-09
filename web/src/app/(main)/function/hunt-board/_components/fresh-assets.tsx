import * as React from "react";

import { addedSourceNote, relativeTime, type SeverityTone, severityTone } from "@/lib/hunt-board";
import type { NewAsset } from "@/lib/types";
import { cn } from "@/lib/utils";

// Severity dot colors follow the palette the findings and program pages use. The
// severity word always prints next to the dot, so color is never the only signal.
const DOT: Record<SeverityTone, string> = {
  critical: "bg-rose-500 shadow-[0_0_7px_rgb(255_56_96/0.9)]",
  high: "bg-orange-500",
  medium: "bg-amber-400",
  low: "bg-slate-400",
  none: "border border-muted-foreground/70",
};

const SEVERITY_LABEL: Record<SeverityTone, string> = {
  critical: "critical",
  high: "high",
  medium: "medium",
  low: "low",
  none: "no severity",
};

function fmtAbs(iso: string): string {
  const date = new Date(iso);
  return Number.isNaN(date.getTime()) ? "unknown time" : date.toLocaleString("en-US");
}

/**
 * The program's own really-added assets, straight from the scope table. This list is
 * never replaced by the model's text: it is the evidence the verdict was built on.
 */
export function FreshAssets({ assets, total, days }: { assets: NewAsset[]; total: number; days: number }) {
  const labelId = React.useId();
  return (
    <div className="mt-3 border-t pt-2.5">
      <p id={labelId} className="font-mono text-[9px] text-muted-foreground uppercase tracking-[0.12em]">
        New in the last {days} days
      </p>
      {assets.length === 0 ? (
        <p className="mt-1 text-[11px] text-muted-foreground">No asset details were returned for this program.</p>
      ) : (
        <ul aria-labelledby={labelId} className="mt-1.5 space-y-1.5">
          {assets.map((asset) => {
            const tone = severityTone(asset.max_severity);
            return (
              <li key={asset.id} className="flex flex-wrap items-baseline gap-x-2.5 gap-y-0.5 text-[11px]">
                <span className="inline-flex items-center gap-1.5">
                  <span aria-hidden="true" className={cn("size-2 shrink-0 rounded-full", DOT[tone])} />
                  <span className="text-[10px] text-muted-foreground">{SEVERITY_LABEL[tone]}</span>
                </span>
                <span className="min-w-0 break-all font-mono">{asset.identifier}</span>
                <span className="font-mono text-[10px] text-muted-foreground">{asset.asset_type}</span>
                <span
                  className={cn(
                    "rounded border px-1 py-px font-mono text-[9px] uppercase tracking-[0.06em]",
                    asset.eligible_for_bounty
                      ? "border-emerald-500/30 bg-emerald-500/10 text-emerald-700 dark:text-emerald-400"
                      : "border-border text-muted-foreground",
                  )}
                >
                  {asset.eligible_for_bounty ? "bounty" : "no bounty"}
                </span>
                <span
                  className="text-[10px] text-muted-foreground"
                  title={`${fmtAbs(asset.added_at)}. ${addedSourceNote(asset.added_source)}.`}
                >
                  added {relativeTime(asset.added_at, undefined, "at an unknown time")}
                </span>
              </li>
            );
          })}
        </ul>
      )}
      {total > assets.length && assets.length > 0 && (
        <p className="mt-1.5 text-[10px] text-muted-foreground">
          Showing the newest {assets.length} of {total} new assets.
        </p>
      )}
    </div>
  );
}
