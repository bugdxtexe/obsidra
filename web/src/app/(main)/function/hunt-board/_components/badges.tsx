import { CountUp } from "@/components/fx/count-up";
import { type VerdictTone, verdictMeta } from "@/lib/hunt-board";
import { labelKey, labelText } from "@/lib/program-labels";
import type { HuntScore } from "@/lib/types";
import { cn } from "@/lib/utils";

const BAND_LABEL: Record<string, string> = { prime: "Prime", good: "Good", thin: "Thin", cold: "Cold" };

const BAND_TONES: Record<string, string> = {
  prime: "border-[var(--signal-line)] bg-[var(--signal-soft)] text-[var(--signal)]",
  good: "border-emerald-400/40 bg-emerald-500/12 text-emerald-700 shadow-[0_0_12px_-2px_rgb(0_255_163/0.45)] dark:text-emerald-300",
  thin: "border-amber-400/45 bg-amber-500/12 text-amber-800 shadow-[0_0_12px_-2px_rgb(255_154_61/0.5)] dark:text-amber-300",
  cold: "border-slate-500/25 bg-slate-500/10 text-slate-700 dark:text-slate-300",
};

export function ScoreBadge({ score }: { score: HuntScore }) {
  return (
    <span
      className={cn(
        "inline-flex items-baseline gap-1 rounded-md border px-1.5 py-0.5 shadow-[inset_2px_0_0_currentColor]",
        BAND_TONES[score.band] ?? BAND_TONES.cold,
      )}
      title={`HuntScore ${score.value} out of 100, band ${score.band || "unrated"}`}
    >
      <span className="sr-only">HuntScore </span>
      <CountUp value={score.value} duration={900} className="font-mono font-semibold text-[11px]" />
      <span className="font-mono text-[9px] uppercase tracking-[0.08em]">{BAND_LABEL[score.band] ?? score.band}</span>
    </span>
  );
}

function submissionTone(state?: string | null): string {
  const key = labelKey(state);
  if (key === "open")
    return "border-emerald-400/40 bg-emerald-500/12 text-emerald-700 shadow-[0_0_12px_-2px_rgb(0_255_163/0.5)] dark:text-emerald-300";
  if (key === "paused")
    return "border-amber-400/45 bg-amber-500/12 text-amber-800 shadow-[0_0_12px_-2px_rgb(255_154_61/0.5)] dark:text-amber-300";
  if (key === "closed") return "border-slate-500/25 bg-slate-500/10 text-slate-700 dark:text-slate-300";
  return "border-border bg-muted/40 text-muted-foreground";
}

export function SubmissionBadge({ state }: { state?: string | null }) {
  return (
    <span
      className={cn(
        "inline-flex items-center rounded-md border px-1.5 py-0.5 font-mono text-[10px] uppercase tracking-[0.06em]",
        submissionTone(state),
      )}
    >
      {labelText(state)}
    </span>
  );
}

// Verdict colors mean something: emerald is worth acting on now, cyan is worth a look,
// slate is low value, muted is a skip. The label always renders beside the color.
export const VERDICT_TONES: Record<VerdictTone, string> = {
  emerald:
    "border-emerald-400/45 bg-emerald-500/12 text-emerald-700 shadow-[0_0_12px_-2px_rgb(0_255_163/0.45)] dark:text-emerald-300",
  cyan: "border-cyan-400/45 bg-cyan-500/12 text-cyan-800 shadow-[0_0_12px_-2px_rgb(34_211_238/0.5)] dark:text-cyan-300",
  slate: "border-slate-500/25 bg-slate-500/10 text-slate-700 dark:text-slate-300",
  muted: "border-border bg-muted/40 text-muted-foreground",
};

export function VerdictBadge({ verdict, priority }: { verdict: string; priority: number }) {
  const meta = verdictMeta(verdict);
  return (
    <span
      className={cn("inline-flex items-baseline gap-1.5 rounded-md border px-1.5 py-0.5", VERDICT_TONES[meta.tone])}
      title={`LLM verdict ${meta.label}, priority ${priority} out of 100`}
    >
      <span aria-hidden="true" className="font-mono font-semibold text-[11px] tabular-nums">
        {priority}
      </span>
      <span aria-hidden="true" className="font-medium text-[11px]">
        {meta.label}
      </span>
      <span className="sr-only">
        LLM verdict {meta.label}, priority {priority} out of 100
      </span>
    </span>
  );
}
