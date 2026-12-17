import { labelKey, labelText } from "@/lib/program-labels";
import { cn } from "@/lib/utils";

// Open reads as a live state, paused as a warning, closed as a settled fact. Closed stays neutral
// slate because a closed program is not a problem to fix.
function submissionTone(state?: string | null): string {
  const normalized = labelKey(state);
  if (normalized === "open")
    return "border-emerald-400/45 bg-emerald-500/12 text-emerald-700 shadow-[0_0_12px_-2px_rgb(0_255_163/0.5)] dark:text-emerald-300";
  if (normalized === "paused")
    return "border-amber-400/50 bg-amber-500/12 text-amber-800 shadow-[0_0_12px_-2px_rgb(255_154_61/0.5)] dark:text-amber-300";
  if (normalized === "closed") return "border-slate-500/25 bg-slate-500/10 text-slate-700 dark:text-slate-300";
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
