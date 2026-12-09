import { formatAge, programNewReason } from "@/lib/program-new";
import type { Program } from "@/lib/types";

type Announced = Pick<Program, "baseline" | "first_seen_at" | "started_accepting_at">;

/**
 * Marks a program announced inside the last seven days. Programs found while their platform was
 * first indexed are never marked: this instance only learned about them then.
 */
export function NewProgramTag({ program, now }: { program: Announced; now: number }) {
  const reason = programNewReason(program, now);
  if (!reason) return null;
  const title =
    reason === "launched"
      ? `Started accepting submissions ${formatAge(program.started_accepting_at, now)}`
      : `Appeared on the platform after tracking began, first seen ${formatAge(program.first_seen_at, now)}`;
  return (
    <span
      title={title}
      className="shrink-0 rounded border border-emerald-400/45 bg-emerald-500/12 px-1 font-mono text-[9px] font-semibold text-emerald-700 uppercase tracking-[0.06em] shadow-[0_0_10px_-2px_rgb(0_255_163/0.55)] dark:text-emerald-300"
    >
      new
    </span>
  );
}
