"use client";

import type * as React from "react";

import Link from "next/link";

import { ArrowUpRightIcon, Loader2Icon } from "lucide-react";

import { Reveal } from "@/components/fx/reveal";
import { Button } from "@/components/ui/button";
import { relativeTime } from "@/lib/hunt-board";
import type { ProgramBoardRow } from "@/lib/types";
import { cn } from "@/lib/utils";

import { ScoreBadge, SubmissionBadge } from "./badges";
import { FreshAssets } from "./fresh-assets";
import { InsightPanel } from "./insight-panel";
import { ScoreFactors } from "./score-factors";

function fmtAbs(iso?: string | null): string {
  if (!iso) return "n/a";
  const date = new Date(iso);
  return Number.isNaN(date.getTime()) ? "n/a" : date.toLocaleString("en-US");
}

interface BoardRowItemProps {
  row: ProgramBoardRow;
  rank: number;
  delay: number;
  days: number;
  /** A usable LLM profile exists, so analysis can be requested. */
  llmReady: boolean;
  /** Id of the element that explains why analysis is unavailable. */
  unavailableHintId: string;
  /** An analysis of this program is running now. */
  busy: boolean;
  onAnalyze: (row: ProgramBoardRow) => void;
}

/** One program on the board: its verdict when it has one, the facts, the new assets and the score. */
export function BoardRowItem({
  row,
  rank,
  delay,
  days,
  llmReady,
  unavailableHintId,
  busy,
  onAnalyze,
}: BoardRowItemProps) {
  const freshBountyPct =
    row.fresh_scope > 0 ? Math.min(100, Math.max(0, Math.round((row.fresh_bounty_scope / row.fresh_scope) * 100))) : 0;
  const freshRestPct = 100 - freshBountyPct;
  const insight = row.insight ?? null;

  return (
    <Reveal as="li" delay={delay} className="rounded-xl border bg-card p-4">
      <div className="flex flex-wrap items-start justify-between gap-3">
        <div className="flex min-w-0 items-start gap-3">
          <span
            className={cn(
              "mt-0.5 w-6 shrink-0 font-mono tabular-nums",
              rank <= 3 ? "text-[var(--signal)] text-sm" : "text-[11px] text-muted-foreground",
            )}
          >
            <span className="sr-only">Rank </span>
            {rank}
          </span>
          <div className="min-w-0">
            <Link
              href={`/function/programs/detail?id=${row.id}`}
              className="inline-flex min-w-0 items-center gap-1 font-medium text-sm hover:text-primary hover:underline"
            >
              <span className="truncate">{row.name}</span>
              <ArrowUpRightIcon className="size-3 shrink-0 text-muted-foreground" aria-hidden="true" />
            </Link>
            <div className="truncate font-mono text-[11px] text-muted-foreground">
              {row.handle} on <span className="text-[var(--ion)]">{row.platform}</span>
            </div>
          </div>
        </div>
        <div className="flex flex-wrap items-center gap-2">
          <ScoreBadge score={row.score} />
          <SubmissionBadge state={row.submission_state} />
        </div>
      </div>

      {insight ? (
        <InsightPanel insight={insight} programName={row.name} busy={busy} onReanalyze={() => onAnalyze(row)} />
      ) : (
        <div className="mt-3 flex flex-wrap items-center justify-between gap-2 rounded-lg border border-dashed px-3 py-2">
          <p className="text-[11px] text-muted-foreground">
            Not analyzed yet.{llmReady ? "" : " Analysis needs a usable LLM profile."}
          </p>
          <Button
            size="xs"
            variant="outline"
            onClick={() => onAnalyze(row)}
            disabled={!llmReady || busy}
            aria-busy={busy}
            aria-label={`Analyze ${row.name} with the LLM`}
            aria-describedby={llmReady ? undefined : unavailableHintId}
          >
            {busy && <Loader2Icon className="animate-spin" aria-hidden="true" />}
            {busy ? "Analyzing" : "Analyze"}
          </Button>
        </div>
      )}

      <dl className="mt-3 grid grid-cols-2 gap-x-4 gap-y-3 sm:grid-cols-4">
        <div>
          <dt className="font-mono text-[9px] text-muted-foreground uppercase tracking-[0.12em]">New assets</dt>
          <dd
            className={cn(
              "mt-0.5 font-semibold text-sm tabular-nums",
              row.fresh_scope > 0 ? "text-[var(--signal)]" : "text-foreground",
            )}
          >
            {row.fresh_scope}
          </dd>
          <dd className="text-[10px] text-muted-foreground">
            <span className={cn(row.fresh_bounty_scope > 0 && "font-medium text-emerald-700 dark:text-emerald-400")}>
              {row.fresh_bounty_scope}
            </span>{" "}
            bounty eligible
          </dd>
          {row.fresh_scope > 0 && (
            <dd className="mt-1.5">
              <span aria-hidden="true" className="flex h-1 gap-0.5 overflow-hidden rounded-full bg-muted">
                <span
                  className="bar-fill-x progress-shimmer h-full rounded-full bg-gradient-to-r from-emerald-400 to-teal-300 shadow-[0_0_8px_rgb(0_255_163/0.5)]"
                  style={{ "--bar-w": `${freshBountyPct}%` } as React.CSSProperties}
                />
                <span
                  className="bar-fill-x h-full rounded-full bg-[var(--signal)]"
                  style={{ "--bar-w": `${freshRestPct}%`, "--bar-delay": "80ms" } as React.CSSProperties}
                />
              </span>
            </dd>
          )}
        </div>
        <div>
          <dt className="font-mono text-[9px] text-muted-foreground uppercase tracking-[0.12em]">Total scope</dt>
          <dd className="mt-0.5 text-sm tabular-nums">{row.total_scope}</dd>
          <dd className="text-[10px] text-muted-foreground">active entries</dd>
        </div>
        <div>
          <dt className="font-mono text-[9px] text-muted-foreground uppercase tracking-[0.12em]">Last change</dt>
          <dd className="mt-0.5 text-sm" title={fmtAbs(row.last_change_at)}>
            {relativeTime(row.last_change_at)}
          </dd>
          <dd className="text-[10px] text-muted-foreground">first seen {relativeTime(row.first_seen_at)}</dd>
        </div>
        <div>
          <dt className="font-mono text-[9px] text-muted-foreground uppercase tracking-[0.12em]">Bounties</dt>
          <dd className={cn("mt-0.5 text-sm", row.offers_bounties ? "" : "text-muted-foreground")}>
            {row.offers_bounties ? "offered" : "none"}
          </dd>
          <dd className="text-[10px] text-muted-foreground">{row.private ? "private program" : "public program"}</dd>
        </div>
      </dl>

      <FreshAssets assets={row.fresh_assets ?? []} total={row.fresh_scope} days={days} />
      <ScoreFactors score={row.score} />
    </Reveal>
  );
}
