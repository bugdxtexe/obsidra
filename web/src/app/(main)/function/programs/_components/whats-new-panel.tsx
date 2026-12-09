"use client";

import * as React from "react";

import Link from "next/link";

import { toast } from "sonner";

import { Reveal } from "@/components/fx/reveal";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Label } from "@/components/ui/label";
import { Skeleton } from "@/components/ui/skeleton";
import { Switch } from "@/components/ui/switch";
import { ToggleGroup, ToggleGroupItem } from "@/components/ui/toggle-group";
import { api } from "@/lib/api";
import { platformLabel } from "@/lib/program-feed";
import { labelKey } from "@/lib/program-labels";
import {
  addedSourceLabel,
  DEFAULT_NEW_SINCE,
  describeNewGroup,
  formatAbsolute,
  formatAge,
  isNewSince,
  isWithinDay,
  NEW_ASSETS_BASELINE_NOTE,
  NEW_GROUP_LIMIT,
  NEW_GROUPS_FETCH_LIMIT,
  NEW_SINCE_OPTIONS,
  type NewSince,
  newAssetsCapNote,
  newAssetsEmptyMessage,
  newAssetsHeadline,
  newSinceLabel,
  orderNewAssetGroups,
  plural,
  readNewSince,
  SEVERITY_DOT,
  SEVERITY_SHORT,
  SEVERITY_TEXT,
  saveNewSince,
  severityPhrase,
  severityTone,
  visibleNewGroups,
} from "@/lib/program-new";
import type { NewAsset, NewAssetGroup, NewAssetsResponse } from "@/lib/types";
import { cn } from "@/lib/utils";

import { SubmissionBadge } from "./submission-badge";

const ERROR_TOAST_ID = "programs-new-assets-error";

function browserStorage(): Storage | null {
  try {
    return window.localStorage;
  } catch {
    return null;
  }
}

function AssetChip({ asset, now }: { asset: NewAsset; now: number }) {
  const tone = severityTone(asset.max_severity);
  const detail = [
    asset.asset_type,
    severityPhrase(tone),
    asset.eligible_for_bounty ? "bounty eligible" : "not bounty eligible",
  ].join(", ");
  const added = `Added ${formatAge(asset.added_at, now)}, ${addedSourceLabel(asset.added_source)}`;
  return (
    <li
      title={`${asset.identifier}\n${detail}\n${added}`}
      className="inline-flex min-w-0 max-w-full items-center gap-1.5 rounded-md border border-border bg-muted/30 px-1.5 py-0.5"
    >
      <span aria-hidden="true" className={cn("size-1.5 shrink-0 rounded-full", SEVERITY_DOT[tone])} />
      <span className="min-w-0 truncate font-mono text-[11px] text-foreground/90">{asset.identifier}</span>
      {tone !== "none" && (
        <span
          aria-hidden="true"
          className={cn("shrink-0 font-mono text-[9px] uppercase tracking-[0.06em]", SEVERITY_TEXT[tone])}
        >
          {SEVERITY_SHORT[tone]}
        </span>
      )}
      {asset.eligible_for_bounty && (
        <span
          aria-hidden="true"
          className="shrink-0 font-mono font-semibold text-[10px] text-emerald-700 dark:text-emerald-400"
        >
          $
        </span>
      )}
      <span className="sr-only">
        , {severityPhrase(tone)}
        {asset.eligible_for_bounty ? ", bounty eligible" : ""}
      </span>
    </li>
  );
}

function NewGroupRow({ group, now, index }: { group: NewAssetGroup; now: number; index: number }) {
  const view = describeNewGroup(group);
  const state = labelKey(group.submission_state);
  const live = isWithinDay(group.newest_at, now);
  return (
    <Reveal as="li" delay={Math.min(index, 8) * 40} className="py-3 first:pt-0 last:pb-0">
      <div className="flex flex-wrap items-center gap-x-2 gap-y-1">
        <span className="shrink-0 rounded border border-border px-1 font-mono text-[10px] text-muted-foreground">
          {platformLabel(group.platform)}
        </span>
        <Link
          href={`/function/programs/detail?id=${group.program_id}`}
          className="min-w-0 truncate font-medium text-sm hover:text-primary hover:underline"
        >
          {group.name}
        </Link>
        {/* A paused or closed program takes no reports, so its new assets say so up front. */}
        {(state === "paused" || state === "closed") && <SubmissionBadge state={group.submission_state} />}
        <time
          dateTime={group.newest_at}
          title={formatAbsolute(group.newest_at)}
          className={cn("ml-auto whitespace-nowrap text-xs", live ? "text-[var(--ion)]" : "text-muted-foreground")}
        >
          newest {formatAge(group.newest_at, now)}
        </time>
      </div>
      <p className="mt-1 flex flex-wrap gap-x-3 text-xs">
        <span>
          <span className="font-semibold text-emerald-700 tabular-nums dark:text-emerald-400">{group.count}</span> new{" "}
          {group.count === 1 ? "asset" : "assets"}
        </span>
        <span className="text-muted-foreground">
          <span
            className={cn(
              "tabular-nums",
              group.bounty_count > 0 && "font-semibold text-emerald-700 dark:text-emerald-400",
            )}
          >
            {group.bounty_count}
          </span>{" "}
          bounty eligible
        </span>
      </p>
      <ul aria-label={`Newest assets of ${group.name}`} className="mt-2 flex flex-wrap gap-1.5">
        {view.chips.map((asset) => (
          <AssetChip key={asset.id} asset={asset} now={now} />
        ))}
        {view.more > 0 && (
          <li className="inline-flex items-center px-1 font-mono text-[11px] text-muted-foreground">
            +{view.more} more
          </li>
        )}
      </ul>
    </Reveal>
  );
}

function PanelSkeleton() {
  return (
    <div className="space-y-4" aria-hidden="true">
      {[0, 1, 2].map((row) => (
        <div key={row} className="space-y-2">
          <Skeleton className="h-4 w-56" />
          <Skeleton className="h-3 w-40" />
          <Skeleton className="h-6 w-full max-w-md" />
        </div>
      ))}
    </div>
  );
}

function PanelError({ message, onRetry, busy }: { message: string; onRetry: () => void; busy: boolean }) {
  return (
    <div role="alert" className="flex flex-col items-start gap-2">
      <p className="font-medium text-sm">New assets could not be loaded</p>
      <p className="max-w-lg text-muted-foreground text-xs leading-relaxed">
        The request failed. Retry, and check the poll status above if it keeps failing.
      </p>
      <p className="font-mono text-[11px] text-muted-foreground">{message}</p>
      <Button size="sm" onClick={onRetry} disabled={busy}>
        Retry
      </Button>
    </div>
  );
}

interface WhatsNewPanelProps {
  /** The page's platform filter. Undefined means every platform. */
  platform: string | undefined;
  /** The page bumps this when the data may have changed: a refresh, a finished poll, a live alert. */
  refreshKey: number;
  now: number;
}

interface Query {
  since: NewSince;
  platform: string | undefined;
  bountyOnly: boolean;
}

function queryKey(query: Query): string {
  return `${query.since}|${query.platform ?? "all"}|${query.bountyOnly ? "bounty" : "any"}`;
}

export function WhatsNewPanel({ platform, refreshKey, now }: WhatsNewPanelProps) {
  const bountyId = React.useId();
  const listId = React.useId();
  const [since, setSince] = React.useState<NewSince>(DEFAULT_NEW_SINCE);
  const [sinceReady, setSinceReady] = React.useState(false);
  const [bountyOnly, setBountyOnly] = React.useState(false);
  const [answer, setAnswer] = React.useState<{ query: Query; result: NewAssetsResponse } | null>(null);
  const [loading, setLoading] = React.useState(true);
  const [error, setError] = React.useState<string | null>(null);
  const [expanded, setExpanded] = React.useState(false);
  const requestRef = React.useRef(0);
  const refreshRef = React.useRef(refreshKey);

  // localStorage is empty during the static prerender, so the saved window is read after hydration
  // and the first request waits for it instead of fetching a window the operator did not pick.
  React.useEffect(() => {
    setSince(readNewSince(browserStorage()));
    setSinceReady(true);
  }, []);

  const load = React.useCallback(async () => {
    const request = ++requestRef.current;
    const asked: Query = { since, platform, bountyOnly };
    setLoading(true);
    setError(null);
    try {
      const result = await api.programs.newAssets({
        since,
        platform,
        bounty: bountyOnly,
        limit: NEW_GROUPS_FETCH_LIMIT,
      });
      if (request !== requestRef.current) return;
      setAnswer({ query: asked, result });
    } catch (e) {
      if (request !== requestRef.current) return;
      const message = (e as Error).message;
      setError(message);
      toast.error(`Failed to load new assets: ${message}`, { id: ERROR_TOAST_ID });
    } finally {
      if (request === requestRef.current) setLoading(false);
    }
  }, [bountyOnly, platform, since]);

  React.useEffect(() => {
    if (sinceReady) void load();
  }, [load, sinceReady]);

  React.useEffect(() => {
    if (refreshRef.current === refreshKey) return;
    refreshRef.current = refreshKey;
    void load();
  }, [load, refreshKey]);

  function chooseSince(next: NewSince) {
    setSince(next);
    setExpanded(false);
    saveNewSince(browserStorage(), next);
  }

  // The list can hold the answer to an earlier window while a new one loads. It stays on screen,
  // dimmed and labelled with the window it answers, but not once that load has failed: those rows
  // would answer a question nobody is asking any more.
  const mismatch = answer !== null && queryKey(answer.query) !== queryKey({ since, platform, bountyOnly });
  const data = error !== null && mismatch ? null : (answer?.result ?? null);
  const asked = answer?.query ?? { since, platform, bountyOnly };
  const stale = loading && mismatch;
  const groups = React.useMemo(() => orderNewAssetGroups(data?.groups), [data]);
  const { shown } = visibleNewGroups(groups, expanded);

  let status = "";
  let body: React.ReactNode;
  if (!data && error) {
    body = <PanelError message={error} onRetry={() => void load()} busy={loading} />;
  } else if (!data || (groups.length === 0 && mismatch)) {
    status = "Loading new assets";
    body = <PanelSkeleton />;
  } else if (groups.length === 0) {
    const empty = newAssetsEmptyMessage(asked.since, asked.bountyOnly);
    status = empty;
    body = (
      <div className="space-y-1">
        <p className="font-medium text-sm">{empty}</p>
        <p className="text-muted-foreground text-xs">{NEW_ASSETS_BASELINE_NOTE}</p>
      </div>
    );
  } else {
    const headline = newAssetsHeadline(data.total_assets, data.total_programs);
    const qualifiers = [
      asked.platform ? platformLabel(asked.platform) : null,
      asked.bountyOnly ? "bounty eligible only" : null,
    ].filter((part): part is string => part !== null);
    const capNote = newAssetsCapNote(groups.length, data.total_programs);
    status = `${headline} in the last ${newSinceLabel(asked.since)}`;
    body = (
      <div>
        {error && (
          <div
            role="alert"
            className="mb-3 flex flex-wrap items-center gap-2 rounded-lg border border-amber-400/45 bg-amber-500/10 px-3 py-2 text-xs text-amber-800 shadow-[0_0_18px_-6px_rgb(255_154_61/0.5)] dark:text-amber-300"
          >
            <span>Showing the last result. The refresh failed: {error}</span>
            <Button size="xs" variant="outline" onClick={() => void load()} disabled={loading}>
              Retry
            </Button>
          </div>
        )}
        <p className="mb-3 text-xs">
          <span className="font-semibold">{headline}</span>
          <span className="text-muted-foreground">
            {" "}
            over the last {newSinceLabel(asked.since)}
            {qualifiers.length > 0 ? ` (${qualifiers.join(", ")})` : ""}
          </span>
        </p>
        <ul
          id={listId}
          aria-busy={stale}
          className={cn("divide-y divide-border/60 transition-opacity", stale && "opacity-60")}
        >
          {shown.map((group, index) => (
            <NewGroupRow key={group.program_id} group={group} now={now} index={index} />
          ))}
        </ul>
        {capNote && <p className="mt-3 text-muted-foreground text-xs">{capNote}</p>}
        {groups.length > NEW_GROUP_LIMIT && (
          <Button
            variant="ghost"
            size="sm"
            className="mt-2 -ml-2 text-muted-foreground"
            aria-expanded={expanded}
            aria-controls={listId}
            onClick={() => setExpanded((current) => !current)}
          >
            {expanded ? "Show fewer" : `Show all ${plural(groups.length, "program")}`}
          </Button>
        )}
      </div>
    );
  }

  return (
    <Card>
      <CardHeader>
        <div className="flex flex-wrap items-start justify-between gap-x-4 gap-y-3">
          <div className="min-w-0">
            <CardTitle role="heading" aria-level={2} className="text-sm">
              What&apos;s new
            </CardTitle>
            <CardDescription className="mt-1 text-xs">
              Assets added to a program&apos;s scope, newest program first.
            </CardDescription>
          </div>
          <div className="flex flex-wrap items-center gap-x-4 gap-y-2">
            <ToggleGroup
              type="single"
              value={since}
              onValueChange={(value) => {
                if (isNewSince(value)) chooseSince(value);
              }}
              variant="outline"
              size="sm"
              spacing={0}
              aria-label="Window for new assets"
            >
              {NEW_SINCE_OPTIONS.map((option) => (
                <ToggleGroupItem
                  key={option}
                  value={option}
                  title={`Last ${newSinceLabel(option)}`}
                  className="font-mono text-[11px] data-[state=on]:border-[var(--signal-line)] data-[state=on]:bg-[var(--signal-soft)] data-[state=on]:font-semibold data-[state=on]:text-[var(--signal)] max-md:h-11 max-md:min-w-11"
                >
                  {option}
                </ToggleGroupItem>
              ))}
            </ToggleGroup>
            <div className="flex items-center gap-2 max-md:min-h-11">
              <Switch id={bountyId} size="sm" checked={bountyOnly} onCheckedChange={setBountyOnly} />
              <Label htmlFor={bountyId} className="font-normal text-xs">
                Bounty only
              </Label>
            </div>
          </div>
        </div>
      </CardHeader>
      <CardContent>
        <p role="status" className="sr-only">
          {status}
        </p>
        {body}
      </CardContent>
    </Card>
  );
}
