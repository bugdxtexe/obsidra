"use client";

import * as React from "react";

import Link from "next/link";

import { InfoIcon, KeyRoundIcon, RadarIcon, RefreshCwIcon, SearchIcon } from "lucide-react";
import { toast } from "sonner";

import { CountUp } from "@/components/fx/count-up";
import { LiveDot } from "@/components/fx/live-dot";
import { Reveal } from "@/components/fx/reveal";
import { PageHeader } from "@/components/page-header";
import {
  AlertDialog,
  AlertDialogAction,
  AlertDialogCancel,
  AlertDialogContent,
  AlertDialogDescription,
  AlertDialogFooter,
  AlertDialogHeader,
  AlertDialogTitle,
} from "@/components/ui/alert-dialog";
import { Button } from "@/components/ui/button";
import { Card, CardAction, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { Field, FieldDescription, FieldGroup, FieldLabel } from "@/components/ui/field";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Select, SelectContent, SelectGroup, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { Sheet, SheetContent, SheetDescription, SheetFooter, SheetHeader, SheetTitle } from "@/components/ui/sheet";
import { Skeleton } from "@/components/ui/skeleton";
import { Spinner } from "@/components/ui/spinner";
import { Switch } from "@/components/ui/switch";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { usePolling } from "@/hooks/use-polling";
import { useProgramFeedArrivals } from "@/hooks/use-program-feed";
import { api } from "@/lib/api";
import { type SummaryTone, summaryItems } from "@/lib/program-new";
import type { HuntScore, PlatformStatus, Program, ProgramCounts, ProgramListResponse } from "@/lib/types";
import { cn } from "@/lib/utils";

import { NewProgramTag } from "./_components/new-program-tag";
import { SubmissionBadge } from "./_components/submission-badge";
import { WhatsNewPanel } from "./_components/whats-new-panel";

const PAGE_SIZE = 50;
const PLATFORM = "hackerone";

type StateFilter = "all" | "open" | "paused" | "closed";
type SortKey = "recent_change" | "name" | "score" | "newest" | "fresh";

// The list endpoint has no "never polled" flag, so the page reports what the poll
// state says instead of inferring that the platform is empty.

function fmtAbs(iso?: string | null): string {
  if (!iso) return "n/a";
  const date = new Date(iso);
  return Number.isNaN(date.getTime()) ? "n/a" : date.toLocaleString("en-US");
}

function fmtRel(iso?: string | null): string {
  if (!iso) return "never";
  const ms = Date.now() - new Date(iso).getTime();
  if (!Number.isFinite(ms)) return "never";
  const seconds = Math.max(0, Math.floor(ms / 1000));
  if (seconds < 60) return `${seconds}s ago`;
  const minutes = Math.floor(seconds / 60);
  if (minutes < 60) return `${minutes}m ago`;
  const hours = Math.floor(minutes / 60);
  if (hours < 24) return `${hours}h ago`;
  return `${Math.floor(hours / 24)}d ago`;
}

function fmtCountdown(iso: string | null | undefined, now: number): string {
  if (!iso) return "not scheduled";
  const target = new Date(iso).getTime();
  if (!Number.isFinite(target)) return "not scheduled";
  const seconds = Math.round((target - now) / 1000);
  if (seconds <= 0) return "due now";
  if (seconds < 60) return `in ${seconds}s`;
  const minutes = Math.round(seconds / 60);
  return minutes < 60 ? `in ${minutes}m` : `in ${Math.round(minutes / 60)}h`;
}

function fmtExpiry(iso: string | null | undefined, now: number): string {
  if (!iso) return "unknown";
  const target = new Date(iso).getTime();
  if (!Number.isFinite(target)) return "unknown";
  return target - now <= 0 ? "expired" : fmtCountdown(iso, now);
}

function pollLastResult(lastOk: boolean | null, running?: boolean, lastError?: string | null): string {
  // A round in flight is not a failure; and a platform with no credentials did not
  // fail, it was skipped — saying "failed" for either hides the real next action.
  if (running) return "running";
  if ((lastError ?? "").startsWith("no credentials configured")) return "not configured";
  if (lastOk === true) return "ok";
  if (lastOk === false) return "failed";
  return "not run";
}

function fmtCadence(seconds: number): string {
  if (!seconds || seconds < 60) return seconds ? `${seconds}s` : "off";
  const minutes = Math.round(seconds / 60);
  return minutes < 60 ? `${minutes}m` : `${Math.round(minutes / 60)}h`;
}

// A change inside 24 hours is live telemetry, so it reads in the ion tone.
function isRecentChange(iso: string, now: number): boolean {
  const time = new Date(iso).getTime();
  if (!Number.isFinite(time)) return false;
  return now - time <= 24 * 60 * 60 * 1000;
}

const SCORE_TONES: Record<string, string> = {
  prime: "border-[var(--signal-line)] bg-[var(--signal-soft)] text-[var(--signal)]",
  good: "border-emerald-400/40 bg-emerald-500/12 text-emerald-700 shadow-[0_0_12px_-2px_rgb(0_255_163/0.45)] dark:text-emerald-300",
  thin: "border-amber-400/45 bg-amber-500/12 text-amber-800 shadow-[0_0_12px_-2px_rgb(255_154_61/0.5)] dark:text-amber-300",
  cold: "border-slate-500/25 bg-slate-500/10 text-slate-700 dark:text-slate-300",
};

function ScoreBadge({ score }: { score?: HuntScore | null }) {
  if (!score?.band) {
    return (
      <span className="inline-flex items-center rounded-md border border-border bg-muted/40 px-1.5 py-0.5 font-mono text-[10px] text-muted-foreground">
        no score
      </span>
    );
  }
  return (
    <span
      className={cn(
        "inline-flex items-baseline gap-1 rounded-md border px-1.5 py-0.5 shadow-[inset_2px_0_0_currentColor]",
        SCORE_TONES[score.band] ?? SCORE_TONES.cold,
      )}
      title={`HuntScore ${score.value} out of 100, band ${score.band}`}
    >
      <CountUp value={score.value} duration={900} className="font-mono font-semibold text-[11px]" />
      <span className="font-mono text-[9px] uppercase tracking-[0.08em]">{score.band}</span>
    </span>
  );
}

// A tint appears only above zero, so colour always means something happened: new things read
// emerald, recent changes read ion. Zero stays neutral and is still printed.
const SUMMARY_TONES: Record<SummaryTone, string> = {
  new: "text-emerald-700 [text-shadow:0_0_10px_rgb(0_255_163/0.45)] dark:text-emerald-300",
  changed: "text-[var(--ion)]",
};

function SummaryStrip({ counts }: { counts: ProgramCounts }) {
  return (
    <dl className="flex flex-wrap items-stretch gap-x-6 gap-y-2.5 rounded-xl border bg-card px-4 py-3">
      {summaryItems(counts).map((item) => (
        <div key={item.key} className="flex min-w-0 flex-col gap-1">
          <dt className="eyebrow eyebrow-plain">{item.label}</dt>
          <dd className="flex items-baseline gap-1.5">
            <CountUp
              value={item.value}
              className={cn(
                "font-semibold text-[15px] tabular-nums leading-none",
                item.tone && SUMMARY_TONES[item.tone],
              )}
            />
            {item.hint && <span className="text-[10px] text-muted-foreground">{item.hint}</span>}
          </dd>
        </div>
      ))}
    </dl>
  );
}

function SummarySkeleton() {
  return (
    <div className="flex flex-wrap items-center gap-x-6 gap-y-2 rounded-xl border bg-card px-4 py-3">
      {["w-20", "w-16", "w-28", "w-32", "w-24"].map((width) => (
        <Skeleton key={width} className={cn("h-4", width)} />
      ))}
    </div>
  );
}

function PollStat({ label, value, title }: { label: string; value: string; title?: string }) {
  return (
    <div className="min-w-0">
      <dt className="font-mono text-[9px] text-muted-foreground uppercase tracking-[0.12em]">{label}</dt>
      <dd className="mt-0.5 truncate text-foreground/85 text-xs" title={title}>
        {value}
      </dd>
    </div>
  );
}

function PlatformPollCard({
  status,
  now,
  polling,
  onPoll,
}: {
  status: PlatformStatus;
  now: number;
  polling: string | null;
  onPoll: (platform: string) => void;
}) {
  const poll = status.poll;
  const busy = status.busy || polling === status.platform;
  const failed = poll.last_ok === false;
  const stats = [
    {
      label: "Last poll",
      value: status.running ? `running · started ${fmtRel(poll.last_started_at)}` : fmtRel(poll.last_finished_at),
      title: fmtAbs(poll.last_finished_at),
    },
    { label: "Next poll", value: fmtCountdown(poll.next_poll_at, now), title: fmtAbs(poll.next_poll_at) },
    { label: "Cadence", value: fmtCadence(poll.poll_interval_seconds) },
    {
      label: "Result",
      value: pollLastResult(poll.last_ok ?? null, status.running, poll.last_error),
      title: poll.last_error ?? undefined,
    },
    { label: "Programs", value: String(poll.programs_seen) },
    { label: "Scopes", value: String(poll.scopes_seen) },
  ];
  return (
    <div className="border-b last:border-b-0">
      <div className="flex flex-col gap-3 py-3 lg:flex-row lg:items-center">
        <div className="flex min-w-0 items-center gap-2 lg:w-[210px] lg:shrink-0">
          <span className="font-medium text-sm">{status.platform_display_name}</span>
          {busy ? (
            <span className="inline-flex items-center gap-1.5 rounded-md border border-[var(--signal-line)] bg-[var(--signal-soft)] px-1.5 py-0.5 font-mono text-[9px] text-[var(--signal)] uppercase tracking-[0.08em]">
              <span className="poll-eq" aria-hidden="true">
                <span />
                <span />
                <span />
                <span />
              </span>
              polling
            </span>
          ) : (
            <LiveDot tone={failed ? "amber" : "muted"} />
          )}
        </div>
        <dl className="grid min-w-0 flex-1 grid-cols-3 gap-x-4 gap-y-2 sm:grid-cols-6">
          {stats.map((stat) => (
            <PollStat key={stat.label} {...stat} />
          ))}
        </dl>
        <Button
          size="sm"
          variant="outline"
          className="w-fit shrink-0"
          disabled={busy}
          onClick={() => onPoll(status.platform)}
        >
          <RefreshCwIcon aria-hidden="true" />
          Poll now
        </Button>
      </div>
      {poll.last_error && (
        <p className="-mt-1 pb-3 text-[11px] text-amber-700 leading-relaxed [text-shadow:0_0_10px_rgb(255_154_61/0.35)] dark:text-amber-300">
          Last poll error: {poll.last_error}
        </p>
      )}
    </div>
  );
}

function CredentialsSheet({
  open,
  onOpenChange,
  status,
  now,
  onSaved,
}: {
  open: boolean;
  onOpenChange: (open: boolean) => void;
  status: PlatformStatus | null;
  now: number;
  onSaved: (poll: Record<string, PlatformStatus>) => void;
}) {
  const usernameId = React.useId();
  const tokenId = React.useId();
  const apiTokenId = React.useId();
  const publicOnlyId = React.useId();
  const [platform, setPlatform] = React.useState(PLATFORM);
  const [username, setUsername] = React.useState("");
  const [token, setToken] = React.useState("");
  const [apiToken, setApiToken] = React.useState("");
  const [publicOnly, setPublicOnly] = React.useState(false);
  const [saving, setSaving] = React.useState(false);
  const [removing, setRemoving] = React.useState(false);
  const [confirmRemove, setConfirmRemove] = React.useState(false);

  // The account name is returned by the API; the token never is, so it always
  // starts blank and is only sent when the operator types a new one.
  React.useEffect(() => {
    if (!open) return;
    setUsername(status?.username ?? "");
    setToken("");
    setApiToken("");
    setPublicOnly(false);
    setConfirmRemove(false);
  }, [open, status?.username]);

  async function save() {
    if (isBugcrowd) {
      if (!publicOnly && !apiToken.trim() && !token.trim() && !configured) {
        toast.error("Paste a Hacker API token or a legacy session cookie, or turn on public-only polling");
        return;
      }
    } else if (!username.trim() || !token.trim()) {
      toast.error("Enter the HackerOne account name and an API token");
      return;
    }
    setSaving(true);
    try {
      const result = await api.programs.saveCredentials({
        platform,
        username: username.trim(),
        token: token.trim(),
        api_token: isBugcrowd ? apiToken.trim() : undefined,
        public_only: isBugcrowd ? publicOnly : undefined,
      });
      setToken("");
      setApiToken("");
      onSaved(result.poll);
      onOpenChange(false);
      toast.success(result.poll_started ? "Credentials saved, a poll started" : "Credentials saved");
    } catch (e) {
      toast.error(`Failed to save credentials: ${(e as Error).message}`);
    } finally {
      setSaving(false);
    }
  }

  async function remove() {
    setRemoving(true);
    try {
      const result = await api.programs.clearCredentials(platform);
      onSaved(result.poll);
      setToken("");
      setApiToken("");
      setConfirmRemove(false);
      onOpenChange(false);
      toast.success("Credentials removed");
    } catch (e) {
      toast.error(`Failed to remove credentials: ${(e as Error).message}`);
    } finally {
      setRemoving(false);
    }
  }

  const configured = Boolean(status?.configured);
  const isHackenProof = platform === "hackenproof";
  const isBugcrowd = platform === "bugcrowd";

  return (
    <Sheet open={open} onOpenChange={onOpenChange}>
      <SheetContent side="right">
        <SheetHeader>
          <SheetTitle>
            {isHackenProof ? "HackenProof connection" : isBugcrowd ? "Bugcrowd connection" : "HackerOne credentials"}
          </SheetTitle>
          <SheetDescription>
            {isHackenProof
              ? "HackenProof programs are read through the HackenProof MCP server configured under System, MCP."
              : isBugcrowd
                ? "Bugcrowd programs, scope and briefs are read through the official Hacker API with an API token. A legacy session cookie is optional and only adds pending invitations and public statistics. Credentials are stored on the server and never returned by the API."
                : "The account name and API token are stored on the server. The token is never returned by the API, so it cannot be displayed again."}
          </SheetDescription>
        </SheetHeader>
        {isHackenProof ? (
          <div className="space-y-3 px-4">
            <div className="rounded-lg border bg-muted/30 p-3 text-xs leading-relaxed">
              <p className="font-medium text-foreground">How HackenProof is connected</p>
              <p className="mt-1.5 text-muted-foreground">
                The program poller reads program scope, rules and rewards by calling{" "}
                <span className="font-mono">get_program_info</span> on the HackenProof MCP server, with the program list
                coming from HackenProof&apos;s public sitemap. No account name or token is stored here.
              </p>
              <p className="mt-1.5 text-muted-foreground">
                {status?.configured
                  ? "The MCP server is configured and the poller uses it automatically."
                  : "No HackenProof MCP server is configured yet. Add one under System, MCP with url https://mcp.hackenproof.com/mcp and your dashboard API key as the X-Api-Key header."}
              </p>
            </div>
            <Button asChild size="sm" variant="outline" className="w-full">
              <Link href="/system/mcp">Open System, MCP</Link>
            </Button>
          </div>
        ) : (
          <FieldGroup className="px-4">
            <Field>
              <FieldLabel htmlFor={`${usernameId}-platform`}>Platform</FieldLabel>
              <Select value={platform} onValueChange={setPlatform} disabled={saving || removing}>
                <SelectTrigger id={`${usernameId}-platform`} aria-label="Platform">
                  <SelectValue />
                </SelectTrigger>
                <SelectContent>
                  <SelectGroup>
                    <SelectItem value={PLATFORM}>HackerOne</SelectItem>
                    <SelectItem value="hackenproof">HackenProof</SelectItem>
                    <SelectItem value="bugcrowd">Bugcrowd</SelectItem>
                  </SelectGroup>
                </SelectContent>
              </Select>
              <FieldDescription>
                HackerOne stores a username and token here; HackenProof reads through its MCP server; Bugcrowd uses a
                Hacker API token, with an optional legacy session cookie.
              </FieldDescription>
            </Field>
            <Field>
              <FieldLabel htmlFor={usernameId}>{isBugcrowd ? "Account label (optional)" : "Account name"}</FieldLabel>
              <Input
                id={usernameId}
                value={username}
                autoComplete="off"
                spellCheck={false}
                disabled={saving || removing}
                onChange={(e) => setUsername(e.target.value)}
                placeholder={isBugcrowd ? "you@example.com, shown as the credential hint" : "HackerOne username"}
              />
            </Field>
            {isBugcrowd && (
              <Field>
                <FieldLabel htmlFor={apiTokenId}>Hacker API token</FieldLabel>
                <Input
                  id={apiTokenId}
                  type="password"
                  autoComplete="off"
                  spellCheck={false}
                  disabled={saving || removing}
                  value={apiToken}
                  onChange={(e) => setApiToken(e.target.value)}
                  placeholder={
                    configured
                      ? "Paste a new API token to replace the stored one"
                      : "Token from bugcrowd.com/settings/api_credentials"
                  }
                />
                <FieldDescription>
                  Used for engagements, scope and briefs. Paste the value exactly as shown (it starts with
                  <span className="font-mono"> Token</span>). A new value replaces the stored one on save.
                </FieldDescription>
              </Field>
            )}
            <Field>
              <FieldLabel htmlFor={tokenId}>{isBugcrowd ? "Legacy session cookie (optional)" : "API token"}</FieldLabel>
              <Input
                id={tokenId}
                type="password"
                autoComplete="off"
                spellCheck={false}
                disabled={saving || removing}
                value={token}
                onChange={(e) => setToken(e.target.value)}
                placeholder={
                  isBugcrowd
                    ? configured
                      ? "Paste a new _bugcrowd_session to replace the stored one"
                      : "_bugcrowd_session value (optional)"
                    : configured
                      ? "Enter a new token to replace the stored one"
                      : "Token from your HackerOne account settings"
                }
              />
              <FieldDescription>
                {isBugcrowd
                  ? "Optional. Only needed for pending invitations and public statistics, which the Hacker API does not expose."
                  : "Read from your HackerOne account settings. A new token replaces the stored one on save."}
              </FieldDescription>
            </Field>
            {isBugcrowd && configured && (
              <p className="text-muted-foreground text-xs">
                Session {fmtExpiry(status?.poll.credential_expires_at, now)}
                {status?.poll.credential_expires_at ? ` (${fmtAbs(status.poll.credential_expires_at)})` : ""}. The
                poller refreshes this on the next session check.
              </p>
            )}
            {isBugcrowd && (
              <div className="flex items-center gap-2">
                <Switch
                  id={publicOnlyId}
                  size="sm"
                  checked={publicOnly}
                  onCheckedChange={setPublicOnly}
                  disabled={saving || removing}
                />
                <Label htmlFor={publicOnlyId} className="font-normal text-xs">
                  Poll public programs without credentials (legacy)
                </Label>
              </div>
            )}
          </FieldGroup>
        )}
        {!isHackenProof && (
          <SheetFooter className="flex-row flex-wrap justify-between gap-2 px-4">
            <Button
              variant="destructive"
              size="sm"
              disabled={!configured || saving || removing}
              onClick={() => setConfirmRemove(true)}
            >
              Remove
            </Button>
            <Button size="sm" disabled={saving || removing} onClick={() => void save()}>
              {saving ? <Spinner data-icon="inline-start" /> : null}
              {saving ? "Saving..." : "Save credentials"}
            </Button>
          </SheetFooter>
        )}
        <AlertDialog open={confirmRemove} onOpenChange={setConfirmRemove}>
          <AlertDialogContent>
            <AlertDialogHeader>
              <AlertDialogTitle>
                Remove the stored {isBugcrowd ? "Bugcrowd credentials" : "HackerOne credentials"}?
              </AlertDialogTitle>
              <AlertDialogDescription>
                Program polling stops until new credentials are saved. Programs and history already stored stay in the
                console.
              </AlertDialogDescription>
            </AlertDialogHeader>
            <AlertDialogFooter>
              <AlertDialogCancel disabled={removing}>Cancel</AlertDialogCancel>
              <AlertDialogAction
                disabled={removing}
                onClick={(event) => {
                  event.preventDefault();
                  void remove();
                }}
              >
                {removing ? "Removing..." : "Remove credentials"}
              </AlertDialogAction>
            </AlertDialogFooter>
          </AlertDialogContent>
        </AlertDialog>
      </SheetContent>
    </Sheet>
  );
}

// Table rows cannot wrap in a div-based Reveal (a div inside tbody is invalid
// HTML), so rows carry the raw .reveal class and flip to .is-in one frame after
// mount, which triggers the same entrance with a per-row animation delay.
function useRowsRevealed(): boolean {
  const [revealed, setRevealed] = React.useState(false);
  React.useEffect(() => {
    const frame = window.requestAnimationFrame(() => setRevealed(true));
    return () => window.cancelAnimationFrame(frame);
  }, []);
  return revealed;
}

// Assets really added inside the freshness window. A zero is printed, and only a non-zero count
// links to the program, where those assets are listed.
function FreshScopeCell({ program }: { program: Program }) {
  const fresh = program.fresh_scope;
  if (typeof fresh !== "number") return <span className="text-muted-foreground">n/a</span>;
  if (fresh === 0) return <span className="text-muted-foreground">0</span>;
  return (
    <Link
      href={`/function/programs/detail?id=${program.id}`}
      aria-label={`${fresh} new ${fresh === 1 ? "asset" : "assets"} in ${program.name}, open the program`}
      className="font-semibold text-emerald-700 hover:underline dark:text-emerald-400"
    >
      {fresh}
    </Link>
  );
}

function ProgramTable({ programs, now }: { programs: Program[]; now: number }) {
  const revealed = useRowsRevealed();
  return (
    <Table>
      <TableHeader>
        <TableRow>
          <TableHead>Program</TableHead>
          <TableHead>Platform</TableHead>
          <TableHead>Submission</TableHead>
          <TableHead>Bounty</TableHead>
          <TableHead className="text-right" title="Assets added in the last 7 days">
            New<span className="sr-only"> assets in the last 7 days</span>
          </TableHead>
          <TableHead className="text-right" title="Active scope entries">
            Assets<span className="sr-only"> in scope</span>
          </TableHead>
          <TableHead>Score</TableHead>
          <TableHead>Last change</TableHead>
        </TableRow>
      </TableHeader>
      <TableBody>
        {programs.map((program, index) => (
          <TableRow
            key={program.id}
            className={cn("reveal", revealed && "is-in")}
            style={{ animationDelay: `${Math.min(index, 10) * 30}ms` }}
          >
            <TableCell className="max-w-[22rem]">
              <Link
                href={`/function/programs/detail?id=${program.id}`}
                className="flex min-w-0 items-baseline gap-2 text-foreground hover:text-primary hover:underline"
              >
                <span className="truncate font-medium">{program.name}</span>
                {program.private && (
                  <span className="shrink-0 rounded border border-border px-1 font-mono text-[9px] text-muted-foreground uppercase tracking-[0.06em]">
                    private
                  </span>
                )}
                <NewProgramTag program={program} now={now} />
              </Link>
              <div className="truncate font-mono text-[11px] text-muted-foreground">{program.handle}</div>
            </TableCell>
            <TableCell className="font-mono text-[11px] text-muted-foreground">{program.platform}</TableCell>
            <TableCell>
              <SubmissionBadge state={program.submission_state} />
            </TableCell>
            <TableCell>
              <span
                className={cn(
                  "font-mono text-[10px]",
                  program.offers_bounties ? "text-emerald-700 dark:text-emerald-400" : "text-muted-foreground",
                )}
              >
                {program.offers_bounties ? "bounties" : "none"}
              </span>
            </TableCell>
            <TableCell className="text-right tabular-nums">
              <FreshScopeCell program={program} />
            </TableCell>
            <TableCell className="text-right text-muted-foreground tabular-nums">
              {typeof program.scope_total === "number" ? program.scope_total : "n/a"}
            </TableCell>
            <TableCell>
              <ScoreBadge score={program.score} />
            </TableCell>
            <TableCell className="whitespace-nowrap text-muted-foreground text-xs">
              {program.last_change_at ? (
                <span
                  title={fmtAbs(program.last_change_at)}
                  className={cn(isRecentChange(program.last_change_at, now) && "text-[var(--ion)]")}
                >
                  {fmtRel(program.last_change_at)}
                </span>
              ) : (
                <span className="text-muted-foreground">no change recorded</span>
              )}
            </TableCell>
          </TableRow>
        ))}
      </TableBody>
    </Table>
  );
}

export default function ProgramsPage() {
  const bountyId = React.useId();
  const freshId = React.useId();

  const [data, setData] = React.useState<ProgramListResponse | null>(null);
  const [rows, setRows] = React.useState<Program[]>([]);
  const [hasMore, setHasMore] = React.useState(false);
  const [loading, setLoading] = React.useState(true);
  const [loadingMore, setLoadingMore] = React.useState(false);
  const [loadFailed, setLoadFailed] = React.useState(false);
  const [search, setSearch] = React.useState("");
  const [query, setQuery] = React.useState("");
  const [stateFilter, setStateFilter] = React.useState<StateFilter>("all");
  const [platformFilter, setPlatformFilter] = React.useState("all");
  const [bountiesOnly, setBountiesOnly] = React.useState(false);
  const [freshOnly, setFreshOnly] = React.useState(false);
  // Programs with really added assets first: "recent change" is only meaningful once a change has
  // been recorded, and on a fresh instance nothing has one, which left the list alphabetical.
  const [sort, setSort] = React.useState<SortKey>("fresh");
  const [now, setNow] = React.useState(() => Date.now());
  const [polling, setPolling] = React.useState<string | null>(null);
  const [credentialsOpen, setCredentialsOpen] = React.useState(false);
  // Bumped whenever the data behind "What's new" may have changed, so the panel reloads itself.
  const [newRefresh, setNewRefresh] = React.useState(0);

  const rowsRef = React.useRef<Program[]>([]);
  rowsRef.current = rows;
  const requestRef = React.useRef(0);

  React.useEffect(() => {
    const timer = window.setTimeout(() => setQuery(search.trim()), 300);
    return () => window.clearTimeout(timer);
  }, [search]);

  // Keeps the relative "last poll" labels and the next-poll countdown moving
  // without polling the backend for them.
  // Intentional local tick: re-renders relative-time labels only, never fetches (FE-6 guard).
  React.useEffect(() => {
    const timer = window.setInterval(() => setNow(Date.now()), 10000);
    return () => window.clearInterval(timer);
  }, []);

  const load = React.useCallback(
    async (mode: "reset" | "more") => {
      const request = ++requestRef.current;
      if (mode === "reset") setLoading(true);
      else setLoadingMore(true);
      try {
        const result = await api.programs.list({
          query,
          platform: platformFilter === "all" ? undefined : platformFilter,
          state: stateFilter,
          bounties: bountiesOnly,
          fresh: freshOnly,
          sort,
          limit: PAGE_SIZE,
          offset: mode === "reset" ? 0 : rowsRef.current.length,
        });
        if (request !== requestRef.current) return;
        setData(result);
        setRows((current) => (mode === "reset" || !current ? result.programs : [...current, ...result.programs]));
        setHasMore(result.programs.length >= PAGE_SIZE);
        setLoadFailed(false);
      } catch (e) {
        if (request !== requestRef.current) return;
        toast.error(`Failed to load programs: ${(e as Error).message}`);
        setLoadFailed(true);
      } finally {
        if (request === requestRef.current) {
          setLoading(false);
          setLoadingMore(false);
        }
      }
    },
    [bountiesOnly, freshOnly, platformFilter, query, sort, stateFilter],
  );

  React.useEffect(() => {
    void load("reset");
  }, [load]);

  const statuses = React.useMemo(() => {
    if (!data) return [];
    const keys = data.platforms.length > 0 ? data.platforms : Object.keys(data.poll);
    return keys.map((key) => data.poll[key]).filter((status): status is PlatformStatus => Boolean(status));
  }, [data]);

  const primaryStatus = statuses.find((status) => status.platform === PLATFORM) ?? statuses[0] ?? null;
  const busy = statuses.some((status) => status.busy) || polling !== null;

  // A running poll finishes in the background; refresh the inventory while one
  // is in flight instead of asking the operator to reload.
  usePolling(
    async (signal) => {
      if (signal.aborted) return;
      await load("reset");
    },
    { intervalMs: 5000, enabled: busy },
  );

  // A poll that just finished may have added assets, so the news panel reloads when busy ends.
  const wasBusy = React.useRef(false);
  React.useEffect(() => {
    if (wasBusy.current && !busy) setNewRefresh((key) => key + 1);
    wasBusy.current = busy;
  }, [busy]);

  // The live feed already told the operator that something arrived. Reloading what this page
  // shows keeps the toast and the page in agreement.
  const arrivals = useProgramFeedArrivals();
  const arrivalsRef = React.useRef(arrivals);
  React.useEffect(() => {
    if (arrivalsRef.current === arrivals) return;
    arrivalsRef.current = arrivals;
    void load("reset");
    setNewRefresh((key) => key + 1);
  }, [arrivals, load]);

  function refreshAll() {
    void load("reset");
    setNewRefresh((key) => key + 1);
  }

  async function pollNow(platform: string) {
    setPolling(platform);
    try {
      await api.programs.poll(platform);
      toast.success("Poll started");
      await load("reset");
    } catch (e) {
      const message = (e as Error).message;
      if (/already running|409/i.test(message)) toast.info("A poll is already running");
      else toast.error(`Failed to start a poll: ${message}`);
    } finally {
      setPolling(null);
    }
  }

  function applySavedPoll(poll: Record<string, PlatformStatus>) {
    setData((current) => (current ? { ...current, poll } : current));
  }

  function clearFilters() {
    setSearch("");
    setQuery("");
    setStateFilter("all");
    setPlatformFilter("all");
    setBountiesOnly(false);
    setFreshOnly(false);
  }

  const total = data?.counts.total ?? 0;
  const hasFilters = query !== "" || stateFilter !== "all" || platformFilter !== "all" || bountiesOnly || freshOnly;
  // With no programs tracked, or a failed first read, the cards below already explain the page.
  const showNew = !(data && total === 0) && !(loadFailed && !data);
  const noCredentials = primaryStatus ? !primaryStatus.configured : false;

  let programList: React.ReactNode;
  if (loading && rows.length === 0) {
    programList = (
      <div className="space-y-2 p-4">
        {[0, 1, 2, 3, 4].map((row) => (
          <Skeleton key={row} className="h-8 w-full" />
        ))}
      </div>
    );
  } else if (rows.length === 0) {
    programList = (
      <div className="flex flex-col items-start gap-2 p-6 text-muted-foreground text-xs">
        <p>{freshOnly ? "No programs with new assets match these filters." : "No programs match these filters."}</p>
        {freshOnly && <p>Assets that existed when tracking began are not counted as new.</p>}
        {hasFilters && (
          <Button size="sm" variant="outline" onClick={clearFilters}>
            Clear filters
          </Button>
        )}
      </div>
    );
  } else {
    programList = <ProgramTable programs={rows} now={now} />;
  }

  const emptyState = (
    <Card>
      <CardContent className="flex flex-col gap-3 py-8 sm:items-center sm:text-center">
        <span className="flex size-8 items-center justify-center rounded-lg bg-muted text-muted-foreground">
          <RadarIcon className="size-4" aria-hidden="true" />
        </span>
        <div className="max-w-xl space-y-1.5">
          <p className="font-medium text-sm">No programs tracked yet</p>
          <p className="text-muted-foreground text-xs leading-relaxed">
            This instance has not completed a program poll, or no platform credentials are stored. Add a platform's
            credentials and run a poll. Programs, their scope and history appear after the first full round.
          </p>
        </div>
        <div className="flex flex-wrap gap-2">
          <Button size="sm" onClick={() => setCredentialsOpen(true)}>
            <KeyRoundIcon aria-hidden="true" />
            Set credentials
          </Button>
          <Button size="sm" variant="outline" disabled={busy} onClick={() => void pollNow(PLATFORM)}>
            {busy ? <Spinner data-icon="inline-start" /> : <RefreshCwIcon aria-hidden="true" />}
            Poll now
          </Button>
        </div>
        {noCredentials && (
          <p className="text-[11px] text-amber-800 dark:text-amber-300">
            No credentials are stored, so a poll cannot read anything yet.
          </p>
        )}
      </CardContent>
    </Card>
  );

  const failureState = (
    <Card>
      <CardContent className="flex flex-col items-start gap-3 py-8">
        <p className="font-medium text-sm">The program list could not be read</p>
        <p className="max-w-lg text-muted-foreground text-xs leading-relaxed">
          The request failed. Retry, and check the poll state above if it keeps failing.
        </p>
        <Button size="sm" onClick={() => void load("reset")} disabled={loading}>
          Retry
        </Button>
      </CardContent>
    </Card>
  );

  let mainContent: React.ReactNode;
  if (data && total === 0) {
    mainContent = emptyState;
  } else if (loadFailed && !data) {
    mainContent = failureState;
  } else {
    mainContent = (
      <Card>
        <CardContent className="space-y-3 p-4">
          <div className="flex flex-wrap items-center gap-2">
            <div className="relative min-w-0 flex-1 sm:max-w-xs">
              <SearchIcon
                className="pointer-events-none absolute top-1/2 left-2.5 size-3.5 -translate-y-1/2 text-muted-foreground"
                aria-hidden="true"
              />
              <Input
                value={search}
                onChange={(e) => setSearch(e.target.value)}
                placeholder="Search name or handle"
                aria-label="Search programs"
                className="pl-8"
              />
            </div>
            <Select value={platformFilter} onValueChange={setPlatformFilter}>
              <SelectTrigger aria-label="Platform" className="w-[10.5rem]">
                <SelectValue />
              </SelectTrigger>
              <SelectContent>
                <SelectGroup>
                  <SelectItem value="all">All platforms</SelectItem>
                  <SelectItem value="hackerone">HackerOne</SelectItem>
                  <SelectItem value="hackenproof">HackenProof</SelectItem>
                  <SelectItem value="bugcrowd">Bugcrowd</SelectItem>
                </SelectGroup>
              </SelectContent>
            </Select>
            <Select value={stateFilter} onValueChange={(value) => setStateFilter(value as StateFilter)}>
              <SelectTrigger aria-label="Submission state" className="w-[9.5rem]">
                <SelectValue />
              </SelectTrigger>
              <SelectContent>
                <SelectGroup>
                  <SelectItem value="all">All states</SelectItem>
                  <SelectItem value="open">Open</SelectItem>
                  <SelectItem value="paused">Paused</SelectItem>
                  <SelectItem value="closed">Closed</SelectItem>
                </SelectGroup>
              </SelectContent>
            </Select>
            <div className="flex items-center gap-2 max-md:min-h-11">
              <Switch id={bountyId} size="sm" checked={bountiesOnly} onCheckedChange={setBountiesOnly} />
              <Label htmlFor={bountyId} className="font-normal text-xs">
                Bounties only
              </Label>
            </div>
            <div className="flex items-center gap-2 max-md:min-h-11">
              <Switch id={freshId} size="sm" checked={freshOnly} onCheckedChange={setFreshOnly} />
              <Label htmlFor={freshId} className="font-normal text-xs">
                Has new assets
              </Label>
            </div>
            <Select value={sort} onValueChange={(value) => setSort(value as SortKey)}>
              <SelectTrigger aria-label="Sort programs" className="w-[10.5rem]">
                <SelectValue />
              </SelectTrigger>
              <SelectContent>
                <SelectGroup>
                  <SelectItem value="recent_change">Recent change</SelectItem>
                  <SelectItem value="name">Name</SelectItem>
                  <SelectItem value="score">HuntScore</SelectItem>
                  <SelectItem value="newest">Newest first seen</SelectItem>
                  <SelectItem value="fresh">Most new assets</SelectItem>
                </SelectGroup>
              </SelectContent>
            </Select>
          </div>

          <div className="overflow-x-auto rounded-lg border">{programList}</div>

          <div className="flex flex-wrap items-center justify-between gap-2">
            <p className="font-mono text-[10px] text-muted-foreground uppercase tracking-[0.1em]">
              {rows.length} shown{hasMore ? " of more" : ""}
              {hasFilters ? " matching filters" : ""}
            </p>
            {hasMore && (
              <Button size="sm" variant="outline" disabled={loadingMore} onClick={() => void load("more")}>
                {loadingMore ? <Spinner data-icon="inline-start" /> : null}
                {loadingMore ? "Loading..." : "Load more"}
              </Button>
            )}
          </div>
        </CardContent>
      </Card>
    );
  }

  return (
    <div className="flex flex-1 flex-col gap-4 md:gap-6">
      <Reveal delay={0}>
        <PageHeader
          size="compact"
          eyebrow="Assets / Programs"
          title="Programs"
          accent="monitor"
          description="Programs this instance tracks across HackerOne and HackenProof, with scope freshness and poll status."
          actions={
            <Button size="sm" variant="outline" onClick={refreshAll} disabled={loading}>
              <RefreshCwIcon className={loading ? "animate-spin" : undefined} aria-hidden="true" />
              Refresh
            </Button>
          }
        />
      </Reveal>

      <Reveal delay={60}>{data ? <SummaryStrip counts={data.counts} /> : <SummarySkeleton />}</Reveal>

      <Reveal delay={120}>
        <Card size="sm">
          <CardHeader className="py-3">
            <CardTitle className="flex items-center gap-2 text-sm">
              <InfoIcon className="size-3.5 text-muted-foreground" aria-hidden="true" />
              Poll status
            </CardTitle>
            <CardAction>
              <Button size="sm" variant="ghost" onClick={() => setCredentialsOpen(true)}>
                <KeyRoundIcon aria-hidden="true" />
                Credentials
              </Button>
            </CardAction>
          </CardHeader>
          <CardContent className="pt-0">
            {statuses.length > 0 &&
              statuses.map((status) => (
                <PlatformPollCard
                  key={status.platform}
                  status={status}
                  now={now}
                  polling={polling}
                  onPoll={(platform) => void pollNow(platform)}
                />
              ))}
            {statuses.length === 0 && loading && <Skeleton className="h-16 w-full" />}
            {statuses.length === 0 && !loading && (
              <p className="py-3 text-muted-foreground text-xs">
                No platform poll state was returned.{" "}
                {loadFailed ? "The last request failed." : "Polling may not be configured on the server."}
              </p>
            )}
          </CardContent>
        </Card>
      </Reveal>

      {showNew && (
        <Reveal delay={180}>
          <WhatsNewPanel
            platform={platformFilter === "all" ? undefined : platformFilter}
            refreshKey={newRefresh}
            now={now}
          />
        </Reveal>
      )}

      {mainContent}

      <CredentialsSheet
        open={credentialsOpen}
        onOpenChange={setCredentialsOpen}
        status={primaryStatus}
        now={now}
        onSaved={(poll) => {
          applySavedPoll(poll);
          void load("reset");
        }}
      />
    </div>
  );
}
