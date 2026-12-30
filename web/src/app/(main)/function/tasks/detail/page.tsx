"use client";

import * as React from "react";

import Link from "next/link";
import { useRouter, useSearchParams } from "next/navigation";

import {
  ArchiveIcon,
  ArrowLeftIcon,
  BrainIcon,
  BugIcon,
  CheckIcon,
  ChevronDownIcon,
  CircleAlertIcon,
  ClockIcon,
  PauseIcon,
  PlayIcon,
} from "lucide-react";
import { toast } from "sonner";

import { GoalRingGlyph, WorkerWaveGlyph } from "@/components/fx/animated-icons";
import { StatusBadge } from "@/components/status-badge";
import { TaskLLMProfileChain } from "@/components/task-llm-profile-chain";
import { Alert, AlertDescription, AlertTitle } from "@/components/ui/alert";
import {
  AlertDialog,
  AlertDialogAction,
  AlertDialogCancel,
  AlertDialogContent,
  AlertDialogDescription,
  AlertDialogFooter,
  AlertDialogHeader,
  AlertDialogTitle,
  AlertDialogTrigger,
} from "@/components/ui/alert-dialog";
import { Button } from "@/components/ui/button";
import {
  DropdownMenu,
  DropdownMenuContent,
  DropdownMenuItem,
  DropdownMenuTrigger,
} from "@/components/ui/dropdown-menu";
import {
  Popover,
  PopoverContent,
  PopoverDescription,
  PopoverHeader,
  PopoverTitle,
  PopoverTrigger,
} from "@/components/ui/popover";
import { Separator } from "@/components/ui/separator";
import { SidebarTrigger } from "@/components/ui/sidebar";
import { Spinner } from "@/components/ui/spinner";
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui/tabs";
import { Tooltip, TooltipContent, TooltipTrigger } from "@/components/ui/tooltip";
import { usePolling } from "@/hooks/use-polling";
import { api } from "@/lib/api";
import { computeTaskTiming } from "@/lib/task-timing";
import type { LLMProfile, Task } from "@/lib/types";

import { AssetsTab } from "./_tabs/assets-tab";
import { BroadcastTab } from "./_tabs/broadcast-tab";
import { BrowserTab } from "./_tabs/browser-tab";
import { CoverageGraphTab } from "./_tabs/coverage-graph-tab";
import { DeviceTab } from "./_tabs/device-tab";
import { FilesTab } from "./_tabs/files-tab";
import { FindingCasesSection } from "./_tabs/finding-cases";
import { FindingsTab } from "./_tabs/findings-tab";
import { GraphTab } from "./_tabs/graph-tab";
import { InterceptTab } from "./_tabs/intercept-tab";
import { OverviewTab } from "./_tabs/overview-tab";
import { RetestsTab } from "./_tabs/retests-tab";
import { SessionsTab } from "./_tabs/sessions-tab";

const PRIMARY_TABS = [
  { value: "sessions", label: "Sessions" },
  { value: "overview", label: "Overview" },
  { value: "graph", label: "Exploration" },
  { value: "findings", label: "Findings" },
  { value: "retests", label: "Follow-ups" },
  { value: "assets", label: "Assets" },
  { value: "coverage", label: "Coverage" },
  { value: "intercept", label: "Intercepts" },
];

const MORE_TABS = [
  { value: "broadcast", label: "Broadcast" },
  { value: "device", label: "Device" },
  { value: "browser", label: "Browser" },
  { value: "files", label: "Files" },
];

function taskProfileIDs(task: Task): string[] {
  if (task.llm_profile_ids && task.llm_profile_ids.length > 0) {
    return task.llm_profile_ids.map(String);
  }
  return task.llm_profile_id ? [String(task.llm_profile_id)] : [];
}

function fmtClockSeconds(sec: number): string {
  const s = Math.max(0, Math.floor(sec));
  const h = Math.floor(s / 3600);
  const m = Math.floor((s % 3600) / 60);
  const rem = s % 60;
  if (h > 0) {
    return `${h}h ${String(m).padStart(2, "0")}m ${String(rem).padStart(2, "0")}s`;
  }
  return `${m}m ${String(rem).padStart(2, "0")}s`;
}

function TaskLLMControl({ task, profiles, onUpdated }: { task: Task; profiles: LLMProfile[]; onUpdated: () => void }) {
  const [open, setOpen] = React.useState(false);
  const [profileIDs, setProfileIDs] = React.useState<string[]>(() => taskProfileIDs(task));
  const [activeProfileID, setActiveProfileID] = React.useState(
    task.active_llm_profile_id ? String(task.active_llm_profile_id) : (taskProfileIDs(task)[0] ?? ""),
  );
  const [saving, setSaving] = React.useState(false);
  const popoverContentRef = React.useRef<HTMLDivElement>(null);

  const chain = taskProfileIDs(task);
  const exhausted = task.llm_failover_state === "chain_exhausted";
  // The chain is editable in any state, terminal included: main agent chat still uses it after the task ends,
  // and a broken model must be replaceable or a finished task cannot continue.
  const terminal = ["done", "failed", "timeout"].includes(task.status);
  // A null active profile on an exhausted, non-empty chain is a persisted end
  // cursor. Keep the status display honest; choosing the first profile is only
  // the editor's reset draft and does not mean it is currently active.
  let activeID = chain[0] ?? "";
  if (exhausted) activeID = "";
  if (task.active_llm_profile_id) activeID = String(task.active_llm_profile_id);
  const activeProfile = profiles.find((profile) => profile.id === activeID);
  const currentLabel = exhausted
    ? "Profile chain exhausted"
    : (activeProfile?.name ?? (activeID ? `Profile #${activeID}` : "Using default"));
  const activeIndex = chain.indexOf(activeID);
  const backupCount = activeIndex >= 0 ? Math.max(0, chain.length - activeIndex - 1) : 0;
  const currentTitle = [currentLabel, activeProfile?.model, backupCount > 0 ? `${backupCount} backups` : ""]
    .filter(Boolean)
    .join(" · ");
  let editorDescription = "Reordering or switching profiles takes effect from the next LLM call.";
  if (terminal) editorDescription = "Task finished; changes only affect later main agent chats.";
  let saveLabel = "Save";
  if (exhausted) saveLabel = "Save and reset";
  if (saving) saveLabel = "Saving";

  const syncDraft = React.useCallback(() => {
    const next = taskProfileIDs(task);
    setProfileIDs(next);
    setActiveProfileID(task.active_llm_profile_id ? String(task.active_llm_profile_id) : (next[0] ?? ""));
  }, [task]);

  const handleOpenChange = (next: boolean) => {
    setOpen(next);
    if (next) syncDraft();
  };

  const handleProfileIDsChange = (next: string[]) => {
    setProfileIDs(next);
    setActiveProfileID((current) => (next.includes(current) ? current : (next[0] ?? "")));
  };

  const save = async () => {
    setSaving(true);
    try {
      const result = await api.updateTaskLLMProfiles(
        task.id,
        profileIDs.map(Number),
        activeProfileID ? Number(activeProfileID) : undefined,
      );
      if (result.switch_event) {
        toast.info(result.switch_event.summary, { id: `task-${task.id}-llm-${result.switch_event.seq}` });
      } else {
        toast.success(
          result.reopened_intents > 0
            ? `LLM profiles updated; ${result.reopened_intents} quota-blocked intents reopened`
            : "LLM profiles updated",
        );
      }
      setOpen(false);
      onUpdated();
    } catch (error) {
      toast.error("Update failed: " + (error as Error).message);
    } finally {
      setSaving(false);
    }
  };

  return (
    <Popover open={open} onOpenChange={handleOpenChange}>
      <PopoverTrigger asChild>
        <Button
          size="sm"
          variant={exhausted ? "destructive" : "outline"}
          aria-label={`Task LLM profile: ${currentLabel}`}
          title={currentTitle}
        >
          <BrainIcon data-icon="inline-start" />
          <span className="hidden max-w-36 truncate lg:inline">{currentLabel}</span>
          {backupCount > 0 && <span className="hidden text-muted-foreground xl:inline">+{backupCount}</span>}
        </Button>
      </PopoverTrigger>
      <PopoverContent ref={popoverContentRef} align="start" className="w-[min(28rem,calc(100vw-2rem))] gap-4 p-4">
        <PopoverHeader>
          <PopoverTitle>Task LLM profile chain</PopoverTitle>
          <PopoverDescription>{editorDescription}</PopoverDescription>
        </PopoverHeader>

        {exhausted && (
          <Alert variant="destructive">
            <CircleAlertIcon />
            <AlertTitle>Profile chain out of quota</AlertTitle>
            <AlertDescription>
              {task.llm_failover_reason ??
                "Every selected profile was judged out of quota. Saving the chain resets the failure state."}
            </AlertDescription>
          </Alert>
        )}

        <TaskLLMProfileChain
          profiles={profiles}
          value={profileIDs}
          onValueChange={handleProfileIDsChange}
          activeProfileId={activeProfileID}
          onActiveProfileChange={setActiveProfileID}
          inputId="task-llm-profiles"
          disabled={saving}
          portalContainer={popoverContentRef}
        />

        <div className="flex justify-end gap-2">
          <Button type="button" variant="outline" size="sm" onClick={() => setOpen(false)}>
            Close
          </Button>
          <Button type="button" size="sm" onClick={save} disabled={saving}>
            {saving && <Spinner data-icon="inline-start" />}
            {saveLabel}
          </Button>
        </div>
      </PopoverContent>
    </Popover>
  );
}

function TaskDetailInner() {
  const router = useRouter();
  const searchParams = useSearchParams();
  const id = searchParams.get("id") ?? "";
  const [task, setTask] = React.useState<Task | null>(null);
  const [paused, setPaused] = React.useState(false);
  const [loaded, setLoaded] = React.useState(false);
  const [tab, setTab] = React.useState("sessions");
  const [interceptPendingCount, setInterceptPendingCount] = React.useState(0);
  const [profiles, setProfiles] = React.useState<LLMProfile[]>([]);
  const [archiving, setArchiving] = React.useState(false);
  const [nowUnix, setNowUnix] = React.useState(() => Math.floor(Date.now() / 1000));
  const [extending, setExtending] = React.useState(false);

  async function quickExtend(seconds: number) {
    if (extending) return;
    setExtending(true);
    try {
      await api.extendTaskTimeout(id, { extend_seconds: seconds });
      toast.success(`Time budget extended by ${fmtClockSeconds(seconds)} (coordinator re-arms within ~30s)`);
      load();
    } catch (e) {
      toast.error("Extend failed: " + (e as Error).message);
    } finally {
      setExtending(false);
    }
  }

  React.useEffect(() => {
    // Intentional local tick: drives the elapsed-time clock display only, never fetches (FE-6 guard).
    const ticker = setInterval(() => {
      setNowUnix(Math.floor(Date.now() / 1000));
    }, 1000);
    return () => clearInterval(ticker);
  }, []);

  React.useEffect(() => {
    api
      .llmProfiles()
      .then(setProfiles)
      .catch(() => setProfiles([]));
  }, []);

  const loadInterceptCount = React.useCallback(() => {
    api
      .interceptTask(id)
      .then((rows) => {
        setInterceptPendingCount(rows.filter((r) => r.status === "pending").length);
      })
      .catch(() => {
        // Polling is best-effort; the next poll retries automatically.
      });
  }, [id]);

  React.useEffect(() => {
    loadInterceptCount();
  }, [loadInterceptCount]);

  usePolling(
    async (signal) => {
      if (signal.aborted) return;
      loadInterceptCount();
    },
    { intervalMs: 5000, immediate: false },
  );

  const taskLoadInFlight = React.useRef<string | null>(null);
  const statsInFlight = React.useRef<string | null>(null);
  const latestStatsRef = React.useRef<{
    id: string;
    engine_mode?: Task["engine_mode"];
    in_flight?: number;
    goals_total?: number;
    goals_met?: number;
    paused?: boolean;
  } | null>(null);
  const load = React.useCallback(() => {
    // Render the task as soon as the task row resolves. /api/stats performs a
    // traffic-index count that can block for tens of seconds on a cold cache;
    // gating the whole page on it leaves the detail view on "Loading..." even
    // though the task itself is available in milliseconds.
    if (taskLoadInFlight.current !== id) {
      taskLoadInFlight.current = id;
      api
        .task(id)
        .then((task) => {
          if (taskLoadInFlight.current !== id) return;
          // The task row does NOT carry engine_mode (computed by /api/stats), and
          // /api/stats often resolves faster (~3ms) than /api/tasks/{id} (~20ms) on
          // initial mount. Merge both any buffered stats and previous state so the
          // header never starts on or flaps back to "Idle".
          const buffered = latestStatsRef.current?.id === id ? latestStatsRef.current : null;
          setTask((prev) => {
            const base = prev && prev.id === id ? prev : null;
            return {
              ...task,
              engine_mode:
                task.engine_mode ??
                buffered?.engine_mode ??
                base?.engine_mode ??
                (task.status === "running" && !task.paused ? "exploring" : undefined),
              in_flight: buffered?.in_flight ?? task.in_flight ?? base?.in_flight,
              goals_total: buffered?.goals_total ?? task.goals_total ?? base?.goals_total,
              goals_met: buffered?.goals_met ?? task.goals_met ?? base?.goals_met,
            };
          });
          setPaused(buffered?.paused ?? task.paused ?? false);
        })
        .catch(() => {
          // Keep the last rendered task state during a transient poll failure.
        })
        .finally(() => {
          if (taskLoadInFlight.current === id) {
            taskLoadInFlight.current = null;
            setLoaded(true);
          }
        });
    }
    if (statsInFlight.current !== id) {
      statsInFlight.current = id;
      api
        .stats(id)
        .then((s) => {
          const at = s?.active_task;
          if (!at) return;
          const mode = s?.engine_mode ?? at.engine_mode;
          latestStatsRef.current = {
            id,
            engine_mode: mode,
            in_flight: at.in_flight,
            goals_total: at.goals_total,
            goals_met: at.goals_met,
            paused: at.paused,
          };
          setTask((prev) => {
            if (!prev || prev.id !== id) return prev;
            return {
              ...prev,
              in_flight: at.in_flight,
              goals_total: at.goals_total,
              goals_met: at.goals_met,
              engine_mode: mode,
              paused: at.paused,
            };
          });
          if (typeof at.paused === "boolean") setPaused(at.paused);
        })
        .catch(() => {
          // Stats are supplementary; their failure must never suppress the task body.
        })
        .finally(() => {
          statsInFlight.current = null;
        });
    }
  }, [id]);
  React.useEffect(() => {
    load();
  }, [load]);

  usePolling(
    async (signal) => {
      if (signal.aborted) return;
      load();
    },
    { intervalMs: 5000, immediate: false },
  );

  async function togglePause() {
    if (task && ["done", "failed", "timeout"].includes(task.status)) return;
    const next = !paused;
    try {
      await api.controlTask(id, next ? "pause" : "resume");
      setPaused(next);
      // Pull the banked active_seconds / paused_unix now instead of waiting for
      // the next poll so the frozen timer updates on the same click.
      load();
      toast.success(next ? "Exploration paused" : "Exploration resumed");
    } catch (e) {
      toast.error("Operation failed: " + (e as Error).message);
    }
  }

  async function archiveTask() {
    if (!task || archiving) return;
    setArchiving(true);
    try {
      await api.archiveTask(task.id);
      toast.success("Task queued for archive");
      router.push("/function/tasks");
    } catch (error) {
      toast.error(`Archive failed: ${(error as Error).message}`);
      setArchiving(false);
    }
  }

  if (!task) {
    return (
      <div className="flex flex-1 flex-col items-center justify-center gap-3 p-10 text-center">
        <p className="text-muted-foreground">
          {loaded ? `Task ${id} was deleted, archived, or does not exist` : "Loading..."}
        </p>
        {loaded && (
          <Button asChild variant="outline">
            <Link href="/function/tasks">
              <ArrowLeftIcon /> Back to tasks
            </Link>
          </Button>
        )}
      </div>
    );
  }

  const completed = task.status === "done";
  const terminal = ["done", "failed", "timeout"].includes(task.status);
  const archiveLifecycleEligible = terminal || paused || task.status === "paused";
  const canArchive = archiveLifecycleEligible && !task.archive_blocked_by_task_id;
  let archiveDisabledReason = task.queued ? "Queued tasks must be paused first" : "Running tasks must be paused first";
  if (archiveLifecycleEligible && task.archive_blocked_by_task_id) {
    archiveDisabledReason = `Task #${task.archive_blocked_by_task_id} (unarchived) inherits this task; archive the dependency first`;
  }
  const engineMode = paused
    ? "paused"
    : task.engine_mode === "stalled"
      ? "stalled"
      : !terminal && ((task.in_flight ?? 0) > 0 || task.engine_mode === "exploring")
        ? "exploring"
        : (task.engine_mode ?? "idle");
  let controlVariant: "default" | "secondary" | "outline" = "outline";
  let controlIcon = <PauseIcon data-icon="inline-start" />;
  let controlLabel = "Pause";
  if (terminal) {
    controlVariant = "secondary";
    controlIcon = <CheckIcon data-icon="inline-start" />;
    controlLabel = completed ? "Done" : "Ended";
  } else if (paused) {
    controlVariant = "default";
    controlIcon = <PlayIcon data-icon="inline-start" />;
    controlLabel = "Resume";
  }
  const archiveTrigger = (
    <Button
      size="icon-sm"
      variant="ghost"
      disabled={!canArchive || archiving}
      aria-label={canArchive ? "Archive task" : archiveDisabledReason}
    >
      {archiving ? <Spinner /> : <ArchiveIcon />}
    </Button>
  );

  const goalsMet = task.goals_met ?? 0;
  const goalsTotal = task.goals_total ?? 0;
  const goalsPct = goalsTotal > 0 ? Math.min(100, Math.round((goalsMet / goalsTotal) * 100)) : 0;
  const inFlight = task.in_flight ?? 0;
  const sev = task.findings ?? { critical: 0, high: 0, medium: 0, low: 0 };
  const totalFindings = sev.critical + sev.high + sev.medium + sev.low;
  const activeMore = MORE_TABS.find((item) => item.value === tab);

  const timeoutSec = task.timeout_seconds ?? 0;
  const { activeElapsedSec, remainingSec, budgetPctUsed } = computeTaskTiming(task, paused, nowUnix);

  return (
    <Tabs value={tab} onValueChange={setTab} className="flex flex-1 flex-col gap-0">
      {/* Top fixed area */}
      <header className="sticky top-0 z-10 flex flex-col gap-2 border-b bg-background/95 px-4 pt-2.5 pb-2 backdrop-blur transition-colors lg:px-6">
        <div className="flex flex-wrap items-center gap-2">
          <SidebarTrigger className="-ml-1" />
          <Button asChild variant="ghost" size="icon" className="size-7">
            <Link href="/function/tasks" aria-label="Back to tasks">
              <ArrowLeftIcon aria-hidden="true" />
            </Link>
          </Button>
          <h1 className="min-w-0 flex-1 truncate text-sm font-semibold" title={task.name || task.description}>
            {task.name || task.description}
          </h1>
          <code className="hidden rounded bg-muted px-1.5 py-0.5 font-mono text-xs text-muted-foreground sm:inline">
            {task.id}
          </code>
          <Separator orientation="vertical" className="mx-1 hidden h-4 sm:block" />
          <TaskLLMControl task={task} profiles={profiles} onUpdated={load} />
          <StatusBadge domain={terminal ? "task" : "engine"} value={terminal ? task.status : engineMode} dot />
          {canArchive ? (
            <AlertDialog>
              <AlertDialogTrigger asChild>{archiveTrigger}</AlertDialogTrigger>
              <AlertDialogContent>
                <AlertDialogHeader>
                  <AlertDialogTitle>Archive task #{task.id}?</AlertDialogTitle>
                  <AlertDialogDescription>
                    The task graph, related records, exclusive assets and traffic, work files, and LLM history are
                    compressed into cold storage. Restore from the "Archived" tab of the task list afterwards.
                  </AlertDialogDescription>
                </AlertDialogHeader>
                <AlertDialogFooter>
                  <AlertDialogCancel>Cancel</AlertDialogCancel>
                  <AlertDialogAction onClick={() => void archiveTask()}>Confirm archive</AlertDialogAction>
                </AlertDialogFooter>
              </AlertDialogContent>
            </AlertDialog>
          ) : (
            <Tooltip>
              <TooltipTrigger asChild>
                <span className="inline-flex">{archiveTrigger}</span>
              </TooltipTrigger>
              <TooltipContent>{archiveDisabledReason}</TooltipContent>
            </Tooltip>
          )}
          <Button size="sm" variant={controlVariant} onClick={togglePause} disabled={terminal}>
            {controlIcon}
            {controlLabel}
          </Button>
        </div>

        {/* Goal & Live Hunt Telemetry Strip */}
        <div className="flex flex-wrap items-center justify-between gap-2 text-xs">
          <p className="min-w-0 flex-1 truncate text-muted-foreground" title={task.goal}>
            {task.goal}
          </p>
          <div className="flex flex-wrap items-center gap-1.5">
            {/* Goals progress pill */}
            {goalsTotal > 0 && (
              <button
                type="button"
                onClick={() => setTab("overview")}
                className="group relative inline-flex items-center gap-1.5 overflow-hidden rounded-md border bg-card px-2 py-0.5 text-[11px] font-medium transition-colors hover:border-primary/40 hover:bg-accent/50"
                title={`Goals achieved: ${goalsMet} of ${goalsTotal} (${goalsPct}%) — click for Overview`}
              >
                <span
                  className="pointer-events-none absolute inset-y-0 left-0 bg-gradient-to-r from-emerald-400/20 via-teal-400/12 to-transparent shadow-[0_0_18px_-4px_rgb(0_255_163/0.4)] transition-all duration-500"
                  style={{ width: `${goalsPct}%` }}
                />
                <GoalRingGlyph met={goalsMet} total={goalsTotal} className="relative text-emerald-500" />
                <span className="relative tabular-nums">
                  Goals {goalsMet}/{goalsTotal}
                </span>
              </button>
            )}

            {/* Active workers pill */}
            <button
              type="button"
              onClick={() => setTab("sessions")}
              className="inline-flex items-center gap-1.5 rounded-md border bg-card px-2 py-0.5 text-[11px] font-medium transition-colors hover:border-primary/40 hover:bg-accent/50"
              title="Active workers executing intents — click for Sessions"
            >
              <WorkerWaveGlyph active={inFlight > 0} />
              <span className="tabular-nums">
                {inFlight} {inFlight === 1 ? "worker" : "workers"}
              </span>
            </button>

            {/* Severity findings pill */}
            <button
              type="button"
              onClick={() => setTab("findings")}
              className="inline-flex items-center gap-1.5 rounded-md border bg-card px-2 py-0.5 text-[11px] font-medium transition-colors hover:border-primary/40 hover:bg-accent/50"
              title="Confirmed findings by severity, click for Findings"
            >
              <BugIcon className="size-3 text-rose-500" />
              <span className="tabular-nums">{totalFindings}</span>
              {totalFindings > 0 && (
                <span className="inline-flex items-center gap-1 font-mono text-[10px]">
                  {sev.critical > 0 && (
                    <span className="rounded bg-rose-500/15 px-1 text-rose-600 shadow-[0_0_8px_-2px_rgb(255_56_96/0.6)] dark:text-rose-300">
                      {sev.critical}C
                    </span>
                  )}
                  {sev.high > 0 && (
                    <span className="rounded bg-orange-500/15 px-1 text-orange-600 shadow-[0_0_8px_-2px_rgb(255_122_24/0.55)] dark:text-orange-300">
                      {sev.high}H
                    </span>
                  )}
                  {sev.medium > 0 && (
                    <span className="rounded bg-amber-500/15 px-1 text-amber-600 shadow-[0_0_8px_-2px_rgb(255_154_61/0.5)] dark:text-amber-300">
                      {sev.medium}M
                    </span>
                  )}
                  {sev.low > 0 && (
                    <span className="rounded bg-cyan-500/15 px-1 text-cyan-700 shadow-[0_0_8px_-2px_rgb(34_211_238/0.45)] dark:text-cyan-300">
                      {sev.low}L
                    </span>
                  )}
                </span>
              )}
            </button>

            {/* Elapsed & wall-clock budget countdown pill */}
            <span
              className="inline-flex items-center gap-1.5 rounded-md border bg-card px-2 py-0.5 font-mono text-[11px] tabular-nums text-muted-foreground"
              title={
                timeoutSec > 0
                  ? `Elapsed ${fmtClockSeconds(activeElapsedSec)} · Wall-clock budget ${fmtClockSeconds(timeoutSec)}${
                      remainingSec !== null ? ` · Remaining ${fmtClockSeconds(remainingSec)}` : ""
                    }`
                  : `Active elapsed duration: ${fmtClockSeconds(activeElapsedSec)}`
              }
            >
              <ClockIcon className="size-3" />
              <span>{fmtClockSeconds(activeElapsedSec)}</span>
              {remainingSec !== null && !terminal && (
                <span
                  className={
                    remainingSec < 120
                      ? "font-semibold text-rose-500"
                      : remainingSec < 600
                        ? "font-semibold text-amber-500"
                        : "text-foreground/80"
                  }
                >
                  · -{fmtClockSeconds(remainingSec)}
                </span>
              )}
              {timeoutSec > 0 && remainingSec === null && (
                <span className="text-muted-foreground/80">/ {fmtClockSeconds(timeoutSec)}</span>
              )}
            </span>
            {!terminal && (
              <span
                className="inline-flex items-center gap-0.5"
                title="Extend this task's wall-clock budget (no restart; coordinator re-arms within ~30s)"
              >
                {[900, 1800, 3600].map((sec) => (
                  <button
                    key={sec}
                    type="button"
                    disabled={extending}
                    onClick={() => void quickExtend(sec)}
                    className="rounded border bg-card px-1.5 py-0.5 font-mono text-[10px] text-muted-foreground transition-colors hover:border-primary/40 hover:text-foreground disabled:opacity-50"
                  >
                    +{sec / 60}m
                  </button>
                ))}
              </span>
            )}
          </div>
        </div>

        {/* Tabs */}
        <div className="no-scrollbar min-w-0 overflow-x-auto">
          <div className="flex min-w-max items-center gap-1">
            <TabsList variant="default">
              {PRIMARY_TABS.map((t) => (
                <TabsTrigger key={t.value} value={t.value}>
                  {t.label}
                  {t.value === "findings" && totalFindings > 0 && (
                    <span className="ml-1.5 inline-flex h-4 min-w-[16px] items-center justify-center rounded-full bg-rose-500/15 px-1.5 font-mono text-[10px] font-semibold leading-none text-rose-600 shadow-[0_0_8px_-2px_rgb(255_56_96/0.65)] dark:text-rose-300">
                      {totalFindings > 99 ? "99+" : totalFindings}
                    </span>
                  )}
                  {t.value === "intercept" && interceptPendingCount > 0 && (
                    <span className="ml-1.5 inline-flex h-4 min-w-[16px] items-center justify-center rounded-full bg-gradient-to-r from-amber-400 to-orange-500 px-1 text-[10px] font-semibold leading-none text-white shadow-[0_0_10px_-2px_rgb(255_154_61/0.7)]">
                      {interceptPendingCount > 99 ? "99+" : interceptPendingCount}
                    </span>
                  )}
                </TabsTrigger>
              ))}
            </TabsList>
            <DropdownMenu>
              <DropdownMenuTrigger asChild>
                <Button variant={activeMore ? "secondary" : "ghost"} size="sm">
                  {activeMore ? activeMore.label : "More"}
                  <ChevronDownIcon data-icon="inline-end" aria-hidden="true" />
                </Button>
              </DropdownMenuTrigger>
              <DropdownMenuContent align="end">
                {MORE_TABS.map((t) => (
                  <DropdownMenuItem key={t.value} onSelect={() => setTab(t.value)}>
                    {t.label}
                  </DropdownMenuItem>
                ))}
              </DropdownMenuContent>
            </DropdownMenu>
          </div>
        </div>

        {/* Live wall-clock budget progress rail along the bottom of the header when a timeout is configured */}
        {budgetPctUsed !== null && (
          <div
            className="h-0.5 w-full overflow-hidden rounded-full bg-muted"
            title={`Time budget used: ${budgetPctUsed}%`}
          >
            <div
              className={`h-full transition-all duration-500 ${
                task.status === "timeout" || (remainingSec !== null && remainingSec < 120)
                  ? "bg-gradient-to-r from-rose-500 to-orange-400 shadow-[0_0_10px_-2px_rgb(255_56_96/0.7)]"
                  : remainingSec !== null && remainingSec < 600
                    ? "bg-gradient-to-r from-amber-400 to-yellow-300 shadow-[0_0_10px_-2px_rgb(255_176_32/0.65)]"
                    : "bg-gradient-to-r from-[var(--primary)] to-[var(--signal-2)] shadow-[0_0_10px_-2px_rgb(168_85_247/0.6)]"
              }`}
              style={{ width: `${budgetPctUsed}%` }}
            />
          </div>
        )}
      </header>

      {/* Tab content */}
      <div className="flex-1 p-4 lg:p-6">
        <TabsContent value="sessions" className="mt-0">
          <SessionsTab taskId={id} />
        </TabsContent>
        <TabsContent value="overview" className="mt-0">
          <OverviewTab taskId={id} />
        </TabsContent>
        <TabsContent value="graph" className="mt-0">
          <GraphTab taskId={id} />
        </TabsContent>
        <TabsContent value="broadcast" className="mt-0">
          <BroadcastTab taskId={id} />
        </TabsContent>
        <TabsContent value="findings" className="mt-0">
          <div className="flex flex-col gap-4">
            <FindingCasesSection taskId={id} />
            <FindingsTab taskId={id} />
          </div>
        </TabsContent>
        <TabsContent value="retests" className="mt-0">
          <RetestsTab key={id} taskId={id} />
        </TabsContent>
        <TabsContent value="assets" className="mt-0">
          <AssetsTab taskId={id} />
        </TabsContent>
        <TabsContent value="coverage" className="mt-0">
          <CoverageGraphTab taskId={id} coverageEnabled={task?.coverage_enabled !== false} />
        </TabsContent>
        <TabsContent value="intercept" className="mt-0">
          <InterceptTab taskId={id} />
        </TabsContent>
        <TabsContent value="device" className="mt-0">
          <DeviceTab taskId={id} taskStatus={task.status} onTaskControlChanged={load} />
        </TabsContent>
        <TabsContent value="browser" className="mt-0">
          <BrowserTab taskId={id} />
        </TabsContent>
        <TabsContent value="files" className="mt-0">
          <FilesTab taskId={id} />
        </TabsContent>
      </div>
    </Tabs>
  );
}

// useSearchParams must sit under a Suspense boundary for static export.
export default function TaskDetailPage() {
  return (
    <React.Suspense fallback={null}>
      <TaskDetailInner />
    </React.Suspense>
  );
}
