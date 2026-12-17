"use client";

import * as React from "react";

import Link from "next/link";

import {
  DndContext,
  type DragEndEvent,
  DragOverlay,
  type DragStartEvent,
  KeyboardSensor,
  PointerSensor,
  useDraggable,
  useDroppable,
  useSensor,
  useSensors,
} from "@dnd-kit/core";
import {
  ArchiveIcon,
  ArrowDownIcon,
  ArrowUpDownIcon,
  ArrowUpIcon,
  ArrowUpRightIcon,
  ChevronRightIcon,
  EyeIcon,
  FolderInputIcon,
  GripVerticalIcon,
  Loader2Icon,
  PaperclipIcon,
  PauseIcon,
  PencilIcon,
  PinIcon,
  PinOffIcon,
  PlayIcon,
  PlusIcon,
  RefreshCwIcon,
  SaveIcon,
  SearchIcon,
  SlidersHorizontalIcon,
  StarIcon,
  TagsIcon,
  Trash2Icon,
  Undo2Icon,
  XIcon,
} from "lucide-react";
import { toast } from "sonner";

import { AssetInterceptRulesEditor } from "@/components/asset-intercept-rules-editor";
import { CountUp } from "@/components/fx/count-up";
import { LiveDot } from "@/components/fx/live-dot";
import { Reveal } from "@/components/fx/reveal";
import { PageHeader } from "@/components/page-header";
import { StatusBadge } from "@/components/status-badge";
import { TablePagination } from "@/components/table-pagination";
import { TaskLLMProfileChain } from "@/components/task-llm-profile-chain";
import { TaskTemplateControls } from "@/components/task-template-controls";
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
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent } from "@/components/ui/card";
import { Checkbox } from "@/components/ui/checkbox";
import { Collapsible, CollapsibleContent, CollapsibleTrigger } from "@/components/ui/collapsible";
import {
  Combobox,
  ComboboxChip,
  ComboboxChips,
  ComboboxChipsInput,
  ComboboxContent,
  ComboboxEmpty,
  ComboboxItem,
  ComboboxList,
  ComboboxValue,
} from "@/components/ui/combobox";
import {
  Dialog,
  DialogClose,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
  DialogTrigger,
} from "@/components/ui/dialog";
import { Empty, EmptyDescription, EmptyHeader, EmptyTitle } from "@/components/ui/empty";
import {
  Field,
  FieldContent,
  FieldDescription,
  FieldGroup,
  FieldLabel,
  FieldLegend,
  FieldSet,
} from "@/components/ui/field";
import { Input } from "@/components/ui/input";
import { Item, ItemActions, ItemContent, ItemDescription, ItemGroup, ItemMedia, ItemTitle } from "@/components/ui/item";
import { Label } from "@/components/ui/label";
import { Progress } from "@/components/ui/progress";
import { ScrollArea } from "@/components/ui/scroll-area";
import { Select, SelectContent, SelectGroup, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import {
  Sheet,
  SheetClose,
  SheetContent,
  SheetDescription,
  SheetFooter,
  SheetHeader,
  SheetTitle,
  SheetTrigger,
} from "@/components/ui/sheet";
import { Spinner } from "@/components/ui/spinner";
import { Switch } from "@/components/ui/switch";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui/tabs";
import { Textarea } from "@/components/ui/textarea";
import { Tooltip, TooltipContent, TooltipTrigger } from "@/components/ui/tooltip";
import { usePolling } from "@/hooks/use-polling";
import { api } from "@/lib/api";
import { canGenerateGoal, composeIncludedGoals, type GoalLine, shouldGenerateGoal } from "@/lib/goal-autofill";
import { getLocalStorageValue, setLocalStorageValue } from "@/lib/local-storage.client";
import { type SortDirection, useStoredSortPreference } from "@/lib/sort-preference";
import { statusMeta } from "@/lib/status";
import { appendFilledDescription } from "@/lib/task-fill";
import type {
  AssetInterceptRuleInput,
  ChatAttachment,
  Company,
  DeleteTaskOptions,
  DeleteTaskResult,
  H1Gateway,
  LLMProfile,
  Task,
  TaskArchive,
  TaskArchiveState,
  TaskCategory,
  TaskStatus,
} from "@/lib/types";
import { cn } from "@/lib/utils";

import { CompanyProgramFill } from "./_components/company-program-fill";

// fmtBytes renders a human file size for the upload manifest.
function fmtBytes(n: number): string {
  if (n >= 1 << 20) return `${(n / (1 << 20)).toFixed(1)} MB`;
  if (n >= 1 << 10) return `${(n / (1 << 10)).toFixed(1)} KB`;
  return `${n} B`;
}

// UPLOAD_MARKER labels the auto-appended block of uploaded-file paths inside the task
// description, so re-uploads append under the same block instead of adding a new header.
const UPLOAD_MARKER = "[Uploaded files (absolute paths)]";

// Must match server/chatupload.go maxChatUpload; checked client-side so a huge
// file fails instantly instead of uploading for minutes and then being rejected.
const MAX_UPLOAD_BYTES = 512 * 1024 * 1024;

// appendUploads folds newly-uploaded files' ABSOLUTE paths into the description as a
// Read/Bash-friendly manifest — the worker opens them by path. Keeps one marked block:
// first upload adds the header, later uploads append bullets under it.
function appendUploads(desc: string, atts: ChatAttachment[]): string {
  const bullets = atts.map((a) => `- ${a.abs ?? a.path} (${fmtBytes(a.size)})`).join("\n");
  if (desc.includes(UPLOAD_MARKER)) {
    return `${desc.replace(/\s*$/, "")}\n${bullets}\n`;
  }
  const head = desc.trim() ? `${desc.replace(/\s*$/, "")}\n\n` : "";
  return `${head}${UPLOAD_MARKER} The worker can open these by path with Read/Bash:\n${bullets}\n`;
}

// POLL_MS is the task-list refresh interval. Task state moves on the server (planner /
// worker), so the list has to be pulled; 10s is plenty for status / progress / token changes.
const POLL_MS = 10_000;
const MAX_SOURCE_TASKS = 8;

// fmtUSD renders a spend figure with cents once it reaches a dollar, and enough
// decimals below that to stay meaningful for tiny calls.
function fmtUSD(v: number): string {
  return `$${v.toFixed(v >= 1 ? 2 : 4)}`;
}

function fmtTokens(n: number): string {
  if (n >= 1_000_000) return `${(n / 1_000_000).toFixed(n >= 10_000_000 ? 0 : 1)}M`;
  if (n >= 1000) return `${(n / 1000).toFixed(n >= 10000 ? 0 : 1)}k`;
  return String(n);
}

function fmtDuration(sec: number): string {
  if (sec <= 0) return "n/a";
  const d = Math.floor(sec / 86400);
  const h = Math.floor((sec % 86400) / 3600);
  const m = Math.floor((sec % 3600) / 60);
  const s = sec % 60;
  if (d > 0) return `${d}d ${h}h`;
  if (h > 0) return `${h}h ${m}m`;
  if (m > 0) return `${m}m ${s}s`;
  return `${s}s`;
}

// taskDuration is the time the task actually WORKED, in seconds: the server's
// accumulated running spans plus the current span while it runs. Wall clock is the
// fallback for rows written before that accounting existed — it counts paused hours,
// which is why a task paused overnight used to read as "ran 18h".
function taskDuration(task: Task, nowSec: number): number {
  const active = task.active_seconds;
  if (typeof active === "number" && (active > 0 || (task.active_since_unix ?? 0) > 0)) {
    const running = task.active_since_unix && task.active_since_unix > 0 ? nowSec - task.active_since_unix : 0;
    const total = active + (running > 0 ? running : 0);
    return total > 0 ? Math.round(total) : 0;
  }
  const start = task.created_unix ?? 0;
  if (!start) return 0;
  const end =
    task.status === "running"
      ? nowSec
      : task.completed_unix && task.completed_unix > 0
        ? task.completed_unix
        : (task.last_activity_unix ?? 0);
  return end > start ? end - start : 0;
}

// deleteDetails takes only the countable part of the result so callers can pass an
// aggregate accumulated over a bulk delete.
type DeleteCounts = Omit<DeleteTaskResult, "deleted" | "cleanup_warning">;

function deleteDetails(result: DeleteCounts): string[] {
  const details: string[] = [];
  if (result.assets_deleted > 0) details.push(`Deleted ${result.assets_deleted} assets`);
  if (result.assets_detached > 0) details.push(`Unlinked ${result.assets_detached} shared assets`);
  if (result.traffic_deleted > 0) details.push(`Deleted ${result.traffic_deleted} traffic records`);
  if (result.files_deleted) details.push("Deleted task files");
  if (result.findings_deleted > 0) details.push(`Deleted ${result.findings_deleted} findings`);
  if (result.llm_records_deleted > 0)
    details.push(`Deleted ${result.llm_records_deleted} LLM request/response records`);
  return details;
}

function deleteSummary(result: DeleteTaskResult): string {
  const details = deleteDetails(result);
  return details.length > 0 ? `Task deleted (${details.join(", ")})` : "Task deleted";
}

// fmtDateTime renders a unix-seconds timestamp as a compact local date-time
// (MM-DD HH:mm), or "n/a" when unset.
function fmtDateTime(unix?: number): string {
  if (!unix || unix <= 0) return "n/a";
  const d = new Date(unix * 1000);
  const p = (n: number) => String(n).padStart(2, "0");
  return `${p(d.getMonth() + 1)}-${p(d.getDate())} ${p(d.getHours())}:${p(d.getMinutes())}`;
}

const STATUS_OPTIONS: { value: TaskStatus; label: string }[] = [
  { value: "created", label: "Created" },
  { value: "queued", label: "Queued" },
  { value: "running", label: "Running" },
  { value: "paused", label: "Paused" },
  { value: "done", label: "Done" },
  { value: "failed", label: "Failed" },
  { value: "timeout", label: "Timed out" },
];

// Select rejects an empty-string value, so "uncategorized" uses one sentinel
// across the filter, create form, and bulk move; it maps to backend null on submit.
const UNCATEGORIZED_VALUE = "uncategorized";

// Pausable = not terminal and not paused, same gate as the backend
// applyTaskControlWithCause (done/failed/timeout are terminal); only paused resumes.
// Row buttons and bulk controls share this check so they never disagree.
const PAUSABLE_STATUSES = new Set<TaskStatus>(["created", "queued", "running"]);
const ARCHIVABLE_STATUSES = new Set<TaskStatus>(["paused", "done", "failed", "timeout"]);

function taskControlAction(status: TaskStatus): "pause" | "resume" | null {
  if (status === "paused") return "resume";
  if (PAUSABLE_STATUSES.has(status)) return "pause";
  return null;
}

type TaskSortField = "id" | "created" | "duration" | "status";

const TASK_SORT_FIELDS: readonly TaskSortField[] = ["id", "created", "duration", "status"];
const TASK_SORT_PREFERENCE_KEY = "obsidra_task_list_sort";
const TASK_FILTER_PREFERENCE_KEY = "obsidra_task_list_filters";

const TASK_STATUS_RANK = new Map(STATUS_OPTIONS.map((option, index) => [option.value, index]));

function taskIsPinned(task: Task): boolean {
  return task.pinned ?? Boolean(task.pinned_at);
}

function compareTaskIDs(left: string, right: string): number {
  return left.localeCompare(right, undefined, { numeric: true, sensitivity: "base" });
}

function taskCreatedUnix(task: Task): number {
  if (task.created_unix) return task.created_unix;
  const parsed = Date.parse(task.created_at);
  return Number.isNaN(parsed) ? 0 : Math.floor(parsed / 1000);
}

function compareTasks(left: Task, right: Task, field: TaskSortField, direction: SortDirection, nowSec: number): number {
  const leftPinned = taskIsPinned(left);
  const rightPinned = taskIsPinned(right);
  if (leftPinned !== rightPinned) return leftPinned ? -1 : 1;
  if (leftPinned && left.pinned_at !== right.pinned_at) {
    return (right.pinned_at ?? "").localeCompare(left.pinned_at ?? "");
  }

  let compared = 0;
  switch (field) {
    case "created":
      compared = taskCreatedUnix(left) - taskCreatedUnix(right);
      break;
    case "duration":
      compared = taskDuration(left, nowSec) - taskDuration(right, nowSec);
      break;
    case "status":
      compared = (TASK_STATUS_RANK.get(left.status) ?? 0) - (TASK_STATUS_RANK.get(right.status) ?? 0);
      break;
    default:
      compared = compareTaskIDs(left.id, right.id);
  }
  if (compared !== 0) return direction === "asc" ? compared : -compared;
  return -compareTaskIDs(left.id, right.id);
}

export default function TasksPage() {
  const [activeTab, setActiveTab] = React.useState("current");
  const [tasks, setTasks] = React.useState<Task[]>([]);
  const [categories, setCategories] = React.useState<TaskCategory[]>([]);
  const [categoriesLoaded, setCategoriesLoaded] = React.useState(false);
  const [query, setQuery] = React.useState("");
  const [statusFilter, setStatusFilter] = React.useState<TaskStatus | "all">("all");
  const [categoryFilter, setCategoryFilter] = React.useState("all");
  const [filtersHydrated, setFiltersHydrated] = React.useState(false);
  const [sortPreference, setSortPreference] = useStoredSortPreference(
    TASK_SORT_PREFERENCE_KEY,
    TASK_SORT_FIELDS,
    "id",
    "desc",
  );
  const { field: sortField, direction: sortDirection } = sortPreference;
  const [page, setPage] = React.useState(1);
  const [pageSize, setPageSize] = React.useState(20);
  const [nowSec, setNowSec] = React.useState(() => Math.floor(Date.now() / 1000));
  const [batchControlling, setBatchControlling] = React.useState<"pause" | "resume" | null>(null);
  const [movingCategory, setMovingCategory] = React.useState(false);

  React.useEffect(() => {
    const raw = getLocalStorageValue(TASK_FILTER_PREFERENCE_KEY);
    if (raw) {
      try {
        const parsed = JSON.parse(raw) as { status?: unknown; category?: unknown };
        if (parsed.status === "all" || STATUS_OPTIONS.some((option) => option.value === parsed.status)) {
          setStatusFilter(parsed.status as TaskStatus | "all");
        }
        if (
          typeof parsed.category === "string" &&
          (parsed.category === "all" || parsed.category === UNCATEGORIZED_VALUE || /^\d+$/.test(parsed.category))
        ) {
          setCategoryFilter(parsed.category);
        }
      } catch {
        // Ignore malformed or legacy preferences and retain the defaults.
      }
    }
    setFiltersHydrated(true);
  }, []);

  React.useEffect(() => {
    if (!filtersHydrated) return;
    setLocalStorageValue(
      TASK_FILTER_PREFERENCE_KEY,
      JSON.stringify({ status: statusFilter, category: categoryFilter }),
    );
  }, [categoryFilter, filtersHydrated, statusFilter]);

  const filtered = React.useMemo(() => {
    const q = query.trim().toLowerCase();
    return tasks.filter((t) => {
      if (statusFilter !== "all" && t.status !== statusFilter) return false;
      if (categoryFilter === UNCATEGORIZED_VALUE && t.category_id != null) return false;
      if (
        categoryFilter !== "all" &&
        categoryFilter !== UNCATEGORIZED_VALUE &&
        String(t.category_id) !== categoryFilter
      )
        return false;
      if (!q) return true;
      return (
        (t.name ?? "").toLowerCase().includes(q) ||
        (t.category_name ?? "").toLowerCase().includes(q) ||
        t.description.toLowerCase().includes(q) ||
        t.goal.toLowerCase().includes(q) ||
        t.id.toLowerCase().includes(q)
      );
    });
  }, [tasks, query, statusFilter, categoryFilter]);

  const sortNowSec = sortField === "duration" ? nowSec : 0;
  const ordered = React.useMemo(() => {
    return [...filtered].sort((left, right) => compareTasks(left, right, sortField, sortDirection, sortNowSec));
  }, [filtered, sortDirection, sortField, sortNowSec]);

  const sortTasksBy = React.useCallback(
    (field: TaskSortField) => {
      setSortPreference((current) => {
        if (current.field !== field) return { field, direction: "desc" };
        return { field, direction: current.direction === "asc" ? "desc" : "asc" };
      });
    },
    [setSortPreference],
  );

  // reset to page 1 whenever filters or ordering change
  // biome-ignore lint/correctness/useExhaustiveDependencies: both filters intentionally reset pagination.
  React.useEffect(() => {
    setPage(1);
  }, [query, statusFilter, categoryFilter, sortField, sortDirection]);

  const paginated = React.useMemo(
    () => ordered.slice((page - 1) * pageSize, page * pageSize),
    [ordered, page, pageSize],
  );

  // Multi-select delete: selection survives paging/filtering and only shrinks when a task is gone.
  const [selectedIds, setSelectedIds] = React.useState<Set<string>>(() => new Set());

  React.useEffect(() => {
    setSelectedIds((prev) => {
      if (prev.size === 0) return prev;
      const live = new Set(tasks.map((t) => t.id));
      const next = new Set([...prev].filter((id) => live.has(id)));
      return next.size === prev.size ? prev : next;
    });
  }, [tasks]);

  const toggleSelected = React.useCallback((id: string, checked: boolean) => {
    setSelectedIds((prev) => {
      const next = new Set(prev);
      if (checked) next.add(id);
      else next.delete(id);
      return next;
    });
  }, []);

  const pageIds = React.useMemo(() => paginated.map((t) => t.id), [paginated]);
  const pageSelectedCount = React.useMemo(
    () => pageIds.filter((id) => selectedIds.has(id)).length,
    [pageIds, selectedIds],
  );
  let headerChecked: boolean | "indeterminate" = false;
  if (pageIds.length > 0 && pageSelectedCount === pageIds.length) {
    headerChecked = true;
  } else if (pageSelectedCount > 0) {
    headerChecked = "indeterminate";
  }

  const toggleSelectedPage = React.useCallback(
    (checked: boolean) => {
      setSelectedIds((prev) => {
        const next = new Set(prev);
        for (const id of pageIds) {
          if (checked) next.add(id);
          else next.delete(id);
        }
        return next;
      });
    },
    [pageIds],
  );

  // lastRef holds the previous poll's serialized payload: the list is re-fetched every
  // POLL_MS but usually comes back unchanged, and setTasks on an identical payload would
  // re-render the whole page for nothing. Bail out when it matches.
  const lastRef = React.useRef<string>("");

  // loadTasks throws so the shared poller can back off on outage (FE-6);
  // the manual-refresh callers go through `load`, which swallows as before.
  const loadTasks = React.useCallback(async () => {
    const r = await api.tasks();
    const next = r.tasks.map((t) => (t.id === r.active ? { ...t, active: true } : t));
    const sig = JSON.stringify(next);
    if (sig === lastRef.current) return;
    lastRef.current = sig;
    setTasks(next);
  }, []);

  const load = React.useCallback(() => {
    void loadTasks().catch(() => {
      // Manual refresh is best-effort; the poller keeps retrying with backoff.
    });
  }, [loadTasks]);

  const loadCategories = React.useCallback(() => {
    api
      .taskCategories()
      .then((next) => {
        setCategories(next);
        setCategoriesLoaded(true);
      })
      .catch(() => {
        // Category management remains retryable without blocking the task list.
      });
  }, []);

  React.useEffect(() => {
    loadCategories();
  }, [loadCategories]);

  usePolling(
    async () => {
      await loadTasks();
    },
    { intervalMs: POLL_MS },
  );

  const refreshCategoriesAndTasks = React.useCallback(() => {
    lastRef.current = "";
    loadCategories();
    load();
  }, [load, loadCategories]);

  const applyTaskCategoryMove = React.useCallback(
    (taskID: string, category: TaskCategory | null) => {
      setTasks((current) => {
        const next = current.map((task) =>
          task.id === taskID ? { ...task, category_id: category?.id, category_name: category?.name } : task,
        );
        lastRef.current = JSON.stringify(next);
        return next;
      });
      loadCategories();
    },
    [loadCategories],
  );

  React.useEffect(() => {
    if (!categoriesLoaded) return;
    if (categoryFilter === "all" || categoryFilter === UNCATEGORIZED_VALUE) return;
    if (!categories.some((category) => String(category.id) === categoryFilter)) setCategoryFilter("all");
  }, [categories, categoriesLoaded, categoryFilter]);

  // Tick every second only while a running task exists — otherwise run duration is static
  // and the idle tick would re-render the whole table for nothing.
  const hasRunning = React.useMemo(() => tasks.some((t) => t.status === "running"), [tasks]);

  // tick every second so running tasks' duration counts up live.
  // Intentional local tick: duration labels only, never fetches (FE-6 guard).
  React.useEffect(() => {
    if (!hasRunning) return;
    setNowSec(Math.floor(Date.now() / 1000));
    const i = setInterval(() => setNowSec(Math.floor(Date.now() / 1000)), 1000);
    return () => clearInterval(i);
  }, [hasRunning]);

  const deleteTask = React.useCallback(
    async (id: string, options: DeleteTaskOptions) => {
      try {
        const result = await api.deleteTask(id, options);
        if (result.cleanup_warning) {
          toast.warning(`${deleteSummary(result)}; some external cleanup did not finish: ${result.cleanup_warning}`);
        } else {
          toast.success(deleteSummary(result));
        }
        load();
      } catch (e) {
        toast.error("Delete failed: " + (e as Error).message);
        throw e;
      }
    },
    [load],
  );

  // controlTask is the inline pause/resume: bulk uses controlTasksBatch, single rows the
  // per-task endpoint, so no "select first, then hit bulk". Clearing lastRef lets the next
  // poll land even with an identical payload; else dedupe swallows the write-back.
  const controlTask = React.useCallback(
    async (id: string, action: "pause" | "resume") => {
      try {
        const result = await api.controlTask(id, action);
        toast.success(
          action === "pause" ? `Task #${id} paused` : `Task #${id} resumed${result.queued ? ", queued" : ""}`,
        );
      } catch (e) {
        toast.error(`${action === "pause" ? "Pause" : "Resume"} failed: ${(e as Error).message}`);
      } finally {
        // Refresh either way: failure usually means the state changed, so a re-fetch restores the button.
        lastRef.current = "";
        load();
      }
    },
    [load],
  );

  const renameTask = React.useCallback(
    async (task: Task, name: string) => {
      try {
        await api.renameTask(task.id, name);
        toast.success(`Task #${task.id} renamed`);
        lastRef.current = "";
        load();
      } catch (error) {
        toast.error(`Rename failed: ${(error as Error).message}`);
        throw error;
      }
    },
    [load],
  );

  const toggleTaskPinned = React.useCallback(
    async (task: Task) => {
      const pinned = taskIsPinned(task);
      try {
        await api.pinTask(task.id, !pinned);
        toast.success(pinned ? `Task #${task.id} unpinned` : `Task #${task.id} pinned`);
        lastRef.current = "";
        load();
      } catch (error) {
        toast.error(`${pinned ? "Unpin" : "Pin"} failed: ${(error as Error).message}`);
        throw error;
      }
    },
    [load],
  );

  const queueTaskArchive = React.useCallback(
    async (task: Task) => {
      try {
        await api.archiveTask(task.id);
        toast.success(`Task #${task.id} queued for archive`);
        setActiveTab("archived");
        lastRef.current = "";
        load();
      } catch (error) {
        toast.error(`Archive failed: ${(error as Error).message}`);
        throw error;
      }
    },
    [load],
  );

  // deleteTasks deletes the selection serially: no bulk endpoint exists, and each delete also
  // clears assets/traffic/files, so avoid hammering the backend. Failures stay selected for retry.
  const deleteTasks = React.useCallback(
    async (ids: string[], options: DeleteTaskOptions, onProgress: (done: number) => void) => {
      const total: DeleteCounts = {
        assets_deleted: 0,
        assets_detached: 0,
        traffic_deleted: 0,
        files_deleted: false,
        findings_deleted: 0,
        llm_records_deleted: 0,
      };
      const deleted: string[] = [];
      const failed: { id: string; message: string }[] = [];
      const warnings: string[] = [];

      for (const id of ids) {
        try {
          const r = await api.deleteTask(id, options);
          total.assets_deleted += r.assets_deleted;
          total.assets_detached += r.assets_detached;
          total.traffic_deleted += r.traffic_deleted;
          total.files_deleted = total.files_deleted || r.files_deleted;
          total.findings_deleted += r.findings_deleted;
          total.llm_records_deleted += r.llm_records_deleted;
          if (r.cleanup_warning) warnings.push(`#${id}: ${r.cleanup_warning}`);
          deleted.push(id);
        } catch (e) {
          failed.push({ id, message: (e as Error).message });
        }
        onProgress(deleted.length + failed.length);
      }

      if (deleted.length > 0) {
        setSelectedIds((prev) => {
          const next = new Set(prev);
          for (const id of deleted) next.delete(id);
          return next;
        });
        const details = deleteDetails(total);
        const summary = `Deleted ${deleted.length} tasks` + (details.length > 0 ? ` (${details.join(", ")})` : "");
        if (warnings.length > 0) {
          toast.warning(`${summary}; some external cleanup did not finish: ${warnings.join("; ")}`);
        } else {
          toast.success(summary);
        }
      }
      if (failed.length > 0) {
        const head = failed
          .slice(0, 3)
          .map((f) => `#${f.id} (${f.message})`)
          .join("; ");
        toast.error(`${failed.length} tasks failed to delete: ${head}${failed.length > 3 ? " etc." : ""}`);
      }
      load();
    },
    [load],
  );

  const selectedTasks = React.useMemo(() => tasks.filter((task) => selectedIds.has(task.id)), [tasks, selectedIds]);
  const pausableTaskIDs = React.useMemo(
    () => selectedTasks.filter((task) => taskControlAction(task.status) === "pause").map((task) => task.id),
    [selectedTasks],
  );
  const resumableTaskIDs = React.useMemo(
    () => selectedTasks.filter((task) => taskControlAction(task.status) === "resume").map((task) => task.id),
    [selectedTasks],
  );
  const archivableTaskIDs = React.useMemo(
    () => selectedTasks.filter((task) => ARCHIVABLE_STATUSES.has(task.status) && !task.queued).map((task) => task.id),
    [selectedTasks],
  );

  const archiveSelectedTasks = React.useCallback(async () => {
    if (archivableTaskIDs.length === 0) return;
    const result = await api.archiveTasks(archivableTaskIDs);
    const succeeded = result.items.filter((item) => item.ok);
    const failed = result.items.filter((item) => !item.ok);
    if (succeeded.length > 0) toast.success(`Queued ${succeeded.length} tasks for archive`);
    if (failed.length > 0) {
      toast.error(
        `${failed.length} tasks could not be archived: ${failed
          .slice(0, 3)
          .map((item) => `#${item.id} (${item.error || "state changed"})`)
          .join("; ")}`,
      );
    }
    setSelectedIds(new Set());
    setActiveTab("archived");
    lastRef.current = "";
    load();
  }, [archivableTaskIDs, load]);

  const controlSelectedTasks = React.useCallback(
    async (action: "pause" | "resume", ids: string[]) => {
      if (ids.length === 0 || batchControlling) return;
      if (ids.length > 100) {
        toast.error("At most 100 tasks per operation");
        return;
      }
      setBatchControlling(action);
      try {
        const result = await api.controlTasksBatch(ids, action);
        const succeeded = result.items.filter((item) => item.ok);
        const failed = result.items.filter((item) => !item.ok);
        if (succeeded.length > 0) {
          toast.success(
            action === "pause"
              ? `Paused ${succeeded.length} tasks`
              : `Resumed ${succeeded.length} tasks${succeeded.some((item) => item.queued) ? ", some were queued" : ""}`,
          );
        }
        if (failed.length > 0) {
          const details = failed
            .slice(0, 3)
            .map((item) => `#${item.id} (${item.error || "state changed"})`)
            .join("; ");
          toast.error(`${failed.length} tasks failed: ${details}${failed.length > 3 ? " etc." : ""}`);
        }
        lastRef.current = "";
        load();
      } catch (error) {
        toast.error(`${action === "pause" ? "Bulk pause" : "Bulk resume"} failed: ${(error as Error).message}`);
      } finally {
        setBatchControlling(null);
      }
    },
    [batchControlling, load],
  );

  // The backend writes the batch in one transaction, so a failure is only a task deleted after selection.
  const moveSelectedTasksCategory = React.useCallback(
    async (categoryID?: number) => {
      const ids = [...selectedIds];
      if (ids.length === 0 || movingCategory) return;
      if (ids.length > 100) {
        toast.error("At most 100 tasks per category change");
        return;
      }
      setMovingCategory(true);
      try {
        const result = await api.updateTasksCategory(ids, categoryID);
        const succeeded = result.items.filter((item) => item.ok);
        const failed = result.items.filter((item) => !item.ok);
        const target = result.category?.name ?? "Uncategorized";
        if (succeeded.length > 0) {
          toast.success(`Moved ${succeeded.length} tasks to "${target}"`);
          setSelectedIds(new Set());
        }
        if (failed.length > 0) {
          const details = failed
            .slice(0, 3)
            .map((item) => `#${item.id} (${item.error || "task no longer exists"})`)
            .join("; ");
          toast.error(`${failed.length} tasks could not be moved: ${details}${failed.length > 3 ? " etc." : ""}`);
        }
        refreshCategoriesAndTasks();
      } catch (error) {
        toast.error(`Category change failed: ${(error as Error).message}`);
      } finally {
        setMovingCategory(false);
      }
    },
    [movingCategory, refreshCategoriesAndTasks, selectedIds],
  );

  // Header counts describe the whole instance, not the filtered view below.
  const taskCounts = React.useMemo(
    () => ({
      total: tasks.length,
      running: tasks.filter((task) => task.status === "running").length,
      paused: tasks.filter((task) => task.status === "paused").length,
      done: tasks.filter((task) => task.status === "done").length,
    }),
    [tasks],
  );

  // Most recent tasks for the marquee; it answers "what changed last", so the
  // order is by activity, not by creation.
  const tickerTasks = React.useMemo(
    () =>
      [...tasks]
        .sort((a, b) => (b.last_activity_unix ?? b.created_unix ?? 0) - (a.last_activity_unix ?? a.created_unix ?? 0))
        .slice(0, 10),
    [tasks],
  );

  return (
    <div className="flex flex-1 flex-col gap-4 md:gap-6">
      <Reveal delay={0}>
        <PageHeader
          size="compact"
          title="Tasks"
          accent="board"
          eyebrow="Functions / Task queue"
          description="Every hunt on this instance: what it is testing, how far it has gone, and what it has found."
          actions={
            <Button asChild variant="outline" className="min-h-11 px-3 sm:min-h-8">
              <Link href="/dashboard">
                Dashboard
                <ArrowUpRightIcon aria-hidden="true" />
              </Link>
            </Button>
          }
          meta={[
            { label: "Total", value: <CountUp value={taskCounts.total} /> },
            { label: "Running", value: <CountUp value={taskCounts.running} /> },
            { label: "Paused", value: <CountUp value={taskCounts.paused} /> },
            { label: "Done", value: <CountUp value={taskCounts.done} /> },
          ]}
        />
      </Reveal>
      {tasks.length > 0 && (
        <Reveal delay={60}>
          <div className="overflow-hidden rounded-xl border border-border/70 bg-muted/20">
            <div className="flex items-center gap-3 px-3 py-2">
              <span className="eyebrow eyebrow-plain shrink-0">
                <LiveDot tone={taskCounts.running > 0 ? "ion" : "muted"} />
                Task feed
              </span>
              <div className="ticker-viewport min-w-0 flex-1">
                <div className="ticker-track items-center">
                  <div className="flex shrink-0 items-center">
                    {tickerTasks.map((task) => (
                      <Link
                        key={`task-feed-${task.id}`}
                        prefetch={false}
                        href={`/function/tasks/detail?id=${task.id}`}
                        className="flex shrink-0 items-center gap-2 pr-8 font-mono text-[10px] text-muted-foreground transition-colors hover:text-foreground"
                      >
                        <span className="text-signal">#{task.id}</span>
                        <span className="max-w-[24rem] truncate text-foreground/85">{task.description}</span>
                        <span
                          className={
                            task.status === "running"
                              ? "text-ion"
                              : task.status === "done"
                                ? "text-emerald-700 dark:text-emerald-400"
                                : task.status === "failed"
                                  ? "text-rose-700 dark:text-rose-400"
                                  : "text-amber-800 dark:text-amber-400"
                          }
                        >
                          {statusMeta("task", task.status).label}
                        </span>
                        <span className="text-border" aria-hidden="true">
                          /
                        </span>
                      </Link>
                    ))}
                  </div>
                  <div className="flex shrink-0 items-center" aria-hidden="true">
                    {tickerTasks.map((task) => (
                      <span
                        key={`task-feed-clone-${task.id}`}
                        className="flex shrink-0 items-center gap-2 pr-8 font-mono text-[10px] text-muted-foreground"
                      >
                        <span className="text-signal">#{task.id}</span>
                        <span className="max-w-[24rem] truncate text-foreground/85">{task.description}</span>
                        <span
                          className={
                            task.status === "running"
                              ? "text-ion"
                              : task.status === "done"
                                ? "text-emerald-700 dark:text-emerald-400"
                                : task.status === "failed"
                                  ? "text-rose-700 dark:text-rose-400"
                                  : "text-amber-800 dark:text-amber-400"
                          }
                        >
                          {statusMeta("task", task.status).label}
                        </span>
                        <span className="text-border" aria-hidden="true">
                          /
                        </span>
                      </span>
                    ))}
                  </div>
                </div>
              </div>
              <span className="shrink-0 font-mono text-[9px] uppercase tracking-[0.1em] text-muted-foreground">
                {tasks.length} tasks
              </span>
            </div>
            <div
              className="flex h-1 w-full gap-px bg-muted/60"
              title={`Running ${taskCounts.running} · Paused ${taskCounts.paused} · Done ${taskCounts.done}`}
              aria-hidden="true"
            >
              {taskCounts.running > 0 && (
                <span
                  className="bar-fill-x progress-shimmer h-full bg-gradient-to-r from-cyan-400 to-sky-500 shadow-[0_0_8px_rgb(34_211_238/0.6)]"
                  style={{ "--bar-w": `${(taskCounts.running / tasks.length) * 100}%` } as React.CSSProperties}
                />
              )}
              {taskCounts.paused > 0 && (
                <span
                  className="bar-fill-x progress-shimmer h-full bg-gradient-to-r from-amber-400 to-yellow-300 shadow-[0_0_8px_rgb(255_176_32/0.55)]"
                  style={
                    {
                      "--bar-w": `${(taskCounts.paused / tasks.length) * 100}%`,
                      "--bar-delay": "70ms",
                    } as React.CSSProperties
                  }
                />
              )}
              {taskCounts.done > 0 && (
                <span
                  className="bar-fill-x progress-shimmer h-full bg-gradient-to-r from-emerald-400 to-teal-300 shadow-[0_0_8px_rgb(0_255_163/0.5)]"
                  style={
                    {
                      "--bar-w": `${(taskCounts.done / tasks.length) * 100}%`,
                      "--bar-delay": "140ms",
                    } as React.CSSProperties
                  }
                />
              )}
            </div>
          </div>
        </Reveal>
      )}
      <Tabs value={activeTab} onValueChange={setActiveTab} className="gap-4">
        <TabsList className="mx-4 lg:mx-6">
          <TabsTrigger value="current">Current</TabsTrigger>
          <TabsTrigger value="archived">Archived</TabsTrigger>
        </TabsList>
        <TabsContent value="current">
          <Card>
            <CardContent className="flex flex-col gap-4 px-0 pt-6">
              <div className="flex flex-wrap items-center gap-2 px-4 lg:px-6">
                <div className="relative w-full sm:max-w-xs">
                  <SearchIcon className="text-muted-foreground pointer-events-none absolute top-1/2 left-2.5 size-4 -translate-y-1/2" />
                  <Input
                    placeholder="Search description / goal / ID"
                    value={query}
                    onChange={(e) => setQuery(e.target.value)}
                    className="pl-8"
                  />
                  {query && (
                    <button
                      type="button"
                      onClick={() => setQuery("")}
                      aria-label="Clear search"
                      className="text-muted-foreground hover:text-foreground absolute top-1/2 right-2 -translate-y-1/2"
                    >
                      <XIcon className="size-4" />
                    </button>
                  )}
                </div>
                <Select value={statusFilter} onValueChange={(v) => setStatusFilter(v as TaskStatus | "all")}>
                  <SelectTrigger className="w-36" aria-label="Filter archived tasks by status">
                    <SelectValue placeholder="Status" />
                  </SelectTrigger>
                  <SelectContent>
                    <SelectGroup>
                      <SelectItem value="all">All statuses</SelectItem>
                      {STATUS_OPTIONS.map((s) => (
                        <SelectItem key={s.value} value={s.value}>
                          {s.label}
                        </SelectItem>
                      ))}
                    </SelectGroup>
                  </SelectContent>
                </Select>
                <Select value={categoryFilter} onValueChange={setCategoryFilter}>
                  <SelectTrigger className="w-40" aria-label="Filter by task category">
                    <SelectValue placeholder="Task category" />
                  </SelectTrigger>
                  <SelectContent>
                    <SelectGroup>
                      <SelectItem value="all">All categories</SelectItem>
                      <SelectItem value={UNCATEGORIZED_VALUE}>Uncategorized</SelectItem>
                      {categories.map((category) => (
                        <SelectItem key={category.id} value={String(category.id)}>
                          {category.name}
                        </SelectItem>
                      ))}
                    </SelectGroup>
                  </SelectContent>
                </Select>
                <span className="text-muted-foreground text-xs tabular-nums">
                  {filtered.length}/{tasks.length} items
                </span>
                {selectedIds.size > 0 && (
                  <>
                    <span className="text-xs tabular-nums">{selectedIds.size} selected</span>
                    <Button size="sm" variant="ghost" onClick={() => setSelectedIds(new Set())}>
                      Clear selection
                    </Button>
                    {pausableTaskIDs.length > 0 && (
                      <Button
                        size="sm"
                        variant="outline"
                        disabled={batchControlling !== null}
                        onClick={() => void controlSelectedTasks("pause", pausableTaskIDs)}
                      >
                        {batchControlling === "pause" ? (
                          <Spinner data-icon="inline-start" />
                        ) : (
                          <PauseIcon data-icon="inline-start" />
                        )}
                        Pause {pausableTaskIDs.length}
                      </Button>
                    )}
                    {resumableTaskIDs.length > 0 && (
                      <Button
                        size="sm"
                        variant="outline"
                        disabled={batchControlling !== null}
                        onClick={() => void controlSelectedTasks("resume", resumableTaskIDs)}
                      >
                        {batchControlling === "resume" ? (
                          <Spinner data-icon="inline-start" />
                        ) : (
                          <PlayIcon data-icon="inline-start" />
                        )}
                        Resume {resumableTaskIDs.length}
                      </Button>
                    )}
                    {archivableTaskIDs.length > 0 && (
                      <ArchiveConfirmDialog
                        count={archivableTaskIDs.length}
                        onConfirm={archiveSelectedTasks}
                        trigger={
                          <Button size="sm" variant="outline">
                            <ArchiveIcon data-icon="inline-start" />
                            Archive {archivableTaskIDs.length}
                          </Button>
                        }
                      />
                    )}
                    <MoveTasksCategoryDialog
                      categories={categories}
                      count={selectedIds.size}
                      moving={movingCategory}
                      onMove={moveSelectedTasksCategory}
                    />
                    <BulkDeleteTasksDialog ids={[...selectedIds]} onDelete={deleteTasks} />
                  </>
                )}
                <ConcurrencySettingsDialog />
                <CategoryManagementSheet
                  categories={categories}
                  tasks={tasks}
                  onChanged={refreshCategoriesAndTasks}
                  onTaskMoved={applyTaskCategoryMove}
                />
                <CreateTaskSheet
                  tasks={tasks}
                  categories={categories}
                  onCreated={refreshCategoriesAndTasks}
                  onCategoriesChanged={refreshCategoriesAndTasks}
                />
              </div>

              {tasks.length === 0 ? (
                <Empty className="mx-4 border border-dashed lg:mx-6">
                  <EmptyHeader>
                    <EmptyTitle>No hunts yet</EmptyTitle>
                    <EmptyDescription>Use New task above to create the first hunt.</EmptyDescription>
                  </EmptyHeader>
                </Empty>
              ) : filtered.length === 0 ? (
                <Empty className="mx-4 border border-dashed lg:mx-6">
                  <EmptyHeader>
                    <EmptyTitle>No matching tasks</EmptyTitle>
                    <EmptyDescription>Adjust the search or filters to see more.</EmptyDescription>
                  </EmptyHeader>
                </Empty>
              ) : (
                <Table
                  className="min-w-full table-fixed **:data-[slot='table-cell']:px-2.5 **:data-[slot='table-head']:px-2.5 md:min-w-[92rem]"
                  containerProps={{
                    role: "region",
                    tabIndex: 0,
                    "aria-label": "Hunts. Scroll horizontally for duration and token usage",
                  }}
                >
                  <TableHeader className="[&_tr]:border-t">
                    <TableRow>
                      <TableHead className="hidden w-10 sm:table-cell">
                        <Checkbox
                          checked={headerChecked}
                          onCheckedChange={(checked) => toggleSelectedPage(checked === true)}
                          aria-label="Select all tasks on this page"
                        />
                      </TableHead>
                      <SortableTaskHead
                        field="id"
                        label="ID"
                        activeField={sortField}
                        direction={sortDirection}
                        className="w-14 font-mono sm:w-16"
                        onSort={sortTasksBy}
                      />
                      <TableHead className="min-w-0">Hunt</TableHead>
                      <SortableTaskHead
                        field="status"
                        label="Status"
                        activeField={sortField}
                        direction={sortDirection}
                        className="hidden w-24 md:table-cell"
                        onSort={sortTasksBy}
                      />
                      <TableHead className="hidden w-24 text-center lg:table-cell">Progress</TableHead>
                      <TableHead
                        className="hidden w-32 text-center md:table-cell"
                        title="Confirmed findings by severity: Critical / High / Medium / Low"
                      >
                        Findings
                      </TableHead>
                      <TableHead className="hidden w-16 text-center md:table-cell" title="Workers currently running">
                        Workers
                      </TableHead>
                      <SortableTaskHead
                        field="created"
                        label="Created"
                        activeField={sortField}
                        direction={sortDirection}
                        align="right"
                        className="hidden w-24 xl:table-cell"
                        onSort={sortTasksBy}
                      />
                      <SortableTaskHead
                        field="duration"
                        label="Duration"
                        activeField={sortField}
                        direction={sortDirection}
                        align="right"
                        className="hidden w-24 md:table-cell"
                        onSort={sortTasksBy}
                      />
                      <TableHead
                        className="hidden w-64 text-right lg:table-cell"
                        title="Input / cache read / output tokens"
                      >
                        Tokens (in / cache / out)
                      </TableHead>
                      <TableHead
                        className="hidden w-24 text-right lg:table-cell"
                        title="Money this task spent (priced model calls)"
                      >
                        Spend
                      </TableHead>
                      <TableHead className="sticky right-0 z-10 w-44 bg-card text-right shadow-[-1px_0_0_0_hsl(var(--border))] sm:w-48">
                        Actions
                      </TableHead>
                    </TableRow>
                  </TableHeader>
                  <TableBody>
                    {paginated.map((task) => (
                      <TaskRow
                        key={task.id}
                        task={task}
                        nowSec={task.status === "running" ? nowSec : 0}
                        onDelete={deleteTask}
                        onControl={controlTask}
                        onRename={renameTask}
                        onTogglePinned={toggleTaskPinned}
                        onArchive={queueTaskArchive}
                        selected={selectedIds.has(task.id)}
                        onSelectedChange={toggleSelected}
                      />
                    ))}
                  </TableBody>
                </Table>
              )}
              <TablePagination
                page={page}
                pageSize={pageSize}
                total={filtered.length}
                onPageChange={setPage}
                onPageSizeChange={(nextPageSize) => {
                  setPageSize(nextPageSize);
                  setPage(1);
                }}
              />
            </CardContent>
          </Card>
        </TabsContent>
        <TabsContent value="archived">
          <TaskArchivesPanel onChanged={load} />
        </TabsContent>
      </Tabs>
    </div>
  );
}

function taskSortIcon(active: boolean, direction: SortDirection) {
  if (!active) {
    return <ArrowUpDownIcon className="size-3.5 opacity-40 transition-opacity group-hover/sort:opacity-100" />;
  }
  if (direction === "asc") return <ArrowUpIcon className="size-3.5" />;
  return <ArrowDownIcon className="size-3.5" />;
}

function SortableTaskHead({
  field,
  label,
  activeField,
  direction,
  align = "left",
  className,
  onSort,
}: {
  field: TaskSortField;
  label: string;
  activeField: TaskSortField;
  direction: SortDirection;
  align?: "left" | "right";
  className?: string;
  onSort: (field: TaskSortField) => void;
}) {
  const active = activeField === field;
  let ariaSort: React.AriaAttributes["aria-sort"] = "none";
  if (active) ariaSort = direction === "asc" ? "ascending" : "descending";

  let actionLabel = `Sort by ${label} descending`;
  if (active) actionLabel = `${label} sorted ${direction === "asc" ? "ascending" : "descending"}, click to reverse`;

  return (
    <TableHead className={className} aria-sort={ariaSort}>
      <button
        type="button"
        className={cn(
          "group/sort inline-flex h-full w-full items-center gap-1 outline-none focus-visible:underline",
          align === "right" && "justify-end",
        )}
        aria-label={actionLabel}
        onClick={() => onSort(field)}
      >
        <span>{label}</span>
        {taskSortIcon(active, direction)}
      </button>
    </TableHead>
  );
}

function ConcurrencySettingsDialog() {
  const [open, setOpen] = React.useState(false);
  const [enabled, setEnabled] = React.useState(false);
  const [limit, setLimit] = React.useState("5");
  const [loading, setLoading] = React.useState(false);
  const [saving, setSaving] = React.useState(false);

  React.useEffect(() => {
    if (!open) return;
    setLoading(true);
    api
      .settings()
      .then((settings) => {
        setEnabled(!!settings.task_concurrency_enabled);
        setLimit(String(settings.task_concurrency_limit ?? 5));
      })
      .catch(() => {
        // Keep the dialog usable with defaults; reopening retries the request.
      })
      .finally(() => setLoading(false));
  }, [open]);

  async function save() {
    const nextLimit = Math.max(1, Math.floor(Number(limit) || 5));
    setSaving(true);
    try {
      await api.setSettings({ task_concurrency_enabled: enabled, task_concurrency_limit: nextLimit });
      toast.success(
        enabled ? `Concurrency limit on: at most ${nextLimit} tasks run at once` : "Task concurrency limit off",
      );
      setOpen(false);
    } catch (error) {
      toast.error(`Save failed: ${(error as Error).message}`);
    } finally {
      setSaving(false);
    }
  }

  return (
    <Dialog open={open} onOpenChange={setOpen}>
      <DialogTrigger asChild>
        <Button size="sm" variant="outline" className="ml-auto" aria-label="Task concurrency settings">
          <SlidersHorizontalIcon /> Concurrency
        </Button>
      </DialogTrigger>
      <DialogContent className="sm:max-w-md">
        <DialogHeader>
          <DialogTitle>Task concurrency limit</DialogTitle>
          <DialogDescription>
            Caps how many tasks run at once. Past the limit, new tasks queue in creation order and start when a slot
            frees up.
          </DialogDescription>
        </DialogHeader>
        <div className="grid gap-5 py-2">
          <div className="flex items-center justify-between gap-4">
            <div className="grid gap-1">
              <Label htmlFor="task-concurrency-enabled">Enable task concurrency limit</Label>
              <span className="text-muted-foreground text-xs">Off by default</span>
            </div>
            <Switch id="task-concurrency-enabled" checked={enabled} onCheckedChange={setEnabled} disabled={loading} />
          </div>
          {enabled && (
            <div className="grid gap-2">
              <Label htmlFor="task-concurrency-limit">Max concurrent tasks</Label>
              <Input
                id="task-concurrency-limit"
                type="number"
                min={1}
                className="w-32"
                value={limit}
                onChange={(event) => setLimit(event.target.value)}
                disabled={loading}
              />
            </div>
          )}
        </div>
        <DialogFooter>
          <DialogClose asChild>
            <Button variant="outline">Cancel</Button>
          </DialogClose>
          <Button onClick={save} disabled={loading || saving}>
            {saving && <Loader2Icon className="animate-spin" />} Save
          </Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  );
}

// TaskRow renders one row of the task table. Memoized so the per-second duration tick and
// the POLL_MS list refresh only re-render the rows whose data actually moved — a table page
// is 20 rows × (StatusBadge + Link + a Radix AlertDialog tree), far too heavy to rebuild
// wholesale on every parent render.
const TaskRow = React.memo(function TaskRow({
  task,
  nowSec,
  onDelete,
  onControl,
  onRename,
  onTogglePinned,
  onArchive,
  selected,
  onSelectedChange,
}: {
  task: Task;
  nowSec: number;
  onDelete: (id: string, options: DeleteTaskOptions) => Promise<void>;
  onControl: (id: string, action: "pause" | "resume") => Promise<void>;
  onRename: (task: Task, name: string) => Promise<void>;
  onTogglePinned: (task: Task) => Promise<void>;
  onArchive: (task: Task) => Promise<void>;
  selected: boolean;
  onSelectedChange: (id: string, checked: boolean) => void;
}) {
  const displayName = task.name?.trim() ?? "";
  const huntMeta = task.goal.trim() || (displayName ? task.description : "");
  const goalsTotal = task.goals_total ?? 0;
  const goalsMet = task.goals_met ?? 0;
  const goalsPercent = goalsTotal > 0 ? Math.round((goalsMet / goalsTotal) * 100) : 0;
  const findings = task.findings;
  const findingsTotal = findings ? findings.critical + findings.high + findings.medium + findings.low : 0;
  const workers = task.in_flight ?? 0;
  const durationSeconds = taskDuration(task, nowSec);

  return (
    <TableRow
      className={cn(
        "group border-border/60 transition-colors focus-within:bg-muted/40",
        task.status === "running" && "border-l-2 border-l-[var(--ion)]",
      )}
      data-state={selected ? "selected" : undefined}
    >
      <TableCell className="hidden sm:table-cell">
        <Checkbox
          checked={selected}
          onCheckedChange={(checked) => onSelectedChange(task.id, checked === true)}
          aria-label={`Select task ${task.id}`}
        />
      </TableCell>
      <TableCell>
        <code className="bg-muted block max-w-full truncate rounded px-1.5 py-0.5 font-mono text-xs" title={task.id}>
          {task.id}
        </code>
      </TableCell>
      <TableCell className="min-w-0">
        <div className="flex min-w-0 flex-col gap-0.5">
          <div className="flex min-w-0 items-center gap-1.5 font-medium">
            <TaskNameEditor task={task} onRename={onRename} />
            {task.active && <StarIcon className="size-4 shrink-0 fill-amber-400 text-amber-400" />}
            {taskIsPinned(task) && <PinIcon className="text-primary size-4 shrink-0" aria-label="Pinned" />}
          </div>
          {huntMeta ? (
            <span className="truncate text-xs text-muted-foreground" title={huntMeta}>
              {huntMeta}
            </span>
          ) : null}
          {findings && (
            <div className="mt-1 hidden flex-wrap items-center gap-x-2 gap-y-1 font-mono text-[9px] tabular-nums sm:flex 2xl:hidden">
              <span className="font-sans text-[10px] font-medium text-foreground">{findingsTotal} confirmed</span>
              {findingsTotal > 0 && (
                <>
                  <span title="Confirmed findings: Critical / High / Medium / Low" className="text-muted-foreground">
                    C{findings.critical} H{findings.high} M{findings.medium} L{findings.low}
                  </span>
                  <span className="bg-muted flex h-[3px] w-14 overflow-hidden rounded-full" aria-hidden="true">
                    {findings.critical > 0 && (
                      <span
                        className="h-full bg-gradient-to-r from-rose-500 to-orange-400 shadow-[0_0_6px_rgb(255_56_96/0.6)]"
                        style={{ flexGrow: findings.critical }}
                      />
                    )}
                    {findings.high > 0 && (
                      <span
                        className="h-full bg-gradient-to-r from-orange-500 to-amber-400 shadow-[0_0_6px_rgb(255_122_24/0.55)]"
                        style={{ flexGrow: findings.high }}
                      />
                    )}
                    {findings.medium > 0 && (
                      <span
                        className="h-full bg-gradient-to-r from-amber-400 to-yellow-300 shadow-[0_0_6px_rgb(255_176_32/0.5)]"
                        style={{ flexGrow: findings.medium }}
                      />
                    )}
                    {findings.low > 0 && (
                      <span
                        className="h-full bg-gradient-to-r from-cyan-400 to-cyan-300 shadow-[0_0_6px_rgb(34_211_238/0.5)]"
                        style={{ flexGrow: findings.low }}
                      />
                    )}
                  </span>
                </>
              )}
            </div>
          )}
          <div className="mt-1 flex items-center gap-2 md:hidden">
            <StatusBadge domain="task" value={task.status} dot />
            {goalsTotal > 0 && (
              <span
                className="font-mono text-[10px] text-muted-foreground tabular-nums"
                title={`${goalsMet} of ${goalsTotal} goals met`}
              >
                {goalsMet}/{goalsTotal}
              </span>
            )}
          </div>
          <div className="mt-1 flex flex-wrap items-center gap-x-2 gap-y-1 font-mono text-[9px] text-muted-foreground tabular-nums lg:hidden">
            {durationSeconds > 0 && <span>{fmtDuration(durationSeconds)}</span>}
            {findings && <span>{findingsTotal} confirmed</span>}
            {findingsTotal > 0 && findings && (
              <span title="Confirmed findings: critical / high / medium / low">
                C{findings.critical} H{findings.high} M{findings.medium} L{findings.low}
              </span>
            )}
            {workers > 0 && <span className="text-ion">{workers} workers</span>}
            {task.tokens && (
              <>
                <span className="whitespace-nowrap">In {fmtTokens(task.tokens.input_tokens)}</span>
                <span className="whitespace-nowrap">Cache {fmtTokens(task.tokens.cache_read_tokens)}</span>
                <span className="whitespace-nowrap">Out {fmtTokens(task.tokens.output_tokens)}</span>
                <span className="sr-only">
                  Exact token counts: input {task.tokens.input_tokens}, cache read {task.tokens.cache_read_tokens},
                  output {task.tokens.output_tokens}
                </span>
              </>
            )}
          </div>
        </div>
      </TableCell>
      <TableCell className="hidden md:table-cell">
        <StatusBadge domain="task" value={task.status} dot />
      </TableCell>
      <TableCell className="hidden text-center lg:table-cell">
        {goalsTotal > 0 ? (
          <div className="flex items-center justify-center gap-2">
            <Progress value={goalsPercent} aria-label={`Goals ${goalsPercent} percent`} className="h-1 w-10" />
            <span className="font-mono text-[10px] text-muted-foreground tabular-nums">
              {goalsMet}/{goalsTotal}
            </span>
          </div>
        ) : (
          <span className="text-muted-foreground text-xs">n/a</span>
        )}
      </TableCell>
      <TableCell className="hidden text-center text-xs tabular-nums md:table-cell">
        {findings && findingsTotal > 0 ? (
          <div className="flex flex-col items-center gap-1">
            <span
              className="inline-flex items-center gap-1.5 text-[10px] font-medium whitespace-nowrap"
              title="Confirmed findings: Critical / High / Medium / Low"
            >
              <span className={findings.critical > 0 ? "text-rose-600 dark:text-rose-400" : "text-muted-foreground"}>
                C{findings.critical}
              </span>
              <span className={findings.high > 0 ? "text-red-700 dark:text-red-400" : "text-muted-foreground"}>
                H{findings.high}
              </span>
              <span className={findings.medium > 0 ? "text-amber-800 dark:text-amber-400" : "text-muted-foreground"}>
                M{findings.medium}
              </span>
              <span className={findings.low > 0 ? "text-slate-600 dark:text-slate-400" : "text-muted-foreground"}>
                L{findings.low}
              </span>
            </span>
            <span className="bg-muted flex h-[3px] w-16 overflow-hidden rounded-full" aria-hidden="true">
              {findings.critical > 0 && (
                <span
                  className="h-full bg-gradient-to-r from-rose-500 to-orange-400 shadow-[0_0_6px_rgb(255_56_96/0.6)]"
                  style={{ flexBasis: 0, flexGrow: findings.critical }}
                />
              )}
              {findings.high > 0 && (
                <span
                  className="h-full bg-gradient-to-r from-orange-500 to-amber-400 shadow-[0_0_6px_rgb(255_122_24/0.55)]"
                  style={{ flexBasis: 0, flexGrow: findings.high }}
                />
              )}
              {findings.medium > 0 && (
                <span
                  className="h-full bg-gradient-to-r from-amber-400 to-yellow-300 shadow-[0_0_6px_rgb(255_176_32/0.5)]"
                  style={{ flexBasis: 0, flexGrow: findings.medium }}
                />
              )}
              {findings.low > 0 && (
                <span className="h-full bg-slate-400" style={{ flexBasis: 0, flexGrow: findings.low }} />
              )}
            </span>
          </div>
        ) : (
          <span className="text-muted-foreground">0</span>
        )}
      </TableCell>
      <TableCell className="hidden text-center font-mono text-[11px] tabular-nums md:table-cell">
        {workers > 0 ? (
          <span className="text-ion inline-flex items-center gap-1.5 font-semibold">
            <LiveDot tone="ion" />
            {workers}
          </span>
        ) : (
          <span className="text-muted-foreground">0</span>
        )}
      </TableCell>
      <TableCell className="text-muted-foreground hidden text-right text-xs whitespace-nowrap tabular-nums xl:table-cell">
        <span title={task.created_at}>{fmtDateTime(task.created_unix)}</span>
      </TableCell>
      <TableCell className="hidden text-right text-xs whitespace-nowrap tabular-nums md:table-cell">
        {durationSeconds > 0 ? (
          <span className={task.status === "running" ? "text-foreground" : "text-muted-foreground"}>
            {fmtDuration(durationSeconds)}
          </span>
        ) : (
          <span className="text-muted-foreground">n/a</span>
        )}
      </TableCell>
      <TableCell
        className="hidden text-right text-xs whitespace-nowrap tabular-nums lg:table-cell"
        title={
          task.tokens
            ? `Input ${task.tokens.input_tokens.toLocaleString()} · cache read ${task.tokens.cache_read_tokens.toLocaleString()} · output ${task.tokens.output_tokens.toLocaleString()}`
            : "No token usage recorded"
        }
      >
        {task.tokens ? (
          <span className="inline-flex items-center justify-end gap-2 text-muted-foreground">
            <span>
              In <span className="text-foreground">{fmtTokens(task.tokens.input_tokens)}</span>
            </span>
            <span>
              Cache <span className="text-foreground">{fmtTokens(task.tokens.cache_read_tokens)}</span>
            </span>
            <span>
              Out <span className="text-foreground">{fmtTokens(task.tokens.output_tokens)}</span>
            </span>
          </span>
        ) : (
          <span className="text-muted-foreground">n/a</span>
        )}
      </TableCell>
      <TableCell
        className="hidden text-right font-mono text-[11px] tabular-nums lg:table-cell"
        title={
          (task.unpriced_calls ?? 0) > 0
            ? `${task.unpriced_calls} call(s) on this task have no known price and are excluded`
            : "Every call on this task is priced"
        }
      >
        {typeof task.cost_usd === "number" && (task.cost_usd > 0 || (task.unpriced_calls ?? 0) > 0) ? (
          <span className="text-foreground">
            {fmtUSD(task.cost_usd)}
            {(task.unpriced_calls ?? 0) > 0 && <span className="text-muted-foreground">+</span>}
          </span>
        ) : (
          <span className="text-muted-foreground">—</span>
        )}
      </TableCell>
      <TableCell className="sticky right-0 z-10 w-48 bg-card text-right shadow-[-1px_0_0_0_hsl(var(--border))] group-hover:bg-muted/50 group-focus-within:bg-muted/40 group-data-[state=selected]:bg-muted">
        <div className="flex items-center justify-end gap-0 sm:gap-0.5">
          <Button
            size="icon"
            variant="ghost"
            asChild
            aria-label={`View task #${task.id} details`}
            title="View task details"
          >
            <Link href={`/function/tasks/detail?id=${encodeURIComponent(task.id)}`}>
              <EyeIcon />
            </Link>
          </Button>
          <TaskControlButton task={task} onControl={onControl} />
          <TaskPinAction task={task} onTogglePinned={onTogglePinned} />
          <TaskArchiveAction task={task} onArchive={onArchive} />
          <DeleteTaskDialog task={task} onDelete={onDelete} />
        </div>
      </TableCell>
    </TableRow>
  );
});

function TaskNameEditor({ task, onRename }: { task: Task; onRename: (task: Task, name: string) => Promise<void> }) {
  const [editing, setEditing] = React.useState(false);
  const [name, setName] = React.useState(task.name ?? "");
  const [saving, setSaving] = React.useState(false);
  const inputRef = React.useRef<HTMLInputElement>(null);
  const cancelOnBlurRef = React.useRef(false);

  React.useEffect(() => {
    if (!editing) setName(task.name ?? "");
  }, [editing, task.name]);

  async function finishEditing() {
    if (cancelOnBlurRef.current) {
      cancelOnBlurRef.current = false;
      setName(task.name ?? "");
      setEditing(false);
      return;
    }

    const next = name.trim();
    if (!next || next === task.name?.trim()) {
      setName(task.name ?? "");
      setEditing(false);
      return;
    }

    setSaving(true);
    try {
      await onRename(task, next);
      setEditing(false);
    } catch {
      requestAnimationFrame(() => inputRef.current?.focus());
    } finally {
      setSaving(false);
    }
  }

  if (editing) {
    return (
      <div className="flex min-w-0 flex-1 items-center gap-1">
        <Input
          ref={inputRef}
          value={name}
          maxLength={200}
          autoFocus
          disabled={saving}
          aria-label={`Task #${task.id} name`}
          className="h-7 min-w-28 max-w-48 px-2 font-medium"
          onFocus={(event) => event.currentTarget.select()}
          onChange={(event) => setName(event.target.value)}
          onBlur={() => void finishEditing()}
          onKeyDown={(event) => {
            if (event.key === "Enter") {
              event.preventDefault();
              event.currentTarget.blur();
            } else if (event.key === "Escape") {
              event.preventDefault();
              cancelOnBlurRef.current = true;
              event.currentTarget.blur();
            }
          }}
        />
        {saving && <Spinner className="shrink-0" />}
      </div>
    );
  }

  const displayName = task.name?.trim();

  return (
    <div className="flex min-w-0 flex-1 items-center gap-1">
      <Link
        href={`/function/tasks/detail?id=${encodeURIComponent(task.id)}`}
        className="min-w-0 truncate rounded-sm hover:underline focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring"
        title={displayName || task.description}
      >
        {displayName || task.description || <span className="text-muted-foreground">Untitled</span>}
      </Link>
      <Button
        type="button"
        variant="ghost"
        size="icon-xs"
        className="hidden shrink-0 transition-opacity sm:inline-flex [@media(hover:hover)]:opacity-0 [@media(hover:hover)]:group-focus-within:opacity-100 [@media(hover:hover)]:group-hover:opacity-100"
        aria-label={`Rename task #${task.id}`}
        title="Rename"
        onClick={() => {
          setName(task.name ?? "");
          setEditing(true);
        }}
      >
        <PencilIcon />
      </Button>
    </div>
  );
}

function taskPinIcon(pinning: boolean, pinned: boolean) {
  if (pinning) return <Spinner />;
  if (pinned) return <PinOffIcon />;
  return <PinIcon />;
}

function TaskPinAction({ task, onTogglePinned }: { task: Task; onTogglePinned: (task: Task) => Promise<void> }) {
  const [pinning, setPinning] = React.useState(false);
  const pinned = taskIsPinned(task);

  return (
    <Button
      type="button"
      variant="ghost"
      size="icon"
      disabled={pinning}
      aria-label={pinned ? `Unpin task #${task.id}` : `Pin task #${task.id}`}
      title={pinned ? "Unpin" : "Pin"}
      onClick={async () => {
        setPinning(true);
        try {
          await onTogglePinned(task);
        } finally {
          setPinning(false);
        }
      }}
    >
      {taskPinIcon(pinning, pinned)}
    </Button>
  );
}

// The three icon states are separate, not nested ternaries: Biome baseline bans noNestedTernary.
function taskControlIcon(pending: boolean, action: "pause" | "resume" | null) {
  if (pending) return <Loader2Icon className="animate-spin" />;
  if (action === "resume") return <PlayIcon />;
  return <PauseIcon />;
}

// TaskControlButton is the inline pause/resume toggle. Terminal tasks render disabled, not hidden,
// so the action column keeps a constant width and buttons do not shift by status.
function TaskControlButton({
  task,
  onControl,
}: {
  task: Task;
  onControl: (id: string, action: "pause" | "resume") => Promise<void>;
}) {
  const [pending, setPending] = React.useState(false);
  const action = taskControlAction(task.status);
  const label = action === "resume" ? `Resume task #${task.id}` : `Pause task #${task.id}`;
  return (
    <Button
      size="icon"
      variant="ghost"
      aria-label={label}
      title={action ? label : "Cannot pause or resume in this state"}
      disabled={!action || pending}
      onClick={async () => {
        if (!action) return;
        setPending(true);
        try {
          await onControl(task.id, action);
        } finally {
          setPending(false);
        }
      }}
    >
      {taskControlIcon(pending, action)}
    </Button>
  );
}

function archiveBlockReason(task: Task): string {
  if (task.queued) return "Queued tasks must be paused first";
  if (!ARCHIVABLE_STATUSES.has(task.status)) return "Running or unfinished tasks must be paused first";
  if (task.archive_blocked_by_task_id) {
    return `Task #${task.archive_blocked_by_task_id} (unarchived) inherits this task; archive the dependency first`;
  }
  return "";
}

function ArchiveConfirmDialog({
  count,
  trigger,
  onConfirm,
}: {
  count: number;
  trigger: React.ReactNode;
  onConfirm: () => Promise<void>;
}) {
  const [open, setOpen] = React.useState(false);
  const [pending, setPending] = React.useState(false);
  return (
    <AlertDialog open={open} onOpenChange={(next) => !pending && setOpen(next)}>
      <AlertDialogTrigger asChild>{trigger}</AlertDialogTrigger>
      <AlertDialogContent>
        <AlertDialogHeader>
          <AlertDialogTitle>{count === 1 ? "Archive task" : `Archive ${count} tasks`}</AlertDialogTitle>
          <AlertDialogDescription className="[overflow-wrap:anywhere]">
            Archiving stops scheduling and compresses the graph, LLM history, files, and exclusive assets and traffic
            into local cold storage. Restore from "Archived" afterwards.
          </AlertDialogDescription>
        </AlertDialogHeader>
        <AlertDialogFooter>
          <AlertDialogCancel disabled={pending}>Cancel</AlertDialogCancel>
          <AlertDialogAction
            disabled={pending}
            onClick={async (event) => {
              event.preventDefault();
              setPending(true);
              try {
                await onConfirm();
                setOpen(false);
              } finally {
                setPending(false);
              }
            }}
          >
            {pending && <Spinner data-icon="inline-start" />}
            Confirm archive
          </AlertDialogAction>
        </AlertDialogFooter>
      </AlertDialogContent>
    </AlertDialog>
  );
}

function TaskArchiveAction({ task, onArchive }: { task: Task; onArchive: (task: Task) => Promise<void> }) {
  const reason = archiveBlockReason(task);
  const trigger = (
    <Button size="icon" variant="ghost" disabled={Boolean(reason)} aria-label={`Archive task #${task.id}`}>
      <ArchiveIcon />
    </Button>
  );
  if (reason) {
    return (
      <Tooltip>
        <TooltipTrigger asChild>
          <span className="inline-flex">{trigger}</span>
        </TooltipTrigger>
        <TooltipContent>{reason}</TooltipContent>
      </Tooltip>
    );
  }
  return <ArchiveConfirmDialog count={1} trigger={trigger} onConfirm={() => onArchive(task)} />;
}

const ARCHIVE_PROCESSING_STATES = new Set<TaskArchiveState>([
  "archive_queued",
  "archiving",
  "restore_queued",
  "restoring",
  "delete_queued",
  "deleting",
]);

const ARCHIVE_FAILED_STATES = new Set<TaskArchiveState>(["archive_failed", "restore_failed", "delete_failed"]);

function archiveStateLabel(state: TaskArchiveState): string {
  const labels: Record<TaskArchiveState, string> = {
    archive_queued: "Waiting to archive",
    archiving: "Archiving",
    archive_failed: "Archive failed",
    ready: "Restorable",
    restore_queued: "Waiting to restore",
    restoring: "Restoring",
    restore_failed: "Restore failed",
    delete_queued: "Waiting to delete",
    deleting: "Deleting",
    delete_failed: "Delete failed",
  };
  return labels[state];
}

function ArchiveStateBadge({ state }: { state: TaskArchiveState }) {
  let variant: "default" | "secondary" | "destructive" | "outline" = "outline";
  if (state === "ready") variant = "secondary";
  if (ARCHIVE_PROCESSING_STATES.has(state)) variant = "default";
  if (ARCHIVE_FAILED_STATES.has(state)) variant = "destructive";
  return <Badge variant={variant}>{archiveStateLabel(state)}</Badge>;
}

function formatArchiveBytes(bytes: number): string {
  if (bytes <= 0) return "n/a";
  if (bytes >= 1024 ** 3) return `${(bytes / 1024 ** 3).toFixed(1)} GB`;
  if (bytes >= 1024 ** 2) return `${(bytes / 1024 ** 2).toFixed(1)} MB`;
  if (bytes >= 1024) return `${(bytes / 1024).toFixed(1)} KB`;
  return `${bytes} B`;
}

function archiveCompressionLabel(archive: TaskArchive): string {
  if (archive.original_size <= 0 || archive.compressed_size <= 0) return "n/a";
  const saved = Math.max(0, 100 - (archive.compressed_size / archive.original_size) * 100);
  return `${formatArchiveBytes(archive.compressed_size)} · ${saved.toFixed(0)}% saved`;
}

function archiveDataTotal(archive: TaskArchive): number {
  return Object.values(archive.data_counts).reduce((sum, value) => sum + (Number(value) || 0), 0);
}

function archiveDate(value?: string): string {
  if (!value) return "n/a";
  const date = new Date(value);
  if (Number.isNaN(date.getTime())) return "n/a";
  return date.toLocaleString("en-US");
}

function ArchiveDeleteDialog({
  archives,
  onConfirm,
  trigger,
}: {
  archives: TaskArchive[];
  onConfirm: () => Promise<void>;
  trigger: React.ReactNode;
}) {
  const [open, setOpen] = React.useState(false);
  const [pending, setPending] = React.useState(false);
  const rows = archives.reduce((sum, archive) => sum + archiveDataTotal(archive), 0);
  const bytes = archives.reduce((sum, archive) => sum + archive.compressed_size, 0);
  return (
    <AlertDialog open={open} onOpenChange={(next) => !pending && setOpen(next)}>
      <AlertDialogTrigger asChild>{trigger}</AlertDialogTrigger>
      <AlertDialogContent>
        <AlertDialogHeader>
          <AlertDialogTitle>Permanently delete {archives.length} task archives?</AlertDialogTitle>
          <AlertDialogDescription className="[overflow-wrap:anywhere]">
            This permanently deletes about {formatArchiveBytes(bytes)} of archives and {rows.toLocaleString()} related
            data snapshots. This cannot be undone.
          </AlertDialogDescription>
        </AlertDialogHeader>
        <AlertDialogFooter>
          <AlertDialogCancel disabled={pending}>Cancel</AlertDialogCancel>
          <AlertDialogAction
            variant="destructive"
            disabled={pending}
            onClick={async (event) => {
              event.preventDefault();
              setPending(true);
              try {
                await onConfirm();
                setOpen(false);
              } finally {
                setPending(false);
              }
            }}
          >
            {pending && <Spinner data-icon="inline-start" />}
            Delete permanently
          </AlertDialogAction>
        </AlertDialogFooter>
      </AlertDialogContent>
    </AlertDialog>
  );
}

function TaskArchivesPanel({ onChanged }: { onChanged: () => void }) {
  const [archives, setArchives] = React.useState<TaskArchive[]>([]);
  const [query, setQuery] = React.useState("");
  const [stateFilter, setStateFilter] = React.useState("all");
  const [page, setPage] = React.useState(1);
  const [pageSize, setPageSize] = React.useState(20);
  const [total, setTotal] = React.useState(0);
  const [selected, setSelected] = React.useState<Set<number>>(() => new Set());
  const [loading, setLoading] = React.useState(true);
  const pendingRestoreIDs = React.useRef(new Set<number>());

  const load = React.useCallback(async () => {
    try {
      const result = await api.taskArchives({
        page,
        size: pageSize,
        q: query.trim(),
        state: stateFilter === "all" ? undefined : stateFilter,
      });
      setArchives(result.items);
      setTotal(result.total);
      setSelected((current) => {
        const visible = new Set(result.items.map((archive) => archive.id));
        return new Set([...current].filter((id) => visible.has(id)));
      });
      const pending = [...pendingRestoreIDs.current];
      if (pending.length > 0) {
        const states = await Promise.allSettled(pending.map((id) => api.taskArchive(id)));
        let restored = false;
        states.forEach((state, index) => {
          if (state.status !== "rejected" || !(state.reason instanceof Error)) return;
          if (!state.reason.message.includes("archive does not exist")) return;
          pendingRestoreIDs.current.delete(pending[index]);
          restored = true;
        });
        if (restored) onChanged();
      }
    } catch (error) {
      toast.error(`Failed to load archives: ${(error as Error).message}`);
      // Rethrow so the shared poller backs off instead of toast-spamming
      // every 2s while the backend is down (FE-6). Manual callers catch.
      throw error;
    } finally {
      setLoading(false);
    }
  }, [onChanged, page, pageSize, query, stateFilter]);

  usePolling(
    async () => {
      await load();
    },
    { intervalMs: 2_000 },
  );

  const selectable = React.useMemo(
    () => archives.filter((archive) => !ARCHIVE_PROCESSING_STATES.has(archive.state)),
    [archives],
  );
  const selectedArchives = React.useMemo(
    () => archives.filter((archive) => selected.has(archive.id)),
    [archives, selected],
  );
  const restorable = selectedArchives.filter(
    (archive) => archive.state === "ready" || archive.state === "restore_failed",
  );
  const deletable = selectedArchives.filter(
    (archive) => archive.state === "ready" || archive.state === "delete_failed",
  );
  const selectedAll = selectable.length > 0 && selectable.every((archive) => selected.has(archive.id));
  const selectedSome = selectable.some((archive) => selected.has(archive.id));

  const afterAction = React.useCallback(() => {
    setSelected(new Set());
    void load().catch(() => {
      // load() already toasted; the poller will retry with backoff.
    });
    onChanged();
  }, [load, onChanged]);

  async function restoreMany(items: TaskArchive[]) {
    try {
      const result =
        items.length === 1
          ? {
              items: [
                {
                  id: String(items[0].id),
                  ok: true,
                  queued: true,
                  archive_id: (await api.restoreTaskArchive(items[0].id)).id,
                },
              ],
            }
          : await api.restoreTaskArchives(items.map((archive) => archive.id));
      const succeeded = result.items.filter((item) => item.ok).length;
      const failed = result.items.length - succeeded;
      for (const item of result.items) {
        const archiveID = Number(item.archive_id ?? item.id);
        if (item.ok && Number.isSafeInteger(archiveID) && archiveID > 0) pendingRestoreIDs.current.add(archiveID);
      }
      if (succeeded > 0) toast.success(`Queued ${succeeded} tasks for restore`);
      if (failed > 0) toast.error(`${failed} tasks could not be restored`);
      afterAction();
    } catch (error) {
      toast.error(`Restore failed: ${(error as Error).message}`);
    }
  }

  async function deleteMany(items: TaskArchive[]) {
    try {
      const result =
        items.length === 1
          ? {
              items: [
                {
                  id: String(items[0].id),
                  ok: true,
                  queued: true,
                  archive_id: (await api.deleteTaskArchive(items[0].id)).id,
                },
              ],
            }
          : await api.deleteTaskArchives(items.map((archive) => archive.id));
      const succeeded = result.items.filter((item) => item.ok).length;
      const failed = result.items.length - succeeded;
      if (succeeded > 0) toast.success(`Queued ${succeeded} archives for permanent deletion`);
      if (failed > 0) toast.error(`${failed} archives could not be deleted`);
      afterAction();
    } catch (error) {
      toast.error(`Permanent delete failed: ${(error as Error).message}`);
      throw error;
    }
  }

  async function retry(archive: TaskArchive) {
    try {
      if (archive.state === "archive_failed") await api.archiveTask(String(archive.task_id));
      if (archive.state === "restore_failed") await api.restoreTaskArchive(archive.id);
      if (archive.state === "delete_failed") await api.deleteTaskArchive(archive.id);
      toast.success("Requeued for processing");
      afterAction();
    } catch (error) {
      toast.error(`Retry failed: ${(error as Error).message}`);
    }
  }

  return (
    <Card>
      <CardContent className="flex flex-col gap-4 px-0 pt-6">
        <div className="flex flex-wrap items-center gap-2 px-4 lg:px-6">
          <div className="relative w-full sm:max-w-xs">
            <SearchIcon className="pointer-events-none absolute top-1/2 left-2.5 size-4 -translate-y-1/2 text-muted-foreground" />
            <Input
              value={query}
              onChange={(event) => {
                setQuery(event.target.value);
                setPage(1);
              }}
              placeholder="Search task name / description / ID"
              className="pl-8"
            />
          </div>
          <Select
            value={stateFilter}
            onValueChange={(value) => {
              setStateFilter(value);
              setPage(1);
            }}
          >
            <SelectTrigger className="w-36" aria-label="Filter archived tasks by status">
              <SelectValue placeholder="State" />
            </SelectTrigger>
            <SelectContent>
              <SelectGroup>
                <SelectItem value="all">All states</SelectItem>
                <SelectItem value="archive_queued">Waiting to archive</SelectItem>
                <SelectItem value="archiving">Archiving</SelectItem>
                <SelectItem value="ready">Restorable</SelectItem>
                <SelectItem value="restore_queued">Waiting to restore</SelectItem>
                <SelectItem value="restoring">Restoring</SelectItem>
                <SelectItem value="delete_queued">Waiting to delete</SelectItem>
                <SelectItem value="deleting">Deleting</SelectItem>
                <SelectItem value="archive_failed">Archive failed</SelectItem>
                <SelectItem value="restore_failed">Restore failed</SelectItem>
                <SelectItem value="delete_failed">Delete failed</SelectItem>
              </SelectGroup>
            </SelectContent>
          </Select>
          <span className="text-muted-foreground text-xs tabular-nums">{total} archives</span>
          {selectedArchives.length > 0 && (
            <>
              <span className="text-xs tabular-nums">{selectedArchives.length} selected</span>
              {restorable.length > 0 && (
                <Button size="sm" variant="outline" onClick={() => void restoreMany(restorable)}>
                  <Undo2Icon data-icon="inline-start" />
                  Restore {restorable.length}
                </Button>
              )}
              {deletable.length > 0 && (
                <ArchiveDeleteDialog
                  archives={deletable}
                  onConfirm={() => deleteMany(deletable)}
                  trigger={
                    <Button size="sm" variant="destructive">
                      <Trash2Icon data-icon="inline-start" />
                      Delete {deletable.length}
                    </Button>
                  }
                />
              )}
            </>
          )}
        </div>
        {loading ? (
          <div className="flex justify-center py-20">
            <Spinner />
          </div>
        ) : archives.length === 0 ? (
          <Empty className="mx-4 border border-dashed lg:mx-6">
            <EmptyHeader>
              <EmptyTitle>No task archives yet</EmptyTitle>
              <EmptyDescription>Paused or finished tasks can be archived from the current task list.</EmptyDescription>
            </EmptyHeader>
          </Empty>
        ) : (
          <Table className="**:data-[slot='table-cell']:px-4 **:data-[slot='table-head']:px-4">
            <TableHeader className="[&_tr]:border-t">
              <TableRow>
                <TableHead className="w-10">
                  <Checkbox
                    checked={selectedAll || (selectedSome ? "indeterminate" : false)}
                    onCheckedChange={(checked) =>
                      setSelected(checked === true ? new Set(selectable.map((archive) => archive.id)) : new Set())
                    }
                    aria-label="Select archives on this page"
                  />
                </TableHead>
                <TableHead>Task</TableHead>
                <TableHead>Original status</TableHead>
                <TableHead>Category</TableHead>
                <TableHead>Archived at</TableHead>
                <TableHead>Compressed size</TableHead>
                <TableHead>Data size</TableHead>
                <TableHead className="min-w-44">State</TableHead>
                <TableHead className="text-right">Actions</TableHead>
              </TableRow>
            </TableHeader>
            <TableBody>
              {archives.map((archive) => {
                const processing = ARCHIVE_PROCESSING_STATES.has(archive.state);
                const canRestore = archive.state === "ready" || archive.state === "restore_failed";
                const canDelete = archive.state === "ready" || archive.state === "delete_failed";
                return (
                  <TableRow key={archive.id} data-state={selected.has(archive.id) ? "selected" : undefined}>
                    <TableCell>
                      <Checkbox
                        checked={selected.has(archive.id)}
                        disabled={processing}
                        onCheckedChange={(checked) =>
                          setSelected((current) => {
                            const next = new Set(current);
                            if (checked === true) next.add(archive.id);
                            else next.delete(archive.id);
                            return next;
                          })
                        }
                        aria-label={`Select task archive #${archive.task_id}`}
                      />
                    </TableCell>
                    <TableCell className="max-w-sm">
                      <div className="flex min-w-0 flex-col gap-0.5">
                        <span className="truncate font-medium">
                          {archive.task_name || archive.task_description || `Task #${archive.task_id}`}
                        </span>
                        <span className="text-muted-foreground truncate text-xs">
                          #{archive.task_id} · {archive.task_description}
                        </span>
                      </div>
                    </TableCell>
                    <TableCell>
                      <StatusBadge domain="task" value={archive.original_status} dot />
                    </TableCell>
                    <TableCell className="text-muted-foreground">{archive.category_name || "Uncategorized"}</TableCell>
                    <TableCell className="text-muted-foreground whitespace-nowrap text-xs">
                      {archiveDate(archive.archived_at || archive.requested_at)}
                    </TableCell>
                    <TableCell
                      className="whitespace-nowrap text-xs"
                      title={`Before compression ${formatArchiveBytes(archive.original_size)}`}
                    >
                      {archiveCompressionLabel(archive)}
                    </TableCell>
                    <TableCell className="text-xs tabular-nums">{archiveDataTotal(archive).toLocaleString()}</TableCell>
                    <TableCell>
                      <div className="flex min-w-0 flex-col gap-1.5">
                        <ArchiveStateBadge state={archive.state} />
                        {processing && <Progress value={archive.progress} />}
                        {archive.error && (
                          <p className="text-destructive text-xs [overflow-wrap:anywhere]">{archive.error}</p>
                        )}
                        {[...new Set(archive.warnings ?? [])].map((warning) => (
                          <p
                            key={warning}
                            className="text-amber-700 text-xs [overflow-wrap:anywhere] dark:text-amber-400"
                          >
                            {warning}
                          </p>
                        ))}
                        <span className="text-muted-foreground text-xs">
                          {archive.phase} · {archive.progress}%
                        </span>
                      </div>
                    </TableCell>
                    <TableCell className="text-right">
                      <div className="flex justify-end gap-0.5">
                        {ARCHIVE_FAILED_STATES.has(archive.state) && (
                          <Button
                            size="icon"
                            variant="ghost"
                            onClick={() => void retry(archive)}
                            aria-label="Retry archive operation"
                            title="Retry"
                          >
                            <Undo2Icon />
                          </Button>
                        )}
                        {canRestore && (
                          <Button
                            size="icon"
                            variant="ghost"
                            onClick={() => void restoreMany([archive])}
                            aria-label="Restore task"
                            title="Restore task"
                          >
                            <Undo2Icon />
                          </Button>
                        )}
                        {canDelete && (
                          <ArchiveDeleteDialog
                            archives={[archive]}
                            onConfirm={() => deleteMany([archive])}
                            trigger={
                              <Button
                                size="icon"
                                variant="ghost"
                                aria-label="Delete archive permanently"
                                title="Delete permanently"
                              >
                                <Trash2Icon />
                              </Button>
                            }
                          />
                        )}
                      </div>
                    </TableCell>
                  </TableRow>
                );
              })}
            </TableBody>
          </Table>
        )}
        <TablePagination
          page={page}
          pageSize={pageSize}
          total={total}
          onPageChange={setPage}
          onPageSizeChange={(size) => {
            setPageSize(size);
            setPage(1);
          }}
        />
      </CardContent>
    </Card>
  );
}

const emptyDeleteOptions = (): DeleteTaskOptions => ({
  delete_assets: false,
  delete_traffic: false,
  delete_files: false,
  delete_findings: false,
  delete_llm_records: false,
});

const deleteOptionKeys: (keyof DeleteTaskOptions)[] = [
  "delete_assets",
  "delete_traffic",
  "delete_files",
  "delete_findings",
  "delete_llm_records",
];

// DeleteOptionFields renders the "also clean up related data" checkbox block shared by the
// single-task and bulk delete dialogs. idPrefix keeps the label/input ids unique when
// several dialogs live in the same table.
function DeleteOptionFields({
  idPrefix,
  options,
  onOptionsChange,
  disabled,
}: {
  idPrefix: string;
  options: DeleteTaskOptions;
  onOptionsChange: React.Dispatch<React.SetStateAction<DeleteTaskOptions>>;
  disabled: boolean;
}) {
  const selectedCount = deleteOptionKeys.filter((key) => options[key]).length;
  let allChecked: boolean | "indeterminate" = false;
  if (selectedCount === deleteOptionKeys.length) {
    allChecked = true;
  } else if (selectedCount > 0) {
    allChecked = "indeterminate";
  }

  const updateOption = (key: keyof DeleteTaskOptions, checked: boolean) => {
    onOptionsChange((current) => ({ ...current, [key]: checked }));
  };

  const updateAllOptions = (checked: boolean) => {
    onOptionsChange({
      delete_assets: checked,
      delete_traffic: checked,
      delete_files: checked,
      delete_findings: checked,
      delete_llm_records: checked,
    });
  };

  return (
    <FieldSet disabled={disabled}>
      <FieldLegend variant="label">Also clean up related data</FieldLegend>
      <FieldGroup className="gap-3">
        <Field orientation="horizontal">
          <Checkbox
            id={`delete-all-${idPrefix}`}
            checked={allChecked}
            onCheckedChange={(checked) => updateAllOptions(checked === true)}
          />
          <FieldContent>
            <FieldLabel htmlFor={`delete-all-${idPrefix}`}>Delete everything</FieldLabel>
            <FieldDescription>
              Selects every related data type below: assets, traffic, files, findings, and LLM request/response records.
            </FieldDescription>
          </FieldContent>
        </Field>
        <Field orientation="horizontal">
          <Checkbox
            id={`delete-assets-${idPrefix}`}
            checked={options.delete_assets}
            onCheckedChange={(checked) => updateOption("delete_assets", checked === true)}
          />
          <FieldContent>
            <FieldLabel htmlFor={`delete-assets-${idPrefix}`}>Related assets</FieldLabel>
            <FieldDescription>
              Deletes assets that belong only to this task; shared assets are just unlinked from it.
            </FieldDescription>
          </FieldContent>
        </Field>
        <Field orientation="horizontal">
          <Checkbox
            id={`delete-traffic-${idPrefix}`}
            checked={options.delete_traffic}
            onCheckedChange={(checked) => updateOption("delete_traffic", checked === true)}
          />
          <FieldContent>
            <FieldLabel htmlFor={`delete-traffic-${idPrefix}`}>Related traffic</FieldLabel>
            <FieldDescription>
              Deletes by exact hostname of the related assets; shared hosts still used by other tasks are kept.
            </FieldDescription>
          </FieldContent>
        </Field>
        <Field orientation="horizontal">
          <Checkbox
            id={`delete-files-${idPrefix}`}
            checked={options.delete_files}
            onCheckedChange={(checked) => updateOption("delete_files", checked === true)}
          />
          <FieldContent>
            <FieldLabel htmlFor={`delete-files-${idPrefix}`}>Task files</FieldLabel>
            <FieldDescription>
              Deletes uploads, command output, and other artifacts in this task's working directory.
            </FieldDescription>
          </FieldContent>
        </Field>
        <Field orientation="horizontal">
          <Checkbox
            id={`delete-findings-${idPrefix}`}
            checked={options.delete_findings}
            onCheckedChange={(checked) => updateOption("delete_findings", checked === true)}
          />
          <FieldContent>
            <FieldLabel htmlFor={`delete-findings-${idPrefix}`}>Related findings</FieldLabel>
            <FieldDescription>
              Permanently deletes the standalone finding records and reports this task produced.
            </FieldDescription>
          </FieldContent>
        </Field>
        <Field orientation="horizontal">
          <Checkbox
            id={`delete-llm-records-${idPrefix}`}
            checked={options.delete_llm_records}
            onCheckedChange={(checked) => updateOption("delete_llm_records", checked === true)}
          />
          <FieldContent>
            <FieldLabel htmlFor={`delete-llm-records-${idPrefix}`}>LLM request/response records</FieldLabel>
            <FieldDescription>
              Permanently deletes the LLM requests, responses, tokens, and error details recorded for this task.
            </FieldDescription>
          </FieldContent>
        </Field>
      </FieldGroup>
    </FieldSet>
  );
}

function DeleteTaskDialog({
  task,
  onDelete,
}: {
  task: Task;
  onDelete: (id: string, options: DeleteTaskOptions) => Promise<void>;
}) {
  const [open, setOpen] = React.useState(false);
  const [deleting, setDeleting] = React.useState(false);
  const [options, setOptions] = React.useState<DeleteTaskOptions>(emptyDeleteOptions);

  const handleOpenChange = (next: boolean) => {
    if (deleting) return;
    setOpen(next);
    if (next) setOptions(emptyDeleteOptions());
  };

  const handleDelete = async () => {
    setDeleting(true);
    try {
      await onDelete(task.id, options);
      setOpen(false);
    } finally {
      setDeleting(false);
    }
  };

  return (
    <AlertDialog open={open} onOpenChange={handleOpenChange}>
      <AlertDialogTrigger asChild>
        <Button size="icon" variant="outline" aria-label={`Delete task #${task.id}`} title="Delete task">
          <Trash2Icon className="text-destructive" />
        </Button>
      </AlertDialogTrigger>
      <AlertDialogContent>
        <AlertDialogHeader>
          <AlertDialogTitle>Delete task #{task.id}?</AlertDialogTitle>
          <AlertDialogDescription className="break-words">
            {task.description ? (
              <>
                "
                <span className="break-all">
                  {task.description.length > 80 ? `${task.description.slice(0, 80)}...` : task.description}
                </span>
                "
              </>
            ) : (
              "this task"
            )}
            will be permanently deleted along with its run records and exploration trail.
          </AlertDialogDescription>
        </AlertDialogHeader>
        <DeleteOptionFields idPrefix={task.id} options={options} onOptionsChange={setOptions} disabled={deleting} />
        <AlertDialogFooter>
          <AlertDialogCancel disabled={deleting}>Cancel</AlertDialogCancel>
          <AlertDialogAction
            variant="destructive"
            disabled={deleting}
            onClick={(event) => {
              event.preventDefault();
              void handleDelete();
            }}
          >
            {deleting && <Spinner data-icon="inline-start" />}
            {deleting ? "Deleting" : "Delete"}
          </AlertDialogAction>
        </AlertDialogFooter>
      </AlertDialogContent>
    </AlertDialog>
  );
}

// BulkDeleteTasksDialog deletes every checked task with one shared set of cleanup options.
// The backend has no batch endpoint, so deletion runs one task at a time (see deleteTasks)
// and the button shows live progress.
// MoveTasksCategoryDialog confirms a target before applying, so a mis-click on a
// large selection cannot silently re-file every task. UNCATEGORIZED_VALUE stands
// in for "no category" because Select rejects an empty string value.
function MoveTasksCategoryDialog({
  categories,
  count,
  moving,
  onMove,
}: {
  categories: TaskCategory[];
  count: number;
  moving: boolean;
  onMove: (categoryID?: number) => Promise<void>;
}) {
  const [open, setOpen] = React.useState(false);
  const [target, setTarget] = React.useState(UNCATEGORIZED_VALUE);

  const handleOpenChange = (next: boolean) => {
    if (moving) return;
    setOpen(next);
    if (next) setTarget(UNCATEGORIZED_VALUE);
  };

  return (
    <Dialog open={open} onOpenChange={handleOpenChange}>
      <DialogTrigger asChild>
        <Button size="sm" variant="outline">
          <FolderInputIcon data-icon="inline-start" /> Change category
        </Button>
      </DialogTrigger>
      <DialogContent>
        <DialogHeader>
          <DialogTitle>Change category for {count} selected tasks</DialogTitle>
          <DialogDescription>
            The target category applies to every selected task; choosing "Uncategorized" removes them from their current
            category.
          </DialogDescription>
        </DialogHeader>
        <Field>
          <FieldLabel htmlFor="bulk-category">Target category</FieldLabel>
          <Select value={target} onValueChange={setTarget} disabled={moving}>
            <SelectTrigger id="bulk-category" aria-label="Move selected tasks to category" className="w-full">
              <SelectValue placeholder="Select category" />
            </SelectTrigger>
            <SelectContent>
              <SelectGroup>
                <SelectItem value={UNCATEGORIZED_VALUE}>Uncategorized</SelectItem>
                {categories.map((category) => (
                  <SelectItem key={category.id} value={String(category.id)}>
                    {category.name}
                  </SelectItem>
                ))}
              </SelectGroup>
            </SelectContent>
          </Select>
          {categories.length === 0 && (
            <FieldDescription>No categories yet. Create one in "Category manager" first.</FieldDescription>
          )}
        </Field>
        <DialogFooter>
          <DialogClose asChild>
            <Button variant="outline" disabled={moving}>
              Cancel
            </Button>
          </DialogClose>
          <Button
            disabled={moving}
            onClick={() => {
              void onMove(target === UNCATEGORIZED_VALUE ? undefined : Number(target))
                .then(() => setOpen(false))
                .catch((err) => {
                  toast.error(`Move failed: ${err instanceof Error ? err.message : String(err)}`);
                });
            }}
          >
            {moving && <Spinner data-icon="inline-start" />}
            Move
          </Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  );
}

function BulkDeleteTasksDialog({
  ids,
  onDelete,
}: {
  ids: string[];
  onDelete: (ids: string[], options: DeleteTaskOptions, onProgress: (done: number) => void) => Promise<void>;
}) {
  const [open, setOpen] = React.useState(false);
  const [deleting, setDeleting] = React.useState(false);
  const [done, setDone] = React.useState(0);
  const [options, setOptions] = React.useState<DeleteTaskOptions>(emptyDeleteOptions);

  const handleOpenChange = (next: boolean) => {
    if (deleting) return;
    setOpen(next);
    if (next) {
      setOptions(emptyDeleteOptions());
      setDone(0);
    }
  };

  const handleDelete = async () => {
    setDeleting(true);
    setDone(0);
    try {
      await onDelete(ids, options, setDone);
      setOpen(false);
    } finally {
      setDeleting(false);
    }
  };

  return (
    <AlertDialog open={open} onOpenChange={handleOpenChange}>
      <AlertDialogTrigger asChild>
        <Button size="sm" variant="outline">
          <Trash2Icon className="text-destructive" />
          Delete selected {ids.length}
        </Button>
      </AlertDialogTrigger>
      <AlertDialogContent className="max-h-[85vh] overflow-y-auto">
        <AlertDialogHeader>
          <AlertDialogTitle>Delete {ids.length} selected tasks?</AlertDialogTitle>
          <AlertDialogDescription>
            Their run records and exploration trails are permanently deleted. The cleanup options below apply to every
            selected task.
          </AlertDialogDescription>
        </AlertDialogHeader>
        <div className="text-muted-foreground flex flex-wrap gap-1 text-xs">
          {ids.slice(0, 30).map((id) => (
            <code key={id} className="bg-muted rounded px-1.5 py-0.5 font-mono">
              #{id}
            </code>
          ))}
          {ids.length > 30 && <span className="self-center">... {ids.length} total</span>}
        </div>
        <DeleteOptionFields idPrefix="bulk" options={options} onOptionsChange={setOptions} disabled={deleting} />
        <AlertDialogFooter>
          <AlertDialogCancel disabled={deleting}>Cancel</AlertDialogCancel>
          <AlertDialogAction
            variant="destructive"
            disabled={deleting}
            onClick={(event) => {
              event.preventDefault();
              void handleDelete();
            }}
          >
            {deleting && <Spinner data-icon="inline-start" />}
            {deleting ? `Deleting ${done}/${ids.length}` : `Delete ${ids.length} tasks`}
          </AlertDialogAction>
        </AlertDialogFooter>
      </AlertDialogContent>
    </AlertDialog>
  );
}

// CreateTaskSheet is the new-task drawer. Its form state lives HERE, not in TasksPage: with
// description/goal held by the page component every keystroke re-rendered the whole task table
// behind the drawer (plus its sticky column and 20 AlertDialog trees), which showed up as
// input lag. Now typing only re-renders the drawer.
function SourceTaskPicker({
  tasks,
  value,
  onValueChange,
  portalContainer,
}: {
  tasks: Task[];
  value: string[];
  onValueChange: (value: string[]) => void;
  portalContainer?: React.RefObject<HTMLElement | null>;
}) {
  const tasksByID = React.useMemo(() => new Map(tasks.map((task) => [task.id, task])), [tasks]);
  const taskIDs = React.useMemo(() => tasks.map((task) => task.id), [tasks]);
  const atLimit = value.length >= MAX_SOURCE_TASKS;

  const handleValueChange = (next: string[]) => {
    onValueChange(next.slice(0, MAX_SOURCE_TASKS));
  };

  return (
    <Combobox
      items={taskIDs}
      itemToStringValue={(taskID) => {
        const task = tasksByID.get(taskID);
        return task ? `${task.id} ${task.description} ${task.goal}` : taskID;
      }}
      multiple
      value={value}
      onValueChange={handleValueChange}
    >
      <ComboboxChips>
        <ComboboxValue>
          {value.map((taskID) => (
            <ComboboxChip key={taskID}>#{taskID}</ComboboxChip>
          ))}
        </ComboboxValue>
        <ComboboxChipsInput
          id="source-tasks"
          placeholder={atLimit ? `At most ${MAX_SOURCE_TASKS} tasks` : "Search task ID, description, or goal"}
          disabled={atLimit}
        />
      </ComboboxChips>
      <ComboboxContent portalContainer={portalContainer}>
        <ComboboxEmpty>No matching tasks</ComboboxEmpty>
        <ComboboxList>
          {(taskID) => {
            const task = tasksByID.get(taskID);
            return (
              <ComboboxItem key={taskID} value={taskID} disabled={atLimit && !value.includes(taskID)}>
                <div className="flex min-w-0 flex-1 items-center gap-2">
                  <div className="min-w-0 flex-1">
                    <p className="truncate text-sm font-medium">
                      #{taskID} · {task?.description ?? "Unknown task"}
                    </p>
                    {task?.goal && <p className="text-muted-foreground truncate text-xs">{task.goal}</p>}
                  </div>
                  {task && <StatusBadge domain="task" value={task.status} />}
                </div>
              </ComboboxItem>
            );
          }}
        </ComboboxList>
      </ComboboxContent>
    </Combobox>
  );
}

// CategoryPicker is the single-select category picker in the new-task form: search existing
// categories, or type a new name and press Enter (or "Create" in the dropdown) to create and
// select it inline as a removable tag. One category only; it is a global resource.
function CategoryPicker({
  categories,
  value,
  onValueChange,
  onCategoryCreated,
  portalContainer,
}: {
  categories: TaskCategory[];
  value?: number;
  onValueChange: (categoryID?: number) => void;
  onCategoryCreated: () => void;
  portalContainer?: React.RefObject<HTMLElement | null>;
}) {
  const [inputValue, setInputValue] = React.useState("");
  const [creating, setCreating] = React.useState(false);
  // A new category only reaches the categories prop after the parent refetches, so keep a
  // local copy to stop the chip and dropdown showing "Unknown category" meanwhile.
  const [localExtra, setLocalExtra] = React.useState<TaskCategory[]>([]);

  const allCategories = React.useMemo(() => {
    const byID = new Map<number, TaskCategory>();
    for (const category of categories) byID.set(category.id, category);
    for (const category of localExtra) if (!byID.has(category.id)) byID.set(category.id, category);
    return [...byID.values()];
  }, [categories, localExtra]);

  const byID = React.useMemo(() => new Map(allCategories.map((c) => [String(c.id), c])), [allCategories]);
  const categoryIDs = React.useMemo(() => allCategories.map((c) => String(c.id)), [allCategories]);
  const selectedIDs = value != null ? [String(value)] : [];

  const trimmed = inputValue.trim();
  const lower = trimmed.toLowerCase();
  // Mirrors base-ui's default substring filter to decide whether any category matches.
  const matchCount = trimmed
    ? allCategories.filter((c) => c.name.toLowerCase().includes(lower)).length
    : allCategories.length;

  const createAndSelect = async () => {
    if (!trimmed || creating) return;
    // Select an existing exact-name match instead of creating a duplicate.
    const existing = allCategories.find((c) => c.name.toLowerCase() === lower);
    if (existing) {
      onValueChange(existing.id);
      setInputValue("");
      return;
    }
    setCreating(true);
    try {
      const created = await api.createTaskCategory(trimmed);
      setLocalExtra((prev) => [...prev, created]);
      onValueChange(created.id);
      setInputValue("");
      onCategoryCreated();
      toast.success(`Category "${created.name}" created`);
    } catch (e) {
      toast.error(`Failed to create category: ${(e as Error).message}`);
    } finally {
      setCreating(false);
    }
  };

  return (
    <Combobox
      items={categoryIDs}
      itemToStringValue={(id) => byID.get(id)?.name ?? id}
      multiple
      value={selectedIDs}
      onValueChange={(next: string[]) => {
        // Single select: take the newest pick; removing the chip (clearing) falls back to uncategorized.
        const last = next[next.length - 1];
        onValueChange(last ? Number(last) : undefined);
        setInputValue("");
      }}
      inputValue={inputValue}
      onInputValueChange={setInputValue}
    >
      <ComboboxChips>
        <ComboboxValue>
          {selectedIDs.map((id) => (
            <ComboboxChip key={id}>{byID.get(id)?.name ?? "Unknown category"}</ComboboxChip>
          ))}
        </ComboboxValue>
        <ComboboxChipsInput
          id="task-category"
          placeholder={selectedIDs.length ? "" : "Search categories, or type a new name and press Enter"}
          onKeyDown={(e) => {
            // Enter with no match creates; with matches, keep base-ui behavior (Enter selects the highlight).
            if (e.key === "Enter" && matchCount === 0 && trimmed) {
              e.preventDefault();
              void createAndSelect();
            }
          }}
        />
      </ComboboxChips>
      <ComboboxContent portalContainer={portalContainer}>
        <ComboboxList>
          {(id: string) => (
            <ComboboxItem key={id} value={id}>
              {byID.get(id)?.name ?? id}
            </ComboboxItem>
          )}
        </ComboboxList>
        {matchCount === 0 &&
          (trimmed ? (
            <button
              type="button"
              disabled={creating}
              onClick={() => void createAndSelect()}
              className="flex w-full items-center gap-2 px-2 py-2 text-left text-sm hover:bg-accent hover:text-accent-foreground disabled:opacity-50"
            >
              {creating ? <Spinner className="size-4" /> : <PlusIcon className="size-4" />}
              Create category "{trimmed}"
            </button>
          ) : (
            <div className="px-2 py-2 text-sm text-muted-foreground">Type a name to search or create a category</div>
          ))}
      </ComboboxContent>
    </Combobox>
  );
}

const COMPANY_SCOPE_LABELS: Record<string, string> = {
  domain: "Domain",
  ip: "IP",
  cidr: "CIDR",
  icp: "ICP",
  keyword: "Keyword",
};

function companyScopeSummary(company: Company): string {
  const rows = company.scope ?? [];
  if (rows.length === 0) return "No asset scope configured";
  const preview = rows.slice(0, 3).map((row) => {
    const value = row.raw || row.value || row.domain || row.net || "";
    return `${COMPANY_SCOPE_LABELS[row.kind] ?? row.kind}: ${value}`;
  });
  return `${preview.join(" · ")}${rows.length > preview.length ? ` · +${rows.length - preview.length} more` : ""}`;
}

function CompanyPicker({
  companies,
  value,
  onValueChange,
  portalContainer,
}: {
  companies: Company[];
  value: number[];
  onValueChange: (value: number[]) => void;
  portalContainer?: React.RefObject<HTMLElement | null>;
}) {
  const companiesByID = React.useMemo(
    () => new Map(companies.map((company) => [String(company.id), company])),
    [companies],
  );
  const companyIDs = React.useMemo(() => companies.map((company) => String(company.id)), [companies]);
  const selectedIDs = React.useMemo(() => value.map(String), [value]);

  return (
    <Combobox
      items={companyIDs}
      itemToStringValue={(companyID) => {
        const company = companiesByID.get(companyID);
        return company ? `${company.name} ${companyScopeSummary(company)}` : companyID;
      }}
      multiple
      value={selectedIDs}
      onValueChange={(next) => onValueChange(next.map(Number).filter(Number.isFinite))}
    >
      <ComboboxChips>
        <ComboboxValue>
          {selectedIDs.map((companyID) => (
            <ComboboxChip key={companyID}>{companiesByID.get(companyID)?.name ?? `Company #${companyID}`}</ComboboxChip>
          ))}
        </ComboboxValue>
        <ComboboxChipsInput id="task-companies" placeholder="Search company name or asset scope" />
      </ComboboxChips>
      <ComboboxContent portalContainer={portalContainer}>
        <ComboboxEmpty>No matching companies</ComboboxEmpty>
        <ComboboxList>
          {(companyID) => {
            const company = companiesByID.get(companyID);
            return (
              <ComboboxItem key={companyID} value={companyID}>
                <div className="flex min-w-0 flex-1 flex-col gap-0.5">
                  <div className="flex min-w-0 items-center gap-2">
                    <span className="min-w-0 flex-1 truncate font-medium">
                      {company?.name ?? `Company #${companyID}`}
                    </span>
                    <span className="text-muted-foreground shrink-0 text-xs tabular-nums">
                      {company?.asset_count ?? 0} assets
                    </span>
                  </div>
                  {company && (
                    <span className="text-muted-foreground truncate text-xs" title={companyScopeSummary(company)}>
                      {companyScopeSummary(company)}
                    </span>
                  )}
                </div>
              </ComboboxItem>
            );
          }}
        </ComboboxList>
      </ComboboxContent>
    </Combobox>
  );
}

type CategoryManagementView = number | "uncategorized" | "new";

function CategoryDropTarget({
  value,
  name,
  count,
  selected,
  disabled,
  onSelect,
}: {
  value: string;
  name: string;
  count: number;
  selected: boolean;
  disabled: boolean;
  onSelect: () => void;
}) {
  const { isOver, setNodeRef } = useDroppable({ id: `category:${value}`, disabled });

  return (
    <button
      ref={setNodeRef}
      type="button"
      className={cn(
        "min-w-0 rounded-md border border-transparent px-2.5 py-2 text-left transition-colors",
        selected ? "bg-accent text-accent-foreground" : "hover:bg-accent/50",
        isOver && "border-primary bg-primary/10 text-foreground",
      )}
      onClick={onSelect}
    >
      <span className="block truncate font-medium text-sm">{name}</span>
      <span className="block truncate text-muted-foreground text-xs">
        {isOver ? "Release to move" : `${count} tasks`}
      </span>
    </button>
  );
}

function DraggableCategoryTask({ task, disabled, moving }: { task: Task; disabled: boolean; moving: boolean }) {
  const { attributes, isDragging, listeners, setNodeRef } = useDraggable({
    id: `task:${task.id}`,
    disabled,
  });

  return (
    <Item ref={setNodeRef} variant="outline" size="sm" className={cn(isDragging && "opacity-40")}>
      <ItemMedia className="group-has-data-[slot=item-description]/item:self-center group-has-data-[slot=item-description]/item:translate-y-0">
        {moving ? (
          <Spinner />
        ) : (
          <Button
            type="button"
            size="icon-xs"
            variant="ghost"
            className="touch-none cursor-grab active:cursor-grabbing"
            disabled={disabled}
            {...listeners}
            {...attributes}
            aria-label={`Drag task #${task.id}`}
            title="Drag task"
          >
            <GripVerticalIcon />
          </Button>
        )}
      </ItemMedia>
      <ItemContent className="min-w-0">
        <ItemTitle className="w-full min-w-0">
          <Link href={`/function/tasks/detail?id=${encodeURIComponent(task.id)}`} className="truncate hover:underline">
            {task.name?.trim() || task.description || `Task #${task.id}`}
          </Link>
        </ItemTitle>
        <ItemDescription className="line-clamp-1">
          #{task.id} · {task.description}
        </ItemDescription>
      </ItemContent>
      <ItemActions>
        <StatusBadge domain="task" value={task.status} />
      </ItemActions>
    </Item>
  );
}

function CategoryTaskDragPreview({ task }: { task: Task }) {
  return (
    <Item variant="outline" size="sm" className="w-80 bg-background shadow-lg">
      <ItemMedia className="group-has-data-[slot=item-description]/item:self-center group-has-data-[slot=item-description]/item:translate-y-0">
        <GripVerticalIcon className="size-4 text-muted-foreground" />
      </ItemMedia>
      <ItemContent className="min-w-0">
        <ItemTitle className="w-full min-w-0 truncate">
          {task.name?.trim() || task.description || `Task #${task.id}`}
        </ItemTitle>
        <ItemDescription className="line-clamp-1">#{task.id}</ItemDescription>
      </ItemContent>
    </Item>
  );
}

function CategoryManagementSheet({
  categories,
  tasks,
  onChanged,
  onTaskMoved,
}: {
  categories: TaskCategory[];
  tasks: Task[];
  onChanged: () => void;
  onTaskMoved: (taskID: string, category: TaskCategory | null) => void;
}) {
  const [open, setOpen] = React.useState(false);
  const [selectedView, setSelectedView] = React.useState<CategoryManagementView>("new");
  const [draftName, setDraftName] = React.useState("");
  const [saving, setSaving] = React.useState(false);
  const [deleteOpen, setDeleteOpen] = React.useState(false);
  const [deleting, setDeleting] = React.useState(false);
  const [movingTaskID, setMovingTaskID] = React.useState<string | null>(null);
  const [activeTaskID, setActiveTaskID] = React.useState<string | null>(null);
  const wasOpen = React.useRef(false);
  const sensors = useSensors(
    useSensor(PointerSensor, { activationConstraint: { distance: 6 } }),
    useSensor(KeyboardSensor),
  );

  React.useEffect(() => {
    if (open && !wasOpen.current) {
      const first = categories[0];
      if (first) {
        setSelectedView(first.id);
        setDraftName(first.name);
      } else if (tasks.some((task) => task.category_id == null)) {
        setSelectedView("uncategorized");
        setDraftName("");
      } else {
        setSelectedView("new");
        setDraftName("");
      }
    }
    wasOpen.current = open;
  }, [categories, open, tasks]);

  const selectedCategory = React.useMemo(
    () =>
      typeof selectedView === "number" ? (categories.find((category) => category.id === selectedView) ?? null) : null,
    [categories, selectedView],
  );

  const uncategorizedCount = React.useMemo(() => tasks.filter((task) => task.category_id == null).length, [tasks]);

  const visibleTasks = React.useMemo(() => {
    if (selectedView === "uncategorized") return tasks.filter((task) => task.category_id == null);
    if (typeof selectedView === "number") return tasks.filter((task) => task.category_id === selectedView);
    return [];
  }, [selectedView, tasks]);

  const activeTask = React.useMemo(() => tasks.find((task) => task.id === activeTaskID) ?? null, [activeTaskID, tasks]);

  const selectCategory = (category: TaskCategory) => {
    setSelectedView(category.id);
    setDraftName(category.name);
  };

  const selectUncategorized = () => {
    setSelectedView("uncategorized");
    setDraftName("");
  };

  const startNew = () => {
    setSelectedView("new");
    setDraftName("");
  };

  async function saveCategory() {
    const name = draftName.trim();
    if (!name || saving || selectedView === "uncategorized") return;
    setSaving(true);
    try {
      if (selectedView === "new") {
        const created = await api.createTaskCategory(name);
        setSelectedView(created.id);
        setDraftName(created.name);
        toast.success("Category created");
      } else {
        const updated = await api.renameTaskCategory(selectedView, name);
        setDraftName(updated.name);
        toast.success("Category updated");
      }
      onChanged();
    } catch (error) {
      toast.error(`Failed to ${selectedView === "new" ? "create" : "update"} category: ${(error as Error).message}`);
    } finally {
      setSaving(false);
    }
  }

  async function deleteCategory() {
    if (!selectedCategory || deleting) return;
    const deletedID = selectedCategory.id;
    setDeleting(true);
    try {
      await api.deleteTaskCategory(deletedID);
      const next = categories.find((category) => category.id !== deletedID);
      if (next) selectCategory(next);
      else selectUncategorized();
      toast.success("Category deleted; its tasks moved to Uncategorized");
      setDeleteOpen(false);
      onChanged();
    } catch (error) {
      toast.error(`Failed to delete category: ${(error as Error).message}`);
    } finally {
      setDeleting(false);
    }
  }

  async function moveTask(task: Task, destination: string) {
    if (movingTaskID) return;
    const category =
      destination === "uncategorized" ? null : (categories.find((item) => item.id === Number(destination)) ?? null);
    if (destination !== "uncategorized" && !category) {
      toast.error("Target category no longer exists; refresh and try again");
      return;
    }
    if (task.category_id === category?.id || (task.category_id == null && category == null)) return;

    setMovingTaskID(task.id);
    try {
      await api.updateTaskCategory(task.id, category?.id);
      onTaskMoved(task.id, category);
      toast.success(`Task #${task.id} moved to "${category?.name ?? "Uncategorized"}"`);
    } catch (error) {
      toast.error(`Failed to move task: ${(error as Error).message}`);
    } finally {
      setMovingTaskID(null);
    }
  }

  function handleDragStart(event: DragStartEvent) {
    const id = String(event.active.id);
    setActiveTaskID(id.startsWith("task:") ? id.slice("task:".length) : null);
  }

  function handleDragEnd(event: DragEndEvent) {
    const activeID = String(event.active.id);
    const taskID = activeID.startsWith("task:") ? activeID.slice("task:".length) : null;
    setActiveTaskID(null);
    if (!taskID || !event.over) return;
    const destination = String(event.over.id);
    if (!destination.startsWith("category:")) return;
    const task = tasks.find((item) => item.id === taskID);
    if (!task) return;
    void moveTask(task, destination.slice("category:".length));
  }

  const saveLabel = saving ? "Saving" : selectedView === "new" ? "Create category" : "Save changes";

  return (
    <>
      <Sheet open={open} onOpenChange={setOpen}>
        <SheetTrigger asChild>
          <Button size="sm" variant="outline">
            <TagsIcon data-icon="inline-start" />
            Category manager
          </Button>
        </SheetTrigger>
        <SheetContent className="grid h-full w-full! max-w-none! grid-rows-[auto_minmax(0,1fr)_auto] gap-0 overflow-hidden p-0 sm:w-[48rem]! sm:max-w-[48rem]!">
          <SheetHeader className="border-b px-6 py-5">
            <SheetTitle>Task categories</SheetTitle>
            <SheetDescription>
              Categories drive task filtering and archiving. Edits do not affect task execution; deleting one moves its
              tasks to Uncategorized.
            </SheetDescription>
          </SheetHeader>
          <DndContext
            sensors={sensors}
            onDragStart={handleDragStart}
            onDragCancel={() => setActiveTaskID(null)}
            onDragEnd={handleDragEnd}
          >
            <div className="grid min-h-0 overflow-y-auto lg:grid-cols-[15rem_minmax(0,1fr)] lg:overflow-hidden">
              <div className="flex min-h-0 flex-col border-b p-3 lg:border-r lg:border-b-0">
                <Button type="button" variant="outline" className="w-full" onClick={startNew}>
                  <PlusIcon data-icon="inline-start" />
                  New category
                </Button>
                <ScrollArea className="mt-2 max-h-44 lg:max-h-none lg:flex-1">
                  <div className="flex flex-col gap-1 pr-2">
                    <CategoryDropTarget
                      value="uncategorized"
                      name="Uncategorized"
                      count={uncategorizedCount}
                      selected={selectedView === "uncategorized"}
                      disabled={movingTaskID != null}
                      onSelect={selectUncategorized}
                    />
                    {categories.map((category) => (
                      <CategoryDropTarget
                        key={category.id}
                        value={String(category.id)}
                        name={category.name}
                        count={category.task_count}
                        selected={selectedView === category.id}
                        disabled={movingTaskID != null}
                        onSelect={() => selectCategory(category)}
                      />
                    ))}
                  </div>
                </ScrollArea>
              </div>
              <ScrollArea className="min-h-0">
                <FieldGroup className="p-6">
                  {selectedView !== "uncategorized" && (
                    <Field>
                      <FieldLabel htmlFor="task-category-name">Category name</FieldLabel>
                      <Input
                        id="task-category-name"
                        value={draftName}
                        onChange={(event) => setDraftName(event.target.value)}
                        placeholder="e.g. External assessment"
                        maxLength={80}
                        onKeyDown={(event) => {
                          if (event.key === "Enter") void saveCategory();
                        }}
                      />
                      <FieldDescription>
                        {selectedCategory
                          ? `${selectedCategory.task_count} tasks currently use this category. Renaming updates the task list too.`
                          : "Once created it is available in the new-task form and task list filters."}
                      </FieldDescription>
                    </Field>
                  )}
                  {selectedView !== "new" && (
                    <Field>
                      <div className="flex flex-wrap items-end justify-between gap-2">
                        <div className="flex min-w-0 flex-col gap-1">
                          <FieldLabel>{selectedCategory ? "Tasks in category" : "Uncategorized tasks"}</FieldLabel>
                          <FieldDescription>
                            {selectedCategory
                              ? `This category has ${visibleTasks.length} tasks.`
                              : `${visibleTasks.length} tasks are still uncategorized.`}
                          </FieldDescription>
                        </div>
                      </div>
                      {visibleTasks.length === 0 ? (
                        <Empty className="min-h-36 border">
                          <EmptyHeader>
                            <EmptyTitle>
                              {selectedCategory ? "No tasks in this category" : "No uncategorized tasks"}
                            </EmptyTitle>
                            <EmptyDescription>Tasks appear here once assigned.</EmptyDescription>
                          </EmptyHeader>
                        </Empty>
                      ) : (
                        <ItemGroup className="gap-2">
                          {visibleTasks.map((task) => (
                            <DraggableCategoryTask
                              key={task.id}
                              task={task}
                              moving={movingTaskID === task.id}
                              disabled={movingTaskID != null}
                            />
                          ))}
                        </ItemGroup>
                      )}
                    </Field>
                  )}
                </FieldGroup>
              </ScrollArea>
            </div>
            <DragOverlay>{activeTask ? <CategoryTaskDragPreview task={activeTask} /> : null}</DragOverlay>
          </DndContext>
          <SheetFooter className="border-t px-6 py-4 sm:flex-row sm:items-center">
            {selectedCategory && (
              <Button
                type="button"
                variant="destructive"
                className="sm:mr-auto"
                disabled={saving || deleting}
                onClick={() => setDeleteOpen(true)}
              >
                <Trash2Icon data-icon="inline-start" />
                Delete category
              </Button>
            )}
            <Button type="button" variant="outline" onClick={() => setOpen(false)}>
              Close
            </Button>
            {selectedView !== "uncategorized" && (
              <Button
                type="button"
                disabled={!draftName.trim() || saving || deleting}
                onClick={() => void saveCategory()}
              >
                {saving ? <Spinner data-icon="inline-start" /> : <SaveIcon data-icon="inline-start" />}
                {saveLabel}
              </Button>
            )}
          </SheetFooter>
        </SheetContent>
      </Sheet>
      <AlertDialog open={deleteOpen} onOpenChange={setDeleteOpen}>
        <AlertDialogContent>
          <AlertDialogHeader>
            <AlertDialogTitle>Delete category "{selectedCategory?.name || "Untitled category"}"?</AlertDialogTitle>
            <AlertDialogDescription>
              Deleting this category moves its {selectedCategory?.task_count ?? 0} tasks to "Uncategorized"; the task
              data itself is kept.
            </AlertDialogDescription>
          </AlertDialogHeader>
          <AlertDialogFooter>
            <AlertDialogCancel disabled={deleting}>Cancel</AlertDialogCancel>
            <AlertDialogAction
              variant="destructive"
              disabled={deleting}
              onClick={(event) => {
                event.preventDefault();
                void deleteCategory();
              }}
            >
              {deleting && <Spinner data-icon="inline-start" />}
              {deleting ? "Deleting" : "Delete"}
            </AlertDialogAction>
          </AlertDialogFooter>
        </AlertDialogContent>
      </AlertDialog>
    </>
  );
}

function CreateTaskSheet({
  tasks,
  categories,
  onCreated,
  onCategoriesChanged,
}: {
  tasks: Task[];
  categories: TaskCategory[];
  onCreated: () => void;
  onCategoriesChanged: () => void;
}) {
  const [open, setOpen] = React.useState(false);
  const [name, setName] = React.useState("");
  const [categoryID, setCategoryID] = React.useState<number | undefined>(undefined);
  const [description, setDescription] = React.useState("");
  const [goal, setGoal] = React.useState("");
  const [selectedTemplateID, setSelectedTemplateID] = React.useState<number | null>(null);
  const [profiles, setProfiles] = React.useState<LLMProfile[]>([]);
  const [companies, setCompanies] = React.useState<Company[]>([]);
  const [sourceTaskIDs, setSourceTaskIDs] = React.useState<string[]>([]);
  const [companyIDs, setCompanyIDs] = React.useState<number[]>([]);
  const [llmProfileIDs, setLLMProfileIDs] = React.useState<string[]>([]);
  const [creating, setCreating] = React.useState(false);
  // Goal auto-fill: goalIsAuto marks a generated value, so only it can be replaced later.
  const [goalGenerating, setGoalGenerating] = React.useState(false);
  const [goalIsAuto, setGoalIsAuto] = React.useState(false);
  // The description the current auto-filled goal came from, so an unchanged blur is a no-op.
  const [goalSourceDescription, setGoalSourceDescription] = React.useState("");
  // Parsed form of the current generated set: each goal can be excluded, edited, rewritten or
  // removed without regenerating the others. The Goal textarea stays the source of truth.
  const [goalItems, setGoalItems] = React.useState<GoalLine[]>([]);
  const [goalRules, setGoalRules] = React.useState<string[]>([]);
  const [rewritingGoalIndex, setRewritingGoalIndex] = React.useState<number | null>(null);
  const goalRequestRef = React.useRef(0);
  const [timeoutMin, setTimeoutMin] = React.useState(""); // Task-level timeout in minutes; empty/0 = no limit
  const [heartbeatMin, setHeartbeatMin] = React.useState("10"); // planner heartbeat in minutes; default 10, floor 10 (matches the backend)
  const [noResultMin, setNoResultMin] = React.useState(""); // stop when no qualifying finding for this many minutes; empty/0 = off
  const [egressProxiesText, setEgressProxiesText] = React.useState(""); // one proxy URL per line; empty = instance-wide pool
  const [jumpHost, setJumpHost] = React.useState(""); // proxy URL or "ssh user@host"
  const [jumpPassword, setJumpPassword] = React.useState(""); // SSH password (sealed)
  const [gatewayId, setGatewayId] = React.useState("auto"); // per-task HackerOne Gateway ("auto" | "none" | gateway slug)
  const [gateways, setGateways] = React.useState<H1Gateway[]>([]);
  const [seedFirstIntent, setSeedFirstIntent] = React.useState(false); // Send a seed intent on create so the worker starts without the first planner round; off by default
  const [coverageEnabled, setCoverageEnabled] = React.useState(true); // Asset coverage; on by default. Off = no coverage calc/display, no scope accumulation, scope tools hidden
  const [accountIdentity, setAccountIdentity] = React.useState<"default" | "researcher_alias">("default"); // Per-task test-account identity; the alias is opt-in only when the program asks for it
  const [aliasFamily, setAliasFamily] = React.useState<"hackerone" | "bugcrowd">("hackerone"); // Which platform alias an opted-in task uses
  const [interceptRules, setInterceptRules] = React.useState<AssetInterceptRuleInput[]>([]); // Task-level asset intercept rules (this task only, not the global table)
  // File upload: stash files in drafts/<draftId>/uploads/ before creating the task, then append their absolute paths to the description.
  const [uploading, setUploading] = React.useState(false);
  const [uploadCount, setUploadCount] = React.useState(0);
  const [uploadPct, setUploadPct] = React.useState(0);
  const [linkInput, setLinkInput] = React.useState("");
  const draftIdRef = React.useRef<string>("");
  const fileInputRef = React.useRef<HTMLInputElement>(null);
  const sheetContentRef = React.useRef<HTMLDivElement>(null);

  // load LLM profiles once for the create-task profile picker.
  React.useEffect(() => {
    api
      .llmProfiles()
      .then(setProfiles)
      .catch(() => setProfiles([]));
    api
      .companies()
      .then(setCompanies)
      .catch(() => setCompanies([]));
    api.gateways
      .list(false)
      .then((res) => setGateways(res.gateways ?? []))
      .catch(() => setGateways([]));
  }, []);

  // pickFiles uploads the chosen files into this draft's staging dir and appends their
  // absolute paths to the description; the task's agents open them by path via Read/Bash.
  async function pickFiles(files: FileList | null) {
    if (!files || files.length === 0) return;
    const list = Array.from(files);
    const total = list.reduce((n, f) => n + f.size, 0);
    if (total > MAX_UPLOAD_BYTES) {
      toast.error(
        `Upload too large (${fmtBytes(total)}); maximum is ${fmtBytes(MAX_UPLOAD_BYTES)}. ` +
          "Paste a URL or server path instead, or split the files.",
      );
      if (fileInputRef.current) fileInputRef.current.value = "";
      return;
    }
    // crypto.randomUUID is only available in a secure context (https/localhost); falls back over plain IP+http.
    if (!draftIdRef.current) {
      draftIdRef.current =
        globalThis.crypto?.randomUUID?.() ?? `d${Date.now().toString(36)}${Math.random().toString(36).slice(2, 10)}`;
    }
    setUploading(true);
    setUploadPct(0);
    try {
      const r = await api.chatUpload("staging", draftIdRef.current, list, (loaded, totalBytes) => {
        setUploadPct(totalBytes > 0 ? Math.min(100, Math.round((loaded / totalBytes) * 100)) : 0);
      });
      setDescription((prev) => appendUploads(prev, r.attachments));
      setUploadCount((n) => n + r.attachments.length);
    } catch (e) {
      toast.error("Upload failed: " + (e as Error).message);
    } finally {
      setUploading(false);
      setUploadPct(0);
      if (fileInputRef.current) fileInputRef.current.value = ""; // allow re-picking the same file
    }
  }

  // attachPastedLink stages an artifact from a pasted http(s) URL or an absolute
  // server path (inside the Obsidra data dir) without a slow browser upload.
  async function attachPastedLink() {
    const value = linkInput.trim();
    if (!value) return;
    const isURL = /^https?:\/\//i.test(value);
    if (!isURL && !value.startsWith("/")) {
      toast.error("Paste an http(s) URL or an absolute server path starting with / (e.g. /app/data/imports/app.apk)");
      return;
    }
    if (!draftIdRef.current) {
      draftIdRef.current =
        globalThis.crypto?.randomUUID?.() ?? `d${Date.now().toString(36)}${Math.random().toString(36).slice(2, 10)}`;
    }
    setUploading(true);
    setUploadPct(0);
    try {
      const r = await api.chatImport("staging", draftIdRef.current, isURL ? { url: value } : { path: value });
      setDescription((prev) => appendUploads(prev, r.attachments));
      setUploadCount((n) => n + r.attachments.length);
      setLinkInput("");
    } catch (e) {
      toast.error("Attach failed: " + (e as Error).message);
    } finally {
      setUploading(false);
    }
  }

  // generateGoal fills the Goal box from the description and returns it ("" on failure), so
  // createTask can reuse it. Targets-only descriptions resolve to the default goal.
  const generateGoal = React.useCallback(async (desc: string): Promise<string> => {
    if (!desc.trim()) return "";
    const request = ++goalRequestRef.current;
    setGoalGenerating(true);
    try {
      const preview = await api.previewTaskGoals(desc.trim(), "");
      if (goalRequestRef.current !== request) return "";
      if (preview.mode === "fallback") {
        toast.error("Goal generation failed (model unavailable) — using the default hunt goal");
      }
      const items: GoalLine[] = (preview.goals ?? [])
        .map((goal) => ({ text: (goal.text ?? "").trim(), included: true }))
        .filter((item) => item.text);
      const rules = (preview.rules ?? []).map((rule) => (rule ?? "").trim()).filter(Boolean);
      const generated = composeIncludedGoals(items, rules);
      if (generated) {
        setGoal(generated);
        setGoalItems(items);
        setGoalRules(rules);
        setGoalIsAuto(true);
        setGoalSourceDescription(desc.trim());
      }
      return generated;
    } catch {
      return "";
    } finally {
      if (goalRequestRef.current === request) setGoalGenerating(false);
    }
  }, []);

  // Blur reads a hand-typed description; an import calls generateGoal directly below.
  const autoFillGoalFromDescription = React.useCallback(() => {
    if (shouldGenerateGoal(description, goal, goalIsAuto, goalSourceDescription)) void generateGoal(description);
  }, [description, goal, goalIsAuto, goalSourceDescription, generateGoal]);

  // Per-goal controls: every change rewrites the Goal textarea, keeping it authoritative.
  const applyGoalItems = React.useCallback(
    (next: GoalLine[]) => {
      setGoalItems(next);
      setGoal(composeIncludedGoals(next, goalRules));
      setGoalIsAuto(true);
    },
    [goalRules],
  );

  const setGoalItem = (index: number, patch: Partial<GoalLine>) => {
    applyGoalItems(goalItems.map((item, i) => (i === index ? { ...item, ...patch } : item)));
  };

  const removeGoalItem = (index: number) => {
    applyGoalItems(goalItems.filter((_, i) => i !== index));
  };

  const rewriteGoalItem = async (index: number) => {
    const item = goalItems[index];
    if (!item || !description.trim()) return;
    setRewritingGoalIndex(index);
    try {
      const rewritten = await api.rewriteTaskGoal(description.trim(), item.text);
      if (rewritten.text?.trim()) {
        setGoalItem(index, { text: rewritten.text.trim() });
      } else {
        toast.error("Rewrite failed; keeping the current goal");
      }
    } catch (e) {
      toast.error(`Rewrite failed: ${(e as Error).message}`);
    } finally {
      setRewritingGoalIndex(null);
    }
  };

  // Explicit replace: the operator can always discard the current goal (auto-filled or edited)
  // and generate a fresh one from the current description.
  const regenerateGoal = React.useCallback(async () => {
    if (!canGenerateGoal(description, goalGenerating)) return;
    const generated = await generateGoal(description);
    if (!generated) toast.error("Goal generation failed; edit the goal manually");
  }, [description, goalGenerating, generateGoal]);

  async function createTask() {
    if (!description.trim()) {
      toast.error("Add a target or description — the goal is generated from it");
      return;
    }
    if (sourceTaskIDs.length > MAX_SOURCE_TASKS) {
      toast.error(`At most ${MAX_SOURCE_TASKS} source tasks`);
      return;
    }
    // Still empty after auto-fill: generate on submit instead of refusing a good description.
    let resolvedGoal = goal.trim();
    if (!resolvedGoal) {
      resolvedGoal = await generateGoal(description);
      if (!resolvedGoal) {
        toast.error("Could not generate a goal from the description; add one manually");
        return;
      }
    }
    setCreating(true);
    try {
      const timeoutSec = Math.max(0, Math.floor(Number(timeoutMin) || 0)) * 60;
      const heartbeatSec = Math.max(10, Math.floor(Number(heartbeatMin) || 10)) * 60; // floor 10min, matching backend normalization
      const noResultSec = Math.max(0, Math.floor(Number(noResultMin) || 0)) * 60;
      const egressProxies = egressProxiesText
        .split("\n")
        .map((line) => line.trim())
        .filter((line) => line !== "");
      await api.createTask({
        name: name.trim(),
        categoryId: categoryID,
        description: description.trim(),
        goal: resolvedGoal,
        llmProfileIds: llmProfileIDs.map(Number),
        sourceTaskIds: sourceTaskIDs,
        companyIds: companyIDs,
        timeoutSeconds: timeoutSec,
        noResultMinutes: Math.floor(noResultSec / 60),
        egressProxies,
        jumpHost: jumpHost.trim(),
        jumpPassword: jumpPassword,
        gatewayId: jumpHost.trim() ? "none" : gatewayId,
        seedFirstIntent,
        planHeartbeatSeconds: heartbeatSec,
        coverageEnabled,
        accountIdentity,
        researcherAliasFamily: accountIdentity === "researcher_alias" ? aliasFamily : undefined,
        interceptRules: interceptRules
          .map((r) => ({ ...r, pattern: r.pattern.trim() }))
          .filter((r) => r.pattern !== ""),
      });
      toast.success("Task created");
      setName("");
      setCategoryID(undefined);
      setDescription("");
      setGoal("");
      setSelectedTemplateID(null);
      setSourceTaskIDs([]);
      setCompanyIDs([]);
      setLLMProfileIDs([]);
      setTimeoutMin("");
      setNoResultMin("");
      setEgressProxiesText("");
      setGatewayId("auto");
      setHeartbeatMin("10");
      setSeedFirstIntent(false);
      setCoverageEnabled(true);
      setInterceptRules([]);
      setUploadCount(0);
      draftIdRef.current = "";
      setOpen(false);
      onCreated();
    } catch (e) {
      toast.error("Create failed: " + (e as Error).message);
    } finally {
      setCreating(false);
    }
  }

  return (
    <Sheet open={open} onOpenChange={setOpen}>
      <SheetTrigger asChild>
        <Button size="sm">
          <PlusIcon /> New task
        </Button>
      </SheetTrigger>
      {/* 45vw right-side drawer: full viewport height scrolls, so long forms are not capped by dialog height. Narrow screens go full width.
            Content is a flex column: header/footer fixed, the middle field area scrolls independently with flex-1. */}
      <SheetContent
        ref={sheetContentRef}
        side="right"
        className="w-full! max-w-none! gap-0 p-0 sm:w-[45vw]! sm:max-w-[45vw]!"
      >
        <SheetHeader className="border-b p-6">
          <SheetTitle>New task</SheetTitle>
          <SheetDescription>Describe the target and the goal; expand advanced options as needed.</SheetDescription>
        </SheetHeader>

        <div className="flex-1 overflow-y-auto p-6">
          <div className="grid gap-5">
            <TaskTemplateControls
              description={description}
              goal={goal}
              categoryID={categoryID}
              interceptRules={interceptRules}
              selectedTemplateID={selectedTemplateID}
              onSelectedTemplateIDChange={setSelectedTemplateID}
              onApply={(template) => {
                setDescription(template.description);
                setGoal(template.goal);
                setGoalIsAuto(false);
                setGoalSourceDescription("");
                setCategoryID(template.category_id ?? undefined);
                setInterceptRules(template.intercept_rules ?? []);
                setUploadCount(0);
              }}
              portalContainer={sheetContentRef}
            />
            <div className="grid gap-2">
              <Label htmlFor="name">Name (optional)</Label>
              <Input
                id="name"
                placeholder="A recognizable name, e.g. Acme public program hunt"
                value={name}
                onChange={(e) => setName(e.target.value)}
              />
            </div>
            <Field>
              <FieldLabel htmlFor="task-category">Task category</FieldLabel>
              <CategoryPicker
                categories={categories}
                value={categoryID}
                onValueChange={setCategoryID}
                onCategoryCreated={onCategoriesChanged}
                portalContainer={sheetContentRef}
              />
              <FieldDescription>
                Optional, one category; used for task list filtering and archiving, does not affect agent execution.
              </FieldDescription>
            </Field>
            <div className="grid gap-2">
              <Label htmlFor="description">Description</Label>
              <Textarea
                id="description"
                className="min-h-32"
                placeholder="Target and context, e.g. test the example.com site"
                value={description}
                onChange={(e) => setDescription(e.target.value)}
                onBlur={autoFillGoalFromDescription}
              />
              {/* File upload (multi-select): stash in drafts/, append absolute paths to the description above so the worker can open them with Read/Bash. */}
              <div className="flex flex-wrap items-center gap-2">
                <input
                  ref={fileInputRef}
                  type="file"
                  multiple
                  className="hidden"
                  onChange={(e) => void pickFiles(e.target.files)}
                />
                <Button
                  type="button"
                  variant="outline"
                  size="sm"
                  onClick={() => fileInputRef.current?.click()}
                  disabled={uploading}
                >
                  {uploading ? <Loader2Icon className="animate-spin" /> : <PaperclipIcon />}
                  Upload files
                </Button>
                <span className="text-muted-foreground text-xs">
                  {uploading
                    ? uploadPct > 0
                      ? `Uploading… ${uploadPct}%`
                      : "Attaching…"
                    : uploadCount > 0
                      ? `Uploaded ${uploadCount} files; absolute paths appended to the end of the description (editable)`
                      : "Multi-select (max 512 MB); absolute paths are appended to the description for the worker to open with Read/Bash"}
                </span>
              </div>
              <div className="flex flex-wrap items-center gap-2">
                <Input
                  value={linkInput}
                  onChange={(e) => setLinkInput(e.target.value)}
                  onKeyDown={(e) => {
                    if (e.key === "Enter") {
                      e.preventDefault();
                      void attachPastedLink();
                    }
                  }}
                  placeholder="Or paste an http(s) URL or server path (/app/data/...)"
                  disabled={uploading}
                  aria-label="Paste a URL or absolute server path to attach"
                  className="h-8 min-w-56 flex-1"
                />
                <Button
                  type="button"
                  variant="outline"
                  size="sm"
                  onClick={() => void attachPastedLink()}
                  disabled={uploading || !linkInput.trim()}
                >
                  Attach link
                </Button>
              </div>
            </div>
            <div className="grid gap-2">
              <div className="flex items-center justify-between gap-2">
                <Label htmlFor="goal" className="flex items-center gap-2">
                  Goal
                  {goalGenerating && <Spinner className="size-3" />}
                </Label>
                <Button
                  type="button"
                  variant="ghost"
                  size="sm"
                  onClick={() => void regenerateGoal()}
                  disabled={!canGenerateGoal(description, goalGenerating)}
                  title="Regenerate goals from the description and replace the current goal"
                >
                  <RefreshCwIcon className="size-3.5" />
                  {goalIsAuto ? "Regenerate" : "Generate"}
                </Button>
              </div>
              {goalItems.length > 0 && goalIsAuto && (
                <div className="rounded-md border">
                  <p className="border-b px-3 py-2 text-xs text-muted-foreground">
                    Generated goals — exclude, edit or rewrite one; the Goal box below stays the source of truth.
                  </p>
                  <div className="divide-y">
                    {goalItems.map((item, index) => (
                      <div key={index} className="flex items-center gap-2 px-2 py-1.5">
                        <Checkbox
                          checked={item.included}
                          onCheckedChange={() => setGoalItem(index, { included: !item.included })}
                          aria-label={`Include goal ${index + 1}`}
                        />
                        <Input
                          value={item.text}
                          onChange={(e) => setGoalItem(index, { text: e.target.value })}
                          aria-label={`Goal ${index + 1}`}
                          className="h-8 min-w-0 flex-1 text-xs"
                        />
                        <Button
                          type="button"
                          variant="ghost"
                          size="icon-xs"
                          onClick={() => void rewriteGoalItem(index)}
                          disabled={rewritingGoalIndex !== null}
                          title="Rewrite this goal from the description"
                          aria-label={`Rewrite goal ${index + 1}`}
                        >
                          {rewritingGoalIndex === index ? (
                            <Loader2Icon className="size-3.5 animate-spin" />
                          ) : (
                            <RefreshCwIcon className="size-3.5" />
                          )}
                        </Button>
                        <Button
                          type="button"
                          variant="ghost"
                          size="icon-xs"
                          onClick={() => removeGoalItem(index)}
                          title="Remove this goal"
                          aria-label={`Remove goal ${index + 1}`}
                        >
                          <XIcon className="size-3.5" />
                        </Button>
                      </div>
                    ))}
                  </div>
                </div>
              )}
              <Textarea
                id="goal"
                className="min-h-32"
                placeholder={
                  goalGenerating
                    ? "Generating from the description…"
                    : "Auto-filled from the description; edit freely if you want to narrow it"
                }
                value={goal}
                onChange={(e) => {
                  setGoal(e.target.value);
                  setGoalIsAuto(false);
                  setGoalSourceDescription("");
                  setGoalItems([]);
                  setGoalRules([]);
                }}
              />
              <p className="text-muted-foreground text-xs">
                {goalIsAuto
                  ? "Filled from the description. Edit it and it becomes yours, or use Regenerate to replace it with a fresh generation."
                  : "Filled from the description when the field loses focus or a description is imported. Use Generate to replace the current goal. A target-only description gets the default hunt goal."}
              </p>
            </div>
            <Field>
              <FieldLabel htmlFor="source-tasks">Related tasks</FieldLabel>
              <SourceTaskPicker
                tasks={tasks}
                value={sourceTaskIDs}
                onValueChange={setSourceTaskIDs}
                portalContainer={sheetContentRef}
              />
              <FieldDescription>
                Link up to {MAX_SOURCE_TASKS} tasks. Reads their persisted blackboard, asset scope, and related traffic
                live; the new task writes its own blackboard.
              </FieldDescription>
            </Field>
            <Field>
              <FieldLabel htmlFor="task-companies">Linked company asset scope</FieldLabel>
              <CompanyPicker
                companies={companies}
                value={companyIDs}
                onValueChange={setCompanyIDs}
                portalContainer={sheetContentRef}
              />
              <FieldDescription>
                On create, the selected companies' current assets join the test assets, and their domains, IPs, CIDRs,
                ICPs, and keywords are passed to the agent as scope context. No intents are auto-generated and the goal
                is never forced to change.
              </FieldDescription>
              <CompanyProgramFill
                companyIDs={companyIDs}
                onInsert={(text, suggestedName) => {
                  const nextDescription = appendFilledDescription(description, text);
                  setDescription(nextDescription);
                  setName((prev) => (prev.trim() ? prev : suggestedName));
                  // An imported description replaces only a generated goal, never a typed one.
                  if (shouldGenerateGoal(nextDescription, goal, goalIsAuto, goalSourceDescription)) {
                    void generateGoal(nextDescription);
                  }
                }}
              />
            </Field>
            <Field>
              <FieldLabel htmlFor="task-intercept-rules">
                Task-level asset intercept / allow rules (optional)
              </FieldLabel>
              <AssetInterceptRulesEditor value={interceptRules} onChange={setInterceptRules} />
              <FieldDescription>
                Applies to this task only, never to the global rules. Order: intercept rules (global included) match
                first and a hit blocks testing; with no hit and allow rules configured here, one must match or testing
                stays blocked; with no allow rules the allowlist is off.
              </FieldDescription>
            </Field>
            <Field>
              <FieldLabel htmlFor="llm-profiles">LLM profile chain</FieldLabel>
              <TaskLLMProfileChain
                profiles={profiles}
                value={llmProfileIDs}
                onValueChange={setLLMProfileIDs}
                inputId="llm-profiles"
                portalContainer={sheetContentRef}
              />
              <FieldDescription>
                Failover follows list order; the first entry is active and the next is used only on an explicit quota
                shortfall.
              </FieldDescription>
            </Field>

            {/* Advanced options stay collapsed (timeout/heartbeat/first intent) so the common path stays clean. */}
            <Collapsible>
              <CollapsibleTrigger className="group flex w-full items-center gap-2 border-t pt-4 text-sm font-medium">
                <ChevronRightIcon className="text-muted-foreground size-4 transition-transform group-data-[state=open]:rotate-90" />
                Advanced settings
                <span className="text-muted-foreground ml-auto text-xs font-normal">
                  Timeout · Heartbeat · Checkpoint · Egress · First intent
                </span>
              </CollapsibleTrigger>
              <CollapsibleContent className="grid gap-5 pt-5">
                <div className="grid gap-2">
                  <Label htmlFor="timeout-min">Task timeout (minutes, optional)</Label>
                  <Input
                    id="timeout-min"
                    type="number"
                    min={0}
                    className="w-40"
                    placeholder="Blank = no limit"
                    value={timeoutMin}
                    onChange={(e) => setTimeoutMin(e.target.value)}
                  />
                  <p className="text-muted-foreground text-xs">
                    On expiry a graceful wrap-up runs (agents write back, planner makes the final call) and the task
                    enters the timeout state.
                  </p>
                </div>
                <div className="grid gap-2">
                  <Label htmlFor="heartbeat-min">planner heartbeat (minutes)</Label>
                  <Input
                    id="heartbeat-min"
                    type="number"
                    min={10}
                    className="w-40"
                    placeholder="Default 10"
                    value={heartbeatMin}
                    onChange={(e) => setHeartbeatMin(e.target.value)}
                  />
                  <p className="text-muted-foreground text-xs">
                    When this long passes since the last planning round ended or the task started with no trigger, a
                    round fires automatically (stuck-task fallback; wakes up to supervise a running worker). Floor is 10
                    minutes.
                  </p>
                </div>
                <div className="grid gap-2">
                  <Label htmlFor="no-result-min">Stop after no new findings (minutes, optional)</Label>
                  <Input
                    id="no-result-min"
                    type="number"
                    min={1}
                    className="w-40"
                    placeholder="Blank = keep running"
                    value={noResultMin}
                    onChange={(e) => setNoResultMin(e.target.value)}
                  />
                  <p className="text-muted-foreground text-xs">
                    When this long passes without a qualifying finding (false positives do not count), the task settles
                    instead of burning budget until the timeout. Minimum one minute.
                  </p>
                </div>
                {gateways.length > 0 ? (
                  <div className="grid gap-2">
                    <Label htmlFor="task-h1-gateway">HackerOne Gateway (per-task WARP)</Label>
                    <Select value={gatewayId} onValueChange={setGatewayId} disabled={jumpHost.trim() !== ""}>
                      <SelectTrigger id="task-h1-gateway">
                        <SelectValue placeholder="Auto-detect from target" />
                      </SelectTrigger>
                      <SelectContent>
                        <SelectGroup>
                          <SelectItem value="auto">Auto-detect from target domains</SelectItem>
                          <SelectItem value="none">None (direct / no Gateway)</SelectItem>
                          {gateways.map((gw) => (
                            <SelectItem key={gw.id} value={gw.id}>
                              {gw.name} {gw.status === "online" ? "(Online)" : `(${gw.status})`}
                            </SelectItem>
                          ))}
                        </SelectGroup>
                      </SelectContent>
                    </Select>
                    <p className="text-muted-foreground text-xs">
                      Each Gateway runs in its own isolated WARP container — multiple tasks can hunt different HackerOne
                      Gateway programs concurrently. If a manual jump host is entered below, it takes precedence.
                    </p>
                  </div>
                ) : null}

                <div className="grid gap-2">
                  <Label htmlFor="jump-host">Jump host (private programs, optional)</Label>
                  <Input
                    id="jump-host"
                    name="jump-host"
                    autoComplete="off"
                    placeholder="socks5h://user:pass@host:1080 or ssh user@host"
                    value={jumpHost}
                    onChange={(e) => setJumpHost(e.target.value)}
                  />
                  <Input
                    id="jump-password"
                    name="jump-password"
                    type="password"
                    autoComplete="new-password"
                    placeholder="SSH password (only for ssh user@host)"
                    value={jumpPassword}
                    onChange={(e) => setJumpPassword(e.target.value)}
                  />
                  <p className="text-muted-foreground text-xs">
                    When set, all target traffic for this task is forced through this jump host (fail closed) and
                    recorded. Accepts http(s)://, socks5h://, or &quot;ssh user@host&quot; plus the password.
                  </p>
                </div>

                <div className="grid gap-2">
                  <Label htmlFor="egress-proxies">Egress proxies (one per line, optional)</Label>
                  <Textarea
                    id="egress-proxies"
                    className="min-h-20 font-mono text-xs"
                    placeholder="http://user:pass@proxy.internal:8080"
                    value={egressProxiesText}
                    onChange={(e) => setEgressProxiesText(e.target.value)}
                  />
                  <p className="text-muted-foreground text-xs">
                    This task&apos;s WebFetch traffic rotates through these proxies instead of the instance-wide pool.
                    http, https and socks5 URLs. Blank uses the instance-wide pool (or direct).
                  </p>
                </div>
                <div className="grid gap-2">
                  <label htmlFor="seed-first-intent" className="flex items-center gap-2 text-sm">
                    <Checkbox
                      id="seed-first-intent"
                      checked={seedFirstIntent}
                      onCheckedChange={(v) => setSeedFirstIntent(!!v)}
                    />
                    Send the first intent immediately (description + goal)
                  </label>
                  <p className="text-muted-foreground text-xs">
                    When on, create sends description + goal as a single intent so the worker starts without the first
                    planning round; the planner then judges and extends. Recommended for CTFs and other one-shot jobs;
                    off runs the standard plan-then-execute flow.
                  </p>
                </div>
                <div className="grid gap-2">
                  <div className="grid gap-2">
                    <label htmlFor="account-identity" className="text-sm">
                      Test-account identity
                    </label>
                    <Select
                      value={accountIdentity}
                      onValueChange={(v) => setAccountIdentity(v as "default" | "researcher_alias")}
                    >
                      <SelectTrigger id="account-identity" className="w-full sm:w-64">
                        <SelectValue />
                      </SelectTrigger>
                      <SelectContent>
                        <SelectItem value="default">Default (disposable mail.tm inbox)</SelectItem>
                        <SelectItem value="researcher_alias">Researcher alias (program asks for it)</SelectItem>
                      </SelectContent>
                    </Select>
                    <p className="text-muted-foreground text-xs">
                      Only choose the researcher alias when the program explicitly asks for your platform address: this
                      task&apos;s test accounts then use addresses derived from your configured alias, and each account
                      gets its own. Fixed for the life of the task; every other task keeps disposable inboxes.
                    </p>
                  </div>
                  {accountIdentity === "researcher_alias" && (
                    <div className="grid gap-2">
                      <label htmlFor="researcher-alias-family" className="text-sm">
                        Researcher alias family
                      </label>
                      <Select value={aliasFamily} onValueChange={(v) => setAliasFamily(v as "hackerone" | "bugcrowd")}>
                        <SelectTrigger id="researcher-alias-family" className="w-full sm:w-64">
                          <SelectValue />
                        </SelectTrigger>
                        <SelectContent>
                          <SelectItem value="hackerone">HackerOne (mail is addressed to the alias)</SelectItem>
                          <SelectItem value="bugcrowd">Bugcrowd (relay rewrites the recipient)</SelectItem>
                        </SelectContent>
                      </Select>
                      <p className="text-muted-foreground text-xs">
                        Sets the alias family this task uses by default, and which platforms its accounts belong to.
                        Bugcrowd delivers through its forward bot, which replaces the recipient, so those accounts are
                        matched on the alias in the subject plus the relay&apos;s own sender address; HackerOne mail
                        keeps exact recipient matching. Leaving the identity on default keeps disposable inboxes — the
                        agent can still opt individual accounts in at registration when a program&apos;s policy asks for
                        the researcher identity.
                      </p>
                    </div>
                  )}
                  <label htmlFor="coverage-enabled" className="flex items-center gap-2 text-sm">
                    <Checkbox
                      id="coverage-enabled"
                      checked={coverageEnabled}
                      onCheckedChange={(v) => setCoverageEnabled(!!v)}
                    />
                    Asset coverage
                  </label>
                  <p className="text-muted-foreground text-xs">
                    On by default: computes and shows test coverage, the posture graph shows test progress, and scope
                    accumulates automatically. When off, coverage is not computed or shown, the posture graph shows
                    assets without progress, and agents lose scope tools. Off does not affect "Linked company asset
                    scope".
                  </p>
                </div>
              </CollapsibleContent>
            </Collapsible>
          </div>
        </div>

        <SheetFooter className="flex-row justify-end gap-2 border-t p-4">
          <SheetClose asChild>
            <Button variant="outline">Cancel</Button>
          </SheetClose>
          <Button onClick={createTask} disabled={creating || uploading || goalGenerating}>
            {(creating || goalGenerating) && <Spinner data-icon="inline-start" />}
            {goalGenerating ? "Generating goal…" : creating ? "Creating" : "Create"}
          </Button>
        </SheetFooter>
      </SheetContent>
    </Sheet>
  );
}
