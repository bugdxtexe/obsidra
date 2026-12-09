"use client";

import * as React from "react";

import Link from "next/link";

import {
  ArrowUpRightIcon,
  BugIcon,
  ChevronRightIcon,
  ClockIcon,
  DownloadIcon,
  InfoIcon,
  SearchIcon,
  ShieldAlertIcon,
  TriangleAlertIcon,
  XIcon,
} from "lucide-react";
import { toast } from "sonner";

import { FindingRetestDialog } from "@/components/finding-retest-dialog";
import { CountUp } from "@/components/fx/count-up";
import { Reveal } from "@/components/fx/reveal";
import { PageHeader } from "@/components/page-header";
import { StatusBadge } from "@/components/status-badge";
import { TablePagination } from "@/components/table-pagination";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from "@/components/ui/dialog";
import { Field, FieldDescription, FieldGroup, FieldLabel } from "@/components/ui/field";
import { InputGroup, InputGroupAddon, InputGroupInput } from "@/components/ui/input-group";
import { RadioGroup, RadioGroupItem } from "@/components/ui/radio-group";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { Spinner } from "@/components/ui/spinner";
import { Textarea } from "@/components/ui/textarea";
import { ToggleGroup, ToggleGroupItem } from "@/components/ui/toggle-group";
import { api } from "@/lib/api";
import { getLocalStorageValue, setLocalStorageValue } from "@/lib/local-storage.client";
import { statusMeta } from "@/lib/status";
import type {
  ActiveFindingRetest,
  Finding,
  FindingAssetNode,
  FindingGroup,
  FindingStats,
  FindingStatus,
  Severity,
} from "@/lib/types";
import { cn } from "@/lib/utils";

import { AssetTree, assetPathOf } from "./_components/asset-tree";
import {
  FINDING_STATUSES,
  type FindingEdit,
  type FindingReport,
  FindingsTable,
  findingRowKey,
  fmtTime,
  isSameFinding,
  SEVERITIES,
  UNASSIGNED_TASK,
} from "./_components/findings-table";

const FINDING_LIST_PREFERENCE_KEY = "obsidra_finding_list_preferences";

// List view: flat = one table across tasks (default); grouped = collapsed by task;
// asset = asset tree on the left, findings for that subtree on the right.
type FindingView = "flat" | "grouped" | "asset";

const FINDING_VIEWS: FindingView[] = ["flat", "grouped", "asset"];

// Compact count chips for the grouped-by-hunt header. A full severity badge per
// hunt made the header louder than the findings it summarizes.
const SEVERITY_CHIP: Record<Severity, string> = {
  critical: "border-rose-400/50 bg-rose-500/15 text-rose-700 shadow-[0_0_10px_-2px_rgb(255_56_96/0.65)] dark:text-rose-200",
  high: "border-orange-400/45 bg-orange-500/12 text-orange-700 shadow-[0_0_10px_-2px_rgb(255_122_24/0.55)] dark:text-orange-300",
  medium: "border-amber-400/40 bg-amber-500/12 text-amber-800 shadow-[0_0_10px_-2px_rgb(255_154_61/0.5)] dark:text-amber-300",
  low: "border-cyan-400/35 bg-cyan-500/10 text-cyan-800 shadow-[0_0_10px_-2px_rgb(34_211_238/0.45)] dark:text-cyan-200",
};

// One-shot snapshot of the asset tree. Unlike the other views it does not poll: it refetches on view entry,
// filter change, or a local finding mutation.
interface AssetTreeState {
  nodes: FindingAssetNode[];
  findingTotal: number;
  truncated: boolean;
  droppedKinds: string[];
  loaded: boolean;
  loading: boolean;
}

const EMPTY_ASSET_TREE: AssetTreeState = {
  nodes: [],
  findingTotal: 0,
  truncated: false,
  droppedKinds: [],
  loaded: false,
  loading: false,
};

// In grouped view each expanded task group keeps its own independent pagination state.
interface GroupFindingsState {
  items: Finding[];
  total: number;
  page: number;
  pageSize: number;
  loaded: boolean;
  loading: boolean;
}

// Flat-view page number lives in its own state (not the snapshot) so a filter change resets it and reloads.
interface FlatFindingsState {
  items: Finding[];
  total: number;
  loaded: boolean;
  loading: boolean;
}

const EMPTY_FLAT_STATE: FlatFindingsState = { items: [], total: 0, loaded: false, loading: false };

function findingGroupKey(group: FindingGroup) {
  return group.task_id === null ? UNASSIGNED_TASK : String(group.task_id);
}

const EMPTY_STATS: FindingStats = {
  total: 0,
  pending: 0,
  critical: 0,
  high: 0,
  medium: 0,
  low: 0,
  vulnclasses: [],
  tasks: [],
};

export default function FindingsPage() {
  const [view, setView] = React.useState<FindingView>("flat");
  const [severity, setSeverity] = React.useState<"all" | Severity>("all");
  const [status, setStatus] = React.useState<"all" | FindingStatus>("all");
  // Duplicates are audit trail, not reported issues: hidden unless the operator asks
  // for them via the status filter.
  const [hideDuplicates, setHideDuplicates] = React.useState(true);
  const [vulnclass, setVulnclass] = React.useState<string>("all");
  const [task, setTask] = React.useState<string>("all");
  const [sort, setSort] = React.useState<"severity" | "confirmed_first" | "time">("severity");
  const [search, setSearch] = React.useState("");
  const [query, setQuery] = React.useState("");
  const [expanded, setExpanded] = React.useState<string | null>(null);
  const [flat, setFlat] = React.useState<FlatFindingsState>(EMPTY_FLAT_STATE);
  const [flatPage, setFlatPage] = React.useState(1);
  const [flatPageSize, setFlatPageSize] = React.useState(20);
  const [assetTree, setAssetTree] = React.useState<AssetTreeState>(EMPTY_ASSET_TREE);
  const [assetScope, setAssetScope] = React.useState<string | null>(null);
  const [groups, setGroups] = React.useState<FindingGroup[]>([]);
  const [groupTotal, setGroupTotal] = React.useState(0);
  const [expandedGroups, setExpandedGroups] = React.useState<Set<string>>(() => new Set());
  const [groupFindings, setGroupFindings] = React.useState<Record<string, GroupFindingsState>>({});
  const [total, setTotal] = React.useState(0);
  const [stats, setStats] = React.useState<FindingStats>(EMPTY_STATS);
  const [statsLoaded, setStatsLoaded] = React.useState(false);
  const [preferencesHydrated, setPreferencesHydrated] = React.useState(false);
  const [page, setPage] = React.useState(1);
  const [pageSize, setPageSize] = React.useState(10);
  const [deepenFinding, setDeepenFinding] = React.useState<Finding | null>(null);
  const [retestFinding, setRetestFinding] = React.useState<Finding | null>(null);
  const [activeRetests, setActiveRetests] = React.useState<Record<string, ActiveFindingRetest>>({});
  const activeRetestFingerprint = Object.values(activeRetests)
    .map((item) => item.id)
    .join(",");
  const retestRefreshVersion = React.useRef(0);
  const [deepenDescription, setDeepenDescription] = React.useState("");
  const [deepening, setDeepening] = React.useState(false);
  const filterFingerprint = JSON.stringify([severity, status, vulnclass, task, sort, query, hideDuplicates]);
  const activeFilterFingerprint = React.useRef(filterFingerprint);
  activeFilterFingerprint.current = filterFingerprint;

  // One lightweight request covers all rows/views instead of per-row retest history; poll after the prior round.
  React.useEffect(() => {
    let disposed = false;
    let failed = false;
    let timer: ReturnType<typeof setTimeout>;
    async function refreshRetests() {
      const version = retestRefreshVersion.current;
      try {
        const rows = await api.activeFindingRetests();
        if (disposed || version !== retestRefreshVersion.current) return;
        setActiveRetests(Object.fromEntries(rows.map((item) => [item.finding_id, item])));
        failed = false;
      } catch (error) {
        if (!disposed && !failed) toast.error(`Failed to load retest status: ${(error as Error).message}`);
        failed = true;
      } finally {
        if (!disposed) timer = setTimeout(() => void refreshRetests(), 3000);
      }
    }
    void refreshRetests();
    return () => {
      disposed = true;
      clearTimeout(timer);
    };
  }, []);

  React.useEffect(() => {
    const raw = getLocalStorageValue(FINDING_LIST_PREFERENCE_KEY);
    if (raw) {
      try {
        const parsed = JSON.parse(raw) as {
          view?: unknown;
          severity?: unknown;
          status?: unknown;
          vulnclass?: unknown;
          task?: unknown;
          sort?: unknown;
        };
        if (FINDING_VIEWS.includes(parsed.view as FindingView)) setView(parsed.view as FindingView);
        if (parsed.severity === "all" || SEVERITIES.includes(parsed.severity as Severity)) {
          setSeverity(parsed.severity as "all" | Severity);
        }
        if (parsed.status === "all" || FINDING_STATUSES.includes(parsed.status as FindingStatus)) {
          setStatus(parsed.status as "all" | FindingStatus);
        }
        if (typeof parsed.vulnclass === "string" && parsed.vulnclass) setVulnclass(parsed.vulnclass);
        if (typeof parsed.task === "string" && parsed.task) setTask(parsed.task);
        if (parsed.sort === "severity" || parsed.sort === "confirmed_first" || parsed.sort === "time") setSort(parsed.sort);
      } catch {
        // Ignore malformed or legacy preferences and retain the defaults.
      }
    }
    setPreferencesHydrated(true);
  }, []);

  React.useEffect(() => {
    if (!preferencesHydrated) return;
    setLocalStorageValue(
      FINDING_LIST_PREFERENCE_KEY,
      JSON.stringify({ view, severity, status, vulnclass, task, sort, hideDuplicates }),
    );
  }, [preferencesHydrated, severity, sort, status, task, view, vulnclass]);

  React.useEffect(() => {
    const timer = window.setTimeout(() => setQuery(search.trim()), 300);
    return () => window.clearTimeout(timer);
  }, [search]);

  // setFindings rewrites the same finding in both view caches, so switching views never shows stale state.
  const setFindings = React.useCallback((update: (current: Finding[]) => Finding[]) => {
    setFlat((current) => ({ ...current, items: update(current.items) }));
    setGroupFindings((current) => {
      const next: Record<string, GroupFindingsState> = {};
      for (const [key, state] of Object.entries(current)) {
        next[key] = { ...state, items: update(state.items) };
      }
      return next;
    });
  }, []);

  // Export selection: keyed by finding_id (standalone table id), kept across pages.
  const [selectedIds, setSelectedIds] = React.useState<Set<string>>(() => new Set());
  // Export dialog state: scope (filtered/all/selected) x format (single md / md zip / csv / json).
  const [exportOpen, setExportOpen] = React.useState(false);
  const [exportScope, setExportScope] = React.useState<"filtered" | "all" | "selected">("filtered");
  const [exportFormat, setExportFormat] = React.useState<"md-single" | "md-zip" | "csv" | "json">("md-single");
  const [exporting, setExporting] = React.useState(false);

  const toggleSelected = React.useCallback((id: string, checked: boolean) => {
    setSelectedIds((prev) => {
      const next = new Set(prev);
      if (checked) next.add(id);
      else next.delete(id);
      return next;
    });
  }, []);

  const toggleSelectedPage = React.useCallback((ids: string[], checked: boolean) => {
    setSelectedIds((prev) => {
      const next = new Set(prev);
      for (const id of ids) {
        if (checked) next.add(id);
        else next.delete(id);
      }
      return next;
    });
  }, []);

  // Opening the export dialog defaults scope to "selected" when rows are checked, else "filtered".
  function openExport() {
    setExportScope(selectedIds.size > 0 ? "selected" : "filtered");
    setExportOpen(true);
  }

  async function doExport() {
    setExporting(true);
    try {
      await api.exportFindings({
        format: exportFormat,
        scope: exportScope,
        filters: { severity, status, vulnclass, task, query, sort, hide_duplicates: hideDuplicates },
        ids: [...selectedIds],
      });
      setExportOpen(false);
      toast.success("Export download started");
    } catch (e) {
      toast.error(`Export failed: ${(e as Error).message}`);
    } finally {
      setExporting(false);
    }
  }

  const flatRequest = React.useRef(0);
  const assetTreeRequest = React.useRef(0);
  const groupRequests = React.useRef<Record<string, number>>({});
  const groupsRequest = React.useRef(0);
  const flatStateRef = React.useRef(flat);
  const expandedGroupsRef = React.useRef(expandedGroups);
  const groupFindingsRef = React.useRef(groupFindings);
  const visibleGroupKeysRef = React.useRef<Set<string>>(new Set());
  flatStateRef.current = flat;
  expandedGroupsRef.current = expandedGroups;
  groupFindingsRef.current = groupFindings;
  visibleGroupKeysRef.current = new Set(groups.map(findingGroupKey));

  // The asset view's right list = flat list + subtree filter, so both views share one list state.
  const activeAssetScope = view === "asset" ? assetScope : null;

  // loadFlat fetches the flat view's current page; the task filter goes to the backend and is shared with grouped view.
  const loadFlat = React.useCallback(async () => {
    const requestFilter = filterFingerprint;
    if (activeFilterFingerprint.current !== requestFilter) return;
    const request = ++flatRequest.current;
    setFlat((current) => ({ ...current, loading: true }));
    try {
      const result = await api.findingsPage({
        page: flatPage,
        pageSize: flatPageSize,
        severity,
        status,
        vulnclass,
        task,
        query,
        sort,
        hide_duplicates: hideDuplicates,
        assetScope: activeAssetScope ?? undefined,
      });
      if (request !== flatRequest.current || activeFilterFingerprint.current !== requestFilter) return;
      setFlat({ items: result.items, total: result.total, loaded: true, loading: false });
    } catch {
      if (request !== flatRequest.current || activeFilterFingerprint.current !== requestFilter) return;
      // Polling keeps the last successful snapshot visible.
      setFlat((current) => ({ ...current, loading: false }));
    }
  }, [activeAssetScope, filterFingerprint, flatPage, flatPageSize, severity, status, vulnclass, task, query, sort, hideDuplicates]);

  // loadAssetTree fetches the whole asset tree. It does not follow the selection (that would collapse it to one chain),
  // hence no assetScope here.
  const loadAssetTree = React.useCallback(async () => {
    const requestFilter = filterFingerprint;
    if (activeFilterFingerprint.current !== requestFilter) return;
    const request = ++assetTreeRequest.current;
    setAssetTree((current) => ({ ...current, loading: true }));
    try {
      const result = await api.findingAssetTree({ severity, status, vulnclass, task, query, sort, hide_duplicates: hideDuplicates });
      if (request !== assetTreeRequest.current || activeFilterFingerprint.current !== requestFilter) return;
      setAssetTree({
        nodes: result.nodes ?? [],
        findingTotal: result.finding_total ?? 0,
        truncated: Boolean(result.truncated),
        droppedKinds: result.dropped_kinds ?? [],
        loaded: true,
        loading: false,
      });
    } catch (e) {
      if (request !== assetTreeRequest.current || activeFilterFingerprint.current !== requestFilter) return;
      setAssetTree((current) => ({ ...current, loading: false }));
      toast.error(`Failed to load asset tree: ${(e as Error).message}`);
    }
  }, [filterFingerprint, severity, status, vulnclass, task, query, sort, hideDuplicates]);

  const refreshGroups = React.useCallback(async () => {
    const requestFilter = filterFingerprint;
    if (activeFilterFingerprint.current !== requestFilter) return;
    const request = ++groupsRequest.current;
    try {
      const result = await api.findingGroups({
        page,
        pageSize,
        severity,
        status,
        vulnclass,
        task,
        query,
        sort,
        hide_duplicates: hideDuplicates,
      });
      if (request !== groupsRequest.current || activeFilterFingerprint.current !== requestFilter) return;
      setGroups(result.items);
      setGroupTotal(result.total);
      setTotal(result.finding_total);
    } catch {
      // Polling keeps the last successful snapshot visible.
    }
  }, [filterFingerprint, page, pageSize, severity, status, vulnclass, task, query, sort, hideDuplicates]);

  const loadGroup = React.useCallback(
    async (key: string, groupPage: number, groupPageSize: number) => {
      const request = (groupRequests.current[key] ?? 0) + 1;
      const requestFilter = filterFingerprint;
      if (activeFilterFingerprint.current !== requestFilter) return;
      groupRequests.current[key] = request;
      setGroupFindings((current) => ({
        ...current,
        [key]: {
          items: current[key]?.items ?? [],
          total: current[key]?.total ?? 0,
          page: groupPage,
          pageSize: groupPageSize,
          loaded: current[key]?.loaded ?? false,
          loading: true,
        },
      }));
      try {
        const result = await api.findingsPage({
          page: groupPage,
          pageSize: groupPageSize,
          severity,
          status,
          vulnclass,
          task: key,
          query,
          sort,
        hide_duplicates: hideDuplicates,
        });
        if (groupRequests.current[key] !== request || activeFilterFingerprint.current !== requestFilter) return;
        setGroupFindings((current) => ({
          ...current,
          [key]: {
            items: result.items,
            total: result.total,
            page: result.page,
            pageSize: result.page_size,
            loaded: true,
            loading: false,
          },
        }));
      } catch {
        if (groupRequests.current[key] !== request || activeFilterFingerprint.current !== requestFilter) return;
        setGroupFindings((current) => ({
          ...current,
          [key]: {
            ...(current[key] ?? {
              items: [],
              total: 0,
              page: groupPage,
              pageSize: groupPageSize,
              loaded: false,
            }),
            loading: false,
          },
        }));
      }
    },
    [filterFingerprint, severity, status, vulnclass, query, sort],
  );

  React.useEffect(() => {
    for (const [key, state] of Object.entries(groupFindings)) {
      if (!state.loaded || state.loading) continue;
      const lastPage = Math.max(1, Math.ceil(state.total / state.pageSize));
      if (state.page > lastPage) void loadGroup(key, lastPage, state.pageSize);
    }
  }, [groupFindings, loadGroup]);

  const toggleGroup = React.useCallback(
    (key: string) => {
      const opening = !expandedGroups.has(key);
      const next = new Set(expandedGroups);
      if (opening) next.add(key);
      else next.delete(key);
      setExpandedGroups(next);
      const state = groupFindings[key];
      if (opening && !state?.loaded && !state?.loading) {
        void loadGroup(key, state?.page ?? 1, state?.pageSize ?? 10);
      }
    },
    [expandedGroups, groupFindings, loadGroup],
  );

  // After an inline edit refresh the current view: flat refetches its page, grouped refreshes the header + that group.
  const refreshAfterMutation = React.useCallback(
    (finding: Finding, removed = false) => {
      if (view === "asset") {
        // The asset view does not poll, so recompute the tree counts after the change too.
        void loadFlat();
        void loadAssetTree();
        return;
      }
      if (view === "flat") {
        // Emptying the last page makes the out-of-range effect step back and reload.
        void loadFlat();
        return;
      }
      void refreshGroups();
      const key = finding.task_id ?? UNASSIGNED_TASK;
      const state = groupFindingsRef.current[key];
      if (state?.loaded) {
        const nextTotal = Math.max(0, state.total - (removed ? 1 : 0));
        const lastPage = Math.max(1, Math.ceil(nextTotal / state.pageSize));
        void loadGroup(key, Math.min(state.page, lastPage), state.pageSize);
      }
    },
    [loadAssetTree, loadFlat, loadGroup, refreshGroups, view],
  );

  // Reset every view's pagination and expansion when a shared finding filter changes.
  React.useEffect(() => {
    void filterFingerprint;
    setPage(1);
    setExpanded(null);
    setExpandedGroups(new Set());
    setGroupFindings({});
    setFlatPage(1);
    setFlat(EMPTY_FLAT_STATE);
    // Filters change the tree too; the selected node may be gone, so fall back to "All assets".
    setAssetScope(null);
    setAssetTree(EMPTY_ASSET_TREE);
  }, [filterFingerprint]);

  // A new asset node means a new result set: back to page one.
  React.useEffect(() => {
    void assetScope;
    setFlatPage(1);
  }, [assetScope]);

  // The asset tree is fetched once per view entry / filter change (and after local finding edits, via
  // refreshAfterMutation). No polling.
  React.useEffect(() => {
    if (!preferencesHydrated || view !== "asset") return;
    void activeRetestFingerprint; // A finished retest can change asset counts under the status filter.
    void loadAssetTree();
  }, [activeRetestFingerprint, loadAssetTree, preferencesHydrated, view]);

  // Poll only the active view: flat refreshes its page, grouped refreshes the header and each expanded group (independent paging).
  // The asset view queries once (see the return below); its left tree is navigation, so no 5s recompute.
  // Wait for preference hydration before the first request, or it would fetch once with defaults.
  React.useEffect(() => {
    if (!preferencesHydrated) return;
    void activeRetestFingerprint; // covers the non-polling asset view too; disposition state refreshes after a retest ends.
    const refresh = () => {
      if (view === "flat" || view === "asset") {
        if (!flatStateRef.current.loading) void loadFlat();
        return;
      }
      void refreshGroups();
      for (const key of expandedGroupsRef.current) {
        if (!visibleGroupKeysRef.current.has(key)) continue;
        const state = groupFindingsRef.current[key];
        if (state?.loaded && !state.loading) void loadGroup(key, state.page, state.pageSize);
      }
    };
    refresh();
    if (view === "asset") return;
    const timer = setInterval(refresh, 5000);
    return () => clearInterval(timer);
  }, [activeRetestFingerprint, loadFlat, loadGroup, preferencesHydrated, refreshGroups, view]);

  React.useEffect(() => {
    const lastPage = Math.max(1, Math.ceil(groupTotal / pageSize));
    if (page > lastPage) setPage(lastPage);
  }, [groupTotal, page, pageSize]);

  React.useEffect(() => {
    if (!flat.loaded) return;
    const lastPage = Math.max(1, Math.ceil(flat.total / flatPageSize));
    if (flatPage > lastPage) setFlatPage(lastPage);
  }, [flat.loaded, flat.total, flatPage, flatPageSize]);

  // Whole-table aggregates (stat cards + vuln-class options) — independent of the
  // current page, so they stay exact.
  React.useEffect(() => {
    let alive = true;
    const load = () => {
      api
        .findingStats()
        .then((s) => {
          if (alive) {
            setStats(s);
            setStatsLoaded(true);
          }
        })
        .catch(() => {
          // Keep the previous aggregate snapshot until the next poll.
        });
    };
    load();
    const t = setInterval(load, 5000);
    return () => {
      alive = false;
      clearInterval(t);
    };
  }, []);

  React.useEffect(() => {
    if (!statsLoaded) return;
    if (vulnclass !== "all" && !stats.vulnclasses.includes(vulnclass)) setVulnclass("all");
    if (
      task !== "all" &&
      task !== UNASSIGNED_TASK &&
      !(stats.tasks ?? []).some((option) => String(option.id) === task)
    ) {
      setTask("all");
    }
  }, [stats, statsLoaded, task, vulnclass]);

  // updateStatus optimistically flips one finding's triage state, reverting on error.
  const updateStatus = React.useCallback(
    async (f: Finding, next: FindingStatus) => {
      if (!f.finding_id || next === f.status) return;
      const prev = f.status;
      setFindings((cur) => cur.map((x) => (isSameFinding(x, f) ? { ...x, status: next } : x)));
      try {
        await api.setFindingStatus(f.finding_id, next);
        toast.success(`Marked as "${statusMeta("finding", next).label}"`);
        // refresh stat cards (pending count) and drop the row if it no longer matches the status filter
        api
          .findingStats()
          .then(setStats)
          .catch(() => {
            // The row update remains valid even if the aggregate refresh fails.
          });
        if (status !== "all" && next !== status) {
          setFindings((cur) => cur.filter((x) => !isSameFinding(x, f)));
          setTotal((t) => Math.max(0, t - 1));
          setFlat((cur) => ({ ...cur, total: Math.max(0, cur.total - 1) }));
        }
        refreshAfterMutation(f);
      } catch (e) {
        setFindings((cur) => cur.map((x) => (isSameFinding(x, f) ? { ...x, status: prev } : x)));
        toast.error(`Update failed: ${(e as Error).message}`);
      }
    },
    [refreshAfterMutation, setFindings, status],
  );

  // Expanded report cache is keyed by the global stable row key. report is a large Markdown block, not in list queries,
  // so it is fetched once by finding_id on expand; done with empty text = no report for this finding.
  const [reports, setReports] = React.useState<Record<string, FindingReport>>({});

  // Inline edit buffer: name/category/severity of the expanded row, initialised on expand and cleared on collapse.
  // Only one row expands at a time, so one buffer suffices.
  const [edit, setEdit] = React.useState<FindingEdit | null>(null);
  const [saving, setSaving] = React.useState(false);

  // toggle expands/collapses a row; on a new expand initialise the buffer and (if not cached) fetch the report.
  const toggleRow = React.useCallback(
    (f: Finding) => {
      const key = findingRowKey(f);
      const willOpen = expanded !== key;
      setExpanded(willOpen ? key : null);
      if (!willOpen) {
        setEdit(null);
        return;
      }
      setEdit({ name: f.name ?? "", vulnclass: f.vulnclass, severity: f.severity });
      if (!f.finding_id || reports[key]) return;
      const fid = f.finding_id;
      setReports((r) => ({ ...r, [key]: { status: "loading", text: "" } }));
      api
        .getFinding(fid)
        .then((full) => setReports((r) => ({ ...r, [key]: { status: "done", text: full.report ?? "" } })))
        .catch(() => setReports((r) => ({ ...r, [key]: { status: "error", text: "" } })));
    },
    [expanded, reports],
  );

  // saveEdit persists name/category/severity, updates the local list, and refreshes stats (options/counts may change).
  const saveEdit = React.useCallback(
    async (f: Finding) => {
      if (!f.finding_id || !edit) return;
      setSaving(true);
      try {
        const updated = await api.updateFinding(f.finding_id, {
          name: edit.name.trim(),
          vulnclass: edit.vulnclass.trim(),
          severity: edit.severity,
        });
        setFindings((cur) =>
          cur.map((x) =>
            isSameFinding(x, f)
              ? { ...x, name: updated.name, vulnclass: updated.vulnclass, severity: updated.severity }
              : x,
          ),
        );
        toast.success("Saved");
        api
          .findingStats()
          .then(setStats)
          .catch(() => {
            // The edit remains valid even if the aggregate refresh fails.
          });
        refreshAfterMutation(f);
      } catch (e) {
        toast.error(`Save failed: ${(e as Error).message}`);
      } finally {
        setSaving(false);
      }
    },
    [edit, refreshAfterMutation, setFindings],
  );

  // deleteFinding deletes a finding (confirmed first): on success drop it from the list, collapse the row, refresh stats.
  const deleteFinding = React.useCallback(
    async (f: Finding) => {
      if (!f.finding_id) return;
      try {
        await api.deleteFinding(f.finding_id);
        setFindings((cur) => cur.filter((x) => !isSameFinding(x, f)));
        setSelectedIds((current) => {
          const next = new Set(current);
          next.delete(f.finding_id as string);
          return next;
        });
        setTotal((t) => Math.max(0, t - 1));
        setFlat((cur) => ({ ...cur, total: Math.max(0, cur.total - 1) }));
        const rowKey = findingRowKey(f);
        setExpanded((cur) => (cur === rowKey ? null : cur));
        toast.success("Finding deleted");
        api
          .findingStats()
          .then(setStats)
          .catch(() => {
            // The deletion remains valid even if the aggregate refresh fails.
          });
        refreshAfterMutation(f, true);
      } catch (e) {
        toast.error(`Delete failed: ${(e as Error).message}`);
      }
    },
    [refreshAfterMutation, setFindings],
  );

  const openDeepen = React.useCallback((f: Finding) => {
    setDeepenFinding(f);
    setDeepenDescription("");
  }, []);

  async function submitDeepen() {
    if (!deepenFinding?.finding_id || !deepenDescription.trim() || deepening) return;
    setDeepening(true);
    try {
      const result = await api.deepenFinding(deepenFinding.finding_id, deepenDescription.trim());
      toast.success(
        result.queued
          ? `Deepen intent #${result.intent_id} queued`
          : `Created high-priority Worker intent #${result.intent_id}`,
      );
      refreshAfterMutation(deepenFinding);
      setDeepenFinding(null);
      setDeepenDescription("");
    } catch (error) {
      toast.error(`Submit failed: ${(error as Error).message}`);
    } finally {
      setDeepening(false);
    }
  }

  // Tone pairs mirror lib/status.ts so a severity reads the same here as in the list.
  const statCards = [
    {
      key: "total",
      label: "Total findings",
      value: stats.total,
      icon: BugIcon,
      iconClass: "bg-[var(--signal-soft)] text-signal",
      tone: "text-foreground",
      hint: `${stats.pending} pending triage`,
      severityFilter: "all" as const,
      statusFilter: "all" as const,
    },
    {
      key: "pending",
      label: "Pending",
      value: stats.pending,
      icon: ClockIcon,
      iconClass: "bg-gradient-to-br from-amber-400/35 to-yellow-500/10 text-amber-700 shadow-[0_0_14px_rgb(255_154_61/0.4)] ring-1 ring-inset ring-amber-300/30 dark:text-amber-300",
      tone: "text-amber-700 dark:text-amber-400",
      share: stats.total ? Math.round((stats.pending / stats.total) * 100) : 0,
      bar: "bg-gradient-to-r from-amber-400 to-yellow-300 shadow-[0_0_10px_rgb(255_176_32/0.55)]",
      severityFilter: "all" as const,
      statusFilter: "pending" as FindingStatus,
    },
    {
      key: "critical",
      label: "Critical",
      value: stats.critical,
      icon: ShieldAlertIcon,
      iconClass: "bg-gradient-to-br from-rose-500/35 to-orange-500/10 text-rose-700 shadow-[0_0_14px_rgb(255_56_96/0.4)] ring-1 ring-inset ring-rose-400/30 dark:text-rose-300",
      tone: "text-rose-700 dark:text-rose-400",
      share: stats.total ? Math.round((stats.critical / stats.total) * 100) : 0,
      bar: "bg-gradient-to-r from-rose-500 to-orange-400 shadow-[0_0_10px_rgb(255_56_96/0.6)]",
      severityFilter: "critical" as Severity,
      statusFilter: "all" as const,
    },
    {
      key: "high",
      label: "High",
      value: stats.high,
      icon: TriangleAlertIcon,
      iconClass: "bg-gradient-to-br from-orange-500/35 to-amber-500/10 text-orange-700 shadow-[0_0_14px_rgb(255_122_24/0.4)] ring-1 ring-inset ring-orange-400/30 dark:text-orange-300",
      tone: "text-red-700 dark:text-red-400",
      share: stats.total ? Math.round((stats.high / stats.total) * 100) : 0,
      bar: "bg-gradient-to-r from-orange-500 to-amber-400 shadow-[0_0_10px_rgb(255_122_24/0.6)]",
      severityFilter: "high" as Severity,
      statusFilter: "all" as const,
    },
    {
      key: "medium",
      label: "Medium",
      value: stats.medium,
      icon: TriangleAlertIcon,
      iconClass: "bg-gradient-to-br from-amber-400/35 to-yellow-500/10 text-amber-700 shadow-[0_0_14px_rgb(255_154_61/0.4)] ring-1 ring-inset ring-amber-300/30 dark:text-amber-300",
      tone: "text-amber-700 dark:text-amber-400",
      share: stats.total ? Math.round((stats.medium / stats.total) * 100) : 0,
      bar: "bg-gradient-to-r from-amber-400 to-yellow-300 shadow-[0_0_10px_rgb(255_176_32/0.55)]",
      severityFilter: "medium" as Severity,
      statusFilter: "all" as const,
    },
    {
      key: "low",
      label: "Low",
      value: stats.low,
      icon: InfoIcon,
      iconClass: "bg-gradient-to-br from-cyan-400/30 to-cyan-500/10 text-cyan-700 shadow-[0_0_14px_rgb(34_211_238/0.35)] ring-1 ring-inset ring-cyan-300/25 dark:text-cyan-200",
      tone: "text-slate-700 dark:text-slate-300",
      share: stats.total ? Math.round((stats.low / stats.total) * 100) : 0,
      bar: "bg-gradient-to-r from-cyan-400 to-cyan-300 shadow-[0_0_10px_rgb(34_211_238/0.55)]",
      severityFilter: "low" as Severity,
      statusFilter: "all" as const,
    },
  ];

  const hasActiveFilters =
    search.trim() !== "" || severity !== "all" || status !== "all" || vulnclass !== "all" || task !== "all";

  function clearFilters() {
    setSearch("");
    setSeverity("all");
    setStatus("all");
    setVulnclass("all");
    setTask("all");
  }

  function applyStatFilter(nextSeverity: "all" | Severity, nextStatus: "all" | FindingStatus) {
    if (severity === nextSeverity && status === nextStatus) {
      setSeverity("all");
      setStatus("all");
      return;
    }
    setSeverity(nextSeverity);
    setStatus(nextStatus);
  }

  // Count for "filtered" in the export dialog: both views filter the same, only the count source differs.
  // Flat and asset views share flat list state; grouped counts come from the group endpoint's finding_total.
  const filteredTotal = view === "grouped" ? total : flat.total;
  const assetPath = React.useMemo(
    () => (view === "asset" ? assetPathOf(assetTree.nodes, assetScope) : []),
    [assetScope, assetTree.nodes, view],
  );

  const rowProps = {
    selectedIds,
    onToggleSelected: toggleSelected,
    onToggleSelectedPage: toggleSelectedPage,
    expandedKey: expanded,
    onToggleRow: toggleRow,
    reports,
    edit,
    onEditChange: setEdit,
    saving,
    onSave: saveEdit,
    onStatusChange: updateStatus,
    onRetest: setRetestFinding,
    activeRetests,
    onDeepen: openDeepen,
    onDelete: deleteFinding,
  };

  // Flat view and the right side of asset view are the same table + pagination, only filters differ.
  const flatListCard = (
    <Card className="gap-0 py-0">
      <CardContent className="px-0">
        {flat.loading && !flat.loaded ? (
          <div className="flex min-h-36 items-center justify-center">
            <Spinner />
          </div>
        ) : (
          <>
            <FindingsTable items={flat.items} selectAllLabel="Select all on this page" {...rowProps} />
            <TablePagination
              page={flatPage}
              pageSize={flatPageSize}
              total={flat.total}
              onPageChange={setFlatPage}
              onPageSizeChange={(nextSize) => {
                setFlatPageSize(nextSize);
                setFlatPage(1);
              }}
              pageSizeOptions={[10, 20, 50, 100]}
            />
          </>
        )}
      </CardContent>
    </Card>
  );

  return (
    <div className="flex flex-1 flex-col gap-4 md:gap-6">
      <Reveal delay={0}>
        <PageHeader
          size="compact"
          title="Findings"
          accent="ledger"
          eyebrow="Functions / Verified results"
          description="Verified findings across every target, with severity, evidence and asset context."
          actions={
            <div className="flex flex-wrap items-center gap-2">
              <ToggleGroup
                type="single"
                value={view}
                onValueChange={(v) => v && setView(v as FindingView)}
                variant="outline"
                size="sm"
                spacing={0}
                aria-label="Findings view"
              >
                <ToggleGroupItem value="flat">All findings</ToggleGroupItem>
                <ToggleGroupItem value="grouped">By task</ToggleGroupItem>
                <ToggleGroupItem value="asset">By asset</ToggleGroupItem>
              </ToggleGroup>
              <Button size="sm" variant="outline" onClick={openExport}>
                <DownloadIcon aria-hidden="true" /> Export
              </Button>
            </div>
          }
        />
      </Reveal>
      <div className="flex flex-1 flex-col gap-4 md:gap-6">
        <Reveal delay={60} className="grid grid-cols-2 gap-4 sm:grid-cols-3 lg:grid-cols-6">
          {statCards.map((stat) => {
            const StatIcon = stat.icon;
            const active = severity === stat.severityFilter && status === stat.statusFilter;
            return (
              <button
                key={stat.key}
                type="button"
                onClick={() => applyStatFilter(stat.severityFilter, stat.statusFilter)}
                aria-pressed={active}
                className={cn(
                  "card-lift spotlight-surface group flex min-h-24 flex-col gap-2.5 overflow-hidden rounded-xl border bg-card p-3 text-left ring-1 ring-border transition-colors focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring sm:min-h-32 sm:p-4",
                  active && "border-[var(--signal-line)] bg-[var(--signal-soft)]",
                  "hover:border-[var(--signal-line)]",
                )}
                onPointerMove={(e) => {
                  const rect = e.currentTarget.getBoundingClientRect();
                  e.currentTarget.style.setProperty("--mx", `${e.clientX - rect.left}px`);
                  e.currentTarget.style.setProperty("--my", `${e.clientY - rect.top}px`);
                }}
              >
                <span className="flex items-start justify-between gap-2">
                  <span className="font-mono text-[9px] uppercase leading-tight tracking-[0.12em] text-muted-foreground">
                    {stat.label}
                  </span>
                  <span
                    className={cn(
                      "flex size-7 shrink-0 items-center justify-center rounded-lg transition-transform duration-200 group-hover:scale-110",
                      stat.iconClass,
                    )}
                  >
                    <StatIcon className="size-3.5" aria-hidden="true" />
                  </span>
                </span>
                <span className="flex items-baseline gap-2">
                  <CountUp
                    value={stat.value}
                    className={cn("text-[26px] font-semibold leading-none tracking-[-0.02em]", stat.tone)}
                  />
                  {typeof stat.share === "number" && (
                    <span className="font-mono text-[9px] tabular-nums text-muted-foreground">{stat.share}%</span>
                  )}
                </span>
                <span className="mt-auto text-[10px] leading-snug text-muted-foreground">
                  {stat.share != null ? `${stat.share}% of all findings` : stat.hint}
                </span>
                {typeof stat.share === "number" ? (
                  <span className="h-1 w-full overflow-hidden rounded-full bg-muted">
                    <span
                      className={cn("bar-fill-x block h-full rounded-full", stat.bar)}
                      style={{ "--bar-w": `${stat.share}%` } as React.CSSProperties}
                    />
                  </span>
                ) : (
                  <span className="flex h-1 w-full gap-px overflow-hidden rounded-full bg-muted" aria-hidden="true">
                    {stats.critical > 0 && <span className="bg-gradient-to-r from-rose-500 to-orange-400 shadow-[0_0_8px_rgb(255_56_96/0.6)]" style={{ flexGrow: stats.critical }} />}
                    {stats.high > 0 && <span className="bg-gradient-to-r from-orange-500 to-amber-400 shadow-[0_0_8px_rgb(255_122_24/0.55)]" style={{ flexGrow: stats.high }} />}
                    {stats.medium > 0 && <span className="bg-gradient-to-r from-amber-400 to-yellow-300 shadow-[0_0_8px_rgb(255_176_32/0.5)]" style={{ flexGrow: stats.medium }} />}
                    {stats.low > 0 && <span className="bg-gradient-to-r from-cyan-400 to-cyan-300 shadow-[0_0_8px_rgb(34_211_238/0.5)]" style={{ flexGrow: stats.low }} />}
                  </span>
                )}
              </button>
            );
          })}
        </Reveal>

        <div className="flex flex-col gap-2.5 rounded-xl border border-border/70 bg-muted/15 p-3">
          <div className="flex flex-wrap items-center gap-2">
            <InputGroup className="w-full sm:w-80">
              <InputGroupInput
                type="search"
                value={search}
                onChange={(event) => setSearch(event.target.value)}
                placeholder="Search title, summary or asset"
                aria-label="Search findings"
              />
              <InputGroupAddon>
                <SearchIcon aria-hidden="true" />
              </InputGroupAddon>
            </InputGroup>

            <ToggleGroup
              type="single"
              value={severity}
              onValueChange={(value) => value && setSeverity(value as "all" | Severity)}
              variant="outline"
              size="sm"
              spacing={0}
              aria-label="Filter by severity"
            >
              {(
                [
                  ["all", "All", stats.total],
                  ["critical", "Critical", stats.critical],
                  ["high", "High", stats.high],
                  ["medium", "Medium", stats.medium],
                  ["low", "Low", stats.low],
                ] as const
              ).map(([val, label, count]) => (
                <ToggleGroupItem key={val} value={val} aria-label={`Filter by ${label} severity`}>
                  <span>{label}</span>
                  <span className="font-mono text-[9px] tabular-nums text-muted-foreground">{count}</span>
                </ToggleGroupItem>
              ))}
            </ToggleGroup>

            <span className="ml-auto font-mono text-[9px] uppercase tracking-[0.1em] text-muted-foreground">
              {filteredTotal} shown
            </span>
          </div>

          <div className="flex flex-wrap items-center gap-2">
            <Select value={status} onValueChange={(v) => setStatus(v as "all" | FindingStatus)}>
              <SelectTrigger size="sm" className="w-36" aria-label="Filter by status">
                <SelectValue placeholder="Status" />
              </SelectTrigger>
              <SelectContent>
                <SelectItem value="all">All statuses</SelectItem>
                {FINDING_STATUSES.map((st) => (
                  <SelectItem key={st} value={st}>
                    {statusMeta("finding", st).label}
                  </SelectItem>
                ))}
              </SelectContent>
            </Select>

            <button
              type="button"
              onClick={() => setHideDuplicates((v) => !v)}
              className="rounded border border-border px-2 py-1 text-[11px] text-muted-foreground hover:bg-accent"
              title="Duplicates stay in the report's audit trail, not in the reported-findings list"
            >
              {hideDuplicates ? "Show duplicates" : "Hide duplicates"}
            </button>

            <Select value={vulnclass} onValueChange={setVulnclass}>
              <SelectTrigger size="sm" className="w-44" aria-label="Filter by finding type">
                <SelectValue placeholder="Finding type" />
              </SelectTrigger>
              <SelectContent>
                <SelectItem value="all">All types</SelectItem>
                {stats.vulnclasses.map((vc) => (
                  <SelectItem key={vc} value={vc}>
                    {vc}
                  </SelectItem>
                ))}
              </SelectContent>
            </Select>

            <Select value={task} onValueChange={setTask}>
              <SelectTrigger size="sm" className="w-52" aria-label="Filter by hunt">
                <SelectValue placeholder="Hunt" />
              </SelectTrigger>
              <SelectContent>
                <SelectItem value="all">All hunts</SelectItem>
                <SelectItem value={UNASSIGNED_TASK}>Unassigned / hunt deleted</SelectItem>
                {(stats.tasks ?? []).map((t) => {
                  const id = String(t.id);
                  const label = t.name || t.description || `Hunt #${id} (deleted)`;
                  return (
                    <SelectItem key={id} value={id}>
                      <span className="flex w-full items-center gap-2">
                        <span className="max-w-[14rem] truncate" title={label}>
                          {label}
                        </span>
                        <span className="inline-flex items-center gap-1 text-muted-foreground tabular-nums">
                          <BugIcon className="size-3.5" aria-hidden="true" />
                          {t.count}
                        </span>
                      </span>
                    </SelectItem>
                  );
                })}
              </SelectContent>
            </Select>

            <Select value={sort} onValueChange={(v) => setSort(v as "severity" | "confirmed_first" | "time")}>
              <SelectTrigger size="sm" className="w-36" aria-label="Sort findings">
                <SelectValue />
              </SelectTrigger>
              <SelectContent>
                <SelectItem value="severity">By severity</SelectItem>
                <SelectItem value="confirmed_first">Confirmed first</SelectItem>
                <SelectItem value="time">By time</SelectItem>
              </SelectContent>
            </Select>

            {hasActiveFilters && (
              <Button size="sm" variant="ghost" onClick={clearFilters}>
                <XIcon aria-hidden="true" /> Clear filters
              </Button>
            )}

            {selectedIds.size > 0 && (
              <span className="ml-auto font-mono text-[10px] tabular-nums text-muted-foreground">
                {selectedIds.size} selected
              </span>
            )}
          </div>
        </div>

        {view === "flat" && flatListCard}

        {view === "asset" && (
          <div className="grid min-h-0 items-start gap-4 lg:grid-cols-[20rem_minmax(0,1fr)] xl:grid-cols-[24rem_minmax(0,1fr)]">
            <Card className="gap-0 py-3 lg:sticky lg:top-4">
              <CardContent className="flex flex-col px-3">
                {assetTree.loading && !assetTree.loaded ? (
                  <div className="flex min-h-36 items-center justify-center">
                    <Spinner />
                  </div>
                ) : (
                  <AssetTree
                    nodes={assetTree.nodes}
                    selected={assetScope}
                    onSelect={setAssetScope}
                    loading={assetTree.loading}
                    truncated={assetTree.truncated}
                    droppedKinds={assetTree.droppedKinds}
                    findingTotal={assetTree.findingTotal}
                    onRefresh={() => void loadAssetTree()}
                  />
                )}
              </CardContent>
            </Card>
            <div className="flex min-w-0 flex-col gap-2">
              <div className="flex min-w-0 flex-wrap items-center gap-1 text-sm text-muted-foreground">
                <button
                  type="button"
                  className={cn("hover:text-foreground", assetScope === null && "font-medium text-foreground")}
                  onClick={() => setAssetScope(null)}
                >
                  All assets
                </button>
                {assetPath.map((node) => (
                  <React.Fragment key={node.key}>
                    <ChevronRightIcon className="size-3.5 shrink-0" aria-hidden="true" />
                    <button
                      type="button"
                      className={cn(
                        "max-w-[16rem] truncate hover:text-foreground",
                        node.key === assetScope && "font-medium text-foreground",
                      )}
                      title={node.label}
                      onClick={() => setAssetScope(node.key)}
                    >
                      {node.display}
                    </button>
                  </React.Fragment>
                ))}
                <span className="ml-auto shrink-0 text-xs tabular-nums">{flat.total} total</span>
              </div>
              {flatListCard}
            </div>
          </div>
        )}

        {view === "grouped" && (
          <div className="flex flex-col gap-3">
            {groups.map((group) => {
              const key = findingGroupKey(group);
              const groupOpen = expandedGroups.has(key);
              const state = groupFindings[key] ?? {
                items: [],
                total: group.count,
                page: 1,
                pageSize: 10,
                loaded: false,
                loading: false,
              };
              return (
                <Card key={key} className="gap-0 py-0">
                  <CardHeader className="px-4 py-3">
                    <div className="flex min-w-0 flex-wrap items-center gap-3">
                      <button
                        type="button"
                        className="flex min-w-0 flex-1 items-center gap-3 text-left"
                        aria-expanded={groupOpen}
                        onClick={() => toggleGroup(key)}
                      >
                        <ChevronRightIcon
                          className={cn(
                            "size-4 shrink-0 text-muted-foreground transition-transform",
                            groupOpen && "rotate-90",
                          )}
                        />
                        <div className="flex min-w-0 flex-col gap-1">
                          <CardTitle className="truncate text-sm">
                            {group.task_id === null
                              ? "Unassigned / hunt deleted"
                              : group.task_name
                                ? `${group.task_name} (hunt #${group.task_id})`
                                : `Hunt #${group.task_id}`}
                          </CardTitle>
                          <CardDescription className="truncate" title={group.task_description}>
                            {group.task_description || "Source hunt unavailable"}
                          </CardDescription>
                        </div>
                      </button>
                      <div className="flex flex-wrap items-center gap-2">
                        {group.task_status && <StatusBadge domain="task" value={group.task_status} dot />}
                        {SEVERITIES.map((level) => {
                          const count = group[level];
                          if (count === 0) return null;
                          return (
                            <span
                              key={level}
                              className={cn(
                                "inline-flex items-center gap-1 rounded-md border px-1.5 py-0.5 font-mono text-[9px] uppercase tabular-nums",
                                SEVERITY_CHIP[level],
                              )}
                            >
                              <span aria-hidden="true" className="size-1.5 rounded-full bg-current" />
                              <span aria-hidden="true">
                                {level.slice(0, 1).toUpperCase()}
                                {count}
                              </span>
                              <span className="sr-only">
                                {count} {level}
                              </span>
                            </span>
                          );
                        })}
                        <span className="text-xs tabular-nums text-muted-foreground">
                          {fmtTime(group.last_found_at)}
                        </span>
                        {group.task_id !== null && (
                          <Button size="icon-sm" variant="ghost" asChild>
                            <Link
                              href={`/function/tasks/detail?id=${group.task_id}`}
                              aria-label={`View hunt #${group.task_id}`}
                            >
                              <ArrowUpRightIcon />
                            </Link>
                          </Button>
                        )}
                      </div>
                    </div>
                  </CardHeader>
                  {groupOpen && (
                    <CardContent className="px-0">
                      {state.loading && !state.loaded ? (
                        <div className="flex min-h-36 items-center justify-center">
                          <Spinner />
                        </div>
                      ) : (
                        <>
                          <FindingsTable
                            items={state.items}
                            selectAllLabel="Select all on this group page"
                            {...rowProps}
                          />
                          <TablePagination
                            page={state.page}
                            pageSize={state.pageSize}
                            total={state.total}
                            onPageChange={(nextPage) => void loadGroup(key, nextPage, state.pageSize)}
                            onPageSizeChange={(nextSize) => void loadGroup(key, 1, nextSize)}
                          />
                        </>
                      )}
                    </CardContent>
                  )}
                </Card>
              );
            })}
            {groups.length === 0 && (
              <Card>
                <CardContent className="py-12 text-center text-sm text-muted-foreground">
                  No matching findings.
                </CardContent>
              </Card>
            )}
            <TablePagination
              page={page}
              pageSize={pageSize}
              total={groupTotal}
              onPageChange={setPage}
              onPageSizeChange={(nextPageSize) => {
                setPageSize(nextPageSize);
                setPage(1);
              }}
              pageSizeOptions={[5, 10, 20]}
            />
          </div>
        )}
      </div>

      {retestFinding?.finding_id ? (
        <FindingRetestDialog
          key={retestFinding.finding_id}
          findingId={retestFinding.finding_id}
          findingName={retestFinding.name || retestFinding.vulnclass || retestFinding.summary}
          onStarted={(retest) => {
            const findingId = retestFinding.finding_id;
            if (!findingId || retest.conversation_id == null || !["pending", "running"].includes(retest.status)) return;
            retestRefreshVersion.current++;
            const active: ActiveFindingRetest = {
              id: retest.id,
              finding_id: findingId,
              conversation_id: retest.conversation_id,
              status: retest.status === "pending" ? "pending" : "running",
            };
            setActiveRetests((current) => ({ ...current, [findingId]: active }));
          }}
          onClose={() => setRetestFinding(null)}
        />
      ) : null}

      <Dialog
        open={deepenFinding !== null}
        onOpenChange={(open) => {
          if (open || deepening) return;
          setDeepenFinding(null);
          setDeepenDescription("");
        }}
      >
        <DialogContent>
          <DialogHeader>
            <DialogTitle>Deepen finding</DialogTitle>
            <DialogDescription className="break-words">
              Creates a priority-10 Worker intent in task #{deepenFinding?.task_id} to re-verify this finding:
              {deepenFinding?.name || deepenFinding?.vulnclass || deepenFinding?.summary}
            </DialogDescription>
          </DialogHeader>
          <FieldGroup>
            <Field>
              <FieldLabel htmlFor="finding-deepen-description">Exploit description</FieldLabel>
              <Textarea
                id="finding-deepen-description"
                value={deepenDescription}
                onChange={(event) => setDeepenDescription(event.target.value)}
                maxLength={4000}
                placeholder="Describe the exploit path to verify, edge cases, target, or expected evidence"
                disabled={deepening}
              />
              <FieldDescription className="flex justify-between gap-3">
                <span>The new intent inherits this finding's asset anchor.</span>
                <span className="shrink-0 tabular-nums">{deepenDescription.length} / 4000</span>
              </FieldDescription>
            </Field>
          </FieldGroup>
          <DialogFooter>
            <Button
              variant="outline"
              onClick={() => {
                setDeepenFinding(null);
                setDeepenDescription("");
              }}
              disabled={deepening}
            >
              Cancel
            </Button>
            <Button onClick={submitDeepen} disabled={deepening || !deepenDescription.trim()}>
              {deepening && <Spinner data-icon="inline-start" />}
              Create deepen intent
            </Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>

      <Dialog open={exportOpen} onOpenChange={setExportOpen}>
        <DialogContent>
          <DialogHeader>
            <DialogTitle>Export findings</DialogTitle>
            <DialogDescription>
              Choose a scope and format; the browser downloads the file once generated.
            </DialogDescription>
          </DialogHeader>

          <div className="flex flex-col gap-5 py-1">
            <div className="flex flex-col gap-2">
              <span className="text-xs text-muted-foreground">Scope</span>
              <RadioGroup value={exportScope} onValueChange={(v) => setExportScope(v as typeof exportScope)}>
                <label htmlFor="export-scope-filtered" className="flex items-center gap-2 text-sm">
                  <RadioGroupItem id="export-scope-filtered" value="filtered" /> Export current filter ({filteredTotal}{" "}
                  items)
                </label>
                <label htmlFor="export-scope-all" className="flex items-center gap-2 text-sm">
                  <RadioGroupItem id="export-scope-all" value="all" /> Export all
                </label>
                <label
                  htmlFor="export-scope-selected"
                  className={cn("flex items-center gap-2 text-sm", selectedIds.size === 0 && "text-muted-foreground")}
                >
                  <RadioGroupItem id="export-scope-selected" value="selected" disabled={selectedIds.size === 0} />
                  Export selected ({selectedIds.size})
                </label>
              </RadioGroup>
            </div>

            <div className="flex flex-col gap-2">
              <span className="text-xs text-muted-foreground">Format</span>
              <RadioGroup value={exportFormat} onValueChange={(v) => setExportFormat(v as typeof exportFormat)}>
                <label htmlFor="export-format-md-single" className="flex items-center gap-2 text-sm">
                  <RadioGroupItem id="export-format-md-single" value="md-single" /> Markdown summary report (single .md
                  file)
                </label>
                <label htmlFor="export-format-md-zip" className="flex items-center gap-2 text-sm">
                  <RadioGroupItem id="export-format-md-zip" value="md-zip" /> Markdown per finding (one .md each,
                  zipped)
                </label>
                <label htmlFor="export-format-csv" className="flex items-center gap-2 text-sm">
                  <RadioGroupItem id="export-format-csv" value="csv" /> CSV table (.csv)
                </label>
                <label htmlFor="export-format-json" className="flex items-center gap-2 text-sm">
                  <RadioGroupItem id="export-format-json" value="json" /> JSON (.json)
                </label>
              </RadioGroup>
            </div>
          </div>

          <DialogFooter>
            <Button variant="outline" onClick={() => setExportOpen(false)} disabled={exporting}>
              Cancel
            </Button>
            <Button onClick={doExport} disabled={exporting || (exportScope === "selected" && selectedIds.size === 0)}>
              <DownloadIcon /> {exporting ? "Exporting..." : "Export"}
            </Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>
    </div>
  );
}
