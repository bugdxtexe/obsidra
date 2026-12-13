"use client";

import * as React from "react";

import Link from "next/link";
import { usePathname } from "next/navigation";

import { ChevronRight } from "lucide-react";

import { NavAnimatedIcon } from "@/components/fx/animated-icons";
import { Collapsible, CollapsibleContent, CollapsibleTrigger } from "@/components/ui/collapsible";
import {
  DropdownMenu,
  DropdownMenuContent,
  DropdownMenuGroup,
  DropdownMenuItem,
  DropdownMenuLabel,
  DropdownMenuSeparator,
  DropdownMenuTrigger,
} from "@/components/ui/dropdown-menu";
import {
  SidebarGroup,
  SidebarGroupContent,
  SidebarMenu,
  SidebarMenuBadge,
  SidebarMenuButton,
  SidebarMenuItem,
  useSidebar,
} from "@/components/ui/sidebar";
import { usePendingApprovals } from "@/hooks/use-pending-approvals";
import { useProgramFeed } from "@/hooks/use-program-feed";
import { isFeedSurface } from "@/lib/program-feed";
import { cn } from "@/lib/utils";
import type { NavBadge, NavGroup, NavItem } from "@/navigation/sidebar/sidebar-items";

/** Disclosure state survives a reload so the shell keeps the shape the operator left it in. */
const OPEN_GROUPS_STORAGE_KEY = "obsidra.nav.groups.open";

const APPROVALS_ITEM_ID = "approvals";
const PROGRAMS_ITEM_ID = "programs";

function alertsLabel(count: number): string {
  return `${count} new program ${count === 1 ? "alert" : "alerts"}`;
}

interface NavMainProps {
  readonly items: readonly NavGroup[];
}

function readOpenGroups(): readonly string[] | null {
  try {
    const parsed: unknown = JSON.parse(window.localStorage.getItem(OPEN_GROUPS_STORAGE_KEY) ?? "null");
    return Array.isArray(parsed) ? parsed.filter((value): value is string => typeof value === "string") : null;
  } catch {
    return null;
  }
}

function writeOpenGroups(ids: readonly string[]) {
  try {
    window.localStorage.setItem(OPEN_GROUPS_STORAGE_KEY, JSON.stringify(ids));
  } catch {
    // Storage can be blocked; the in-memory state still works for this session.
  }
}

function useDecodedPathname() {
  const raw = usePathname();
  return React.useMemo(() => {
    try {
      return decodeURIComponent(raw);
    } catch {
      return raw;
    }
  }, [raw]);
}

/**
 * Exact route wins; a detail route ("/function/findings/detail") falls back to the
 * deepest nav prefix that contains it, so the owning row and group stay marked.
 */
function findActiveItemId(items: readonly NavGroup[], path: string): string | null {
  let deepest: { id: string; length: number } | null = null;

  for (const item of items.flatMap((group) => group.items)) {
    if (path === item.url) return item.id;
    if (path.startsWith(`${item.url}/`) && (!deepest || item.url.length > deepest.length)) {
      deepest = { id: item.id, length: item.url.length };
    }
  }

  return deepest?.id ?? null;
}

function findActiveGroupId(items: readonly NavGroup[], path: string): string | null {
  const activeId = findActiveItemId(items, path);
  if (!activeId) return null;
  return items.find((group) => group.items.some((item) => item.id === activeId))?.id ?? null;
}

export function NavMain({ items }: NavMainProps) {
  const path = useDecodedPathname();
  const { state, isMobile } = useSidebar();
  const isRail = state === "collapsed" && !isMobile;
  const pendingApprovals = usePendingApprovals();
  const { unseen: programAlerts, markSeen: markProgramAlertsSeen } = useProgramFeed();

  const activeItemId = React.useMemo(() => findActiveItemId(items, path), [items, path]);
  const activeGroupId = React.useMemo(() => findActiveGroupId(items, path), [items, path]);

  const [openGroupIds, setOpenGroupIds] = React.useState<readonly string[]>(() =>
    activeGroupId ? [activeGroupId] : [],
  );

  // localStorage is empty during the static prerender, so the saved shape is
  // restored after hydration rather than seeded into the first render.
  React.useEffect(() => {
    const saved = readOpenGroups();
    if (saved) setOpenGroupIds(saved);
  }, []);

  // Every navigation reveals the group the current page sits in.
  React.useEffect(() => {
    setOpenGroupIds((prev) => {
      const activeGroup = findActiveGroupId(items, path);
      if (!activeGroup || prev.includes(activeGroup)) return prev;
      return [...prev, activeGroup];
    });
  }, [items, path]);

  // Program alerts count as seen on the pages that show program news. The badge hides there at
  // once instead of flashing until the effect clears the count.
  const onProgramNews = isFeedSurface(path);
  React.useEffect(() => {
    if (onProgramNews && programAlerts > 0) markProgramAlertsSeen();
  }, [onProgramNews, programAlerts, markProgramAlertsSeen]);
  const shownProgramAlerts = onProgramNews ? 0 : programAlerts;

  const toggleGroup = React.useCallback((id: string) => {
    setOpenGroupIds((prev) => {
      const next = prev.includes(id) ? prev.filter((open) => open !== id) : [...prev, id];
      writeOpenGroups(next);
      return next;
    });
  }, []);

  if (isRail) {
    return (
      <SidebarGroup className="px-0">
        <SidebarGroupContent>
          <SidebarMenu className="gap-1">
            {items.map((group, index) => (
              <NavRailGroup
                key={group.id}
                group={group}
                isFirst={index === 0}
                activeItemId={activeItemId}
                pendingApprovals={pendingApprovals}
                programAlerts={shownProgramAlerts}
              />
            ))}
          </SidebarMenu>
        </SidebarGroupContent>
      </SidebarGroup>
    );
  }

  return (
    <>
      {items.map((group) => (
        <NavGroupSection
          key={group.id}
          group={group}
          open={openGroupIds.includes(group.id)}
          isActiveGroup={group.id === activeGroupId}
          activeItemId={activeItemId}
          pendingApprovals={pendingApprovals}
          programAlerts={shownProgramAlerts}
          onToggle={toggleGroup}
        />
      ))}
    </>
  );
}

interface NavGroupSectionProps {
  readonly group: NavGroup;
  readonly open: boolean;
  readonly isActiveGroup: boolean;
  readonly activeItemId: string | null;
  readonly pendingApprovals: number;
  readonly programAlerts: number;
  readonly onToggle: (id: string) => void;
}

function NavGroupSection({
  group,
  open,
  isActiveGroup,
  activeItemId,
  pendingApprovals,
  programAlerts,
  onToggle,
}: NavGroupSectionProps) {
  const approvalsWaiting = group.items.some((item) => item.id === APPROVALS_ITEM_ID) ? pendingApprovals : 0;
  const alertsWaiting = group.items.some((item) => item.id === PROGRAMS_ITEM_ID) ? programAlerts : 0;

  return (
    <SidebarGroup className="py-1">
      <Collapsible
        open={open}
        onOpenChange={(next) => {
          if (next !== open) onToggle(group.id);
        }}
      >
        <CollapsibleTrigger asChild>
          <button
            type="button"
            className={cn(
              "group/nav-group flex h-11 w-full items-center gap-2 rounded-lg px-2 text-left md:h-8",
              "font-mono text-[9px] font-medium uppercase tracking-[0.16em] text-sidebar-foreground/75",
              "transition-colors duration-150 motion-reduce:transition-none",
              "hover:bg-[var(--signal-soft)] hover:text-sidebar-foreground/85",
              "focus-visible:ring-2 focus-visible:ring-sidebar-ring focus-visible:outline-none",
              "data-[state=open]:text-sidebar-foreground/90",
              isActiveGroup && !open && "text-sidebar-foreground shadow-[inset_2px_0_0_var(--signal)]",
            )}
          >
            <span
              aria-hidden="true"
              className={cn(
                "h-3 w-[3px] shrink-0 rounded-full bg-[var(--signal)] transition-opacity duration-150 motion-reduce:transition-none",
                isActiveGroup ? "opacity-100" : "opacity-40 group-hover/nav-group:opacity-80",
              )}
            />
            <span className="truncate">{group.label}</span>
            <span
              aria-hidden="true"
              className="h-px min-w-3 flex-1 bg-[linear-gradient(90deg,var(--signal-line),transparent)]"
            />
            {approvalsWaiting > 0 && (
              <>
                <span
                  aria-hidden="true"
                  className={cn("size-1.5 shrink-0 rounded-full bg-amber-400", open && "hidden")}
                />
                <span className="sr-only">
                  , {approvalsWaiting} {approvalsWaiting === 1 ? "approval" : "approvals"} waiting
                </span>
              </>
            )}
            {alertsWaiting > 0 && (
              <>
                <span aria-hidden="true" className={cn("size-1.5 shrink-0 rounded-full bg-ion", open && "hidden")} />
                <span className="sr-only">, {alertsLabel(alertsWaiting)}</span>
              </>
            )}
            <span aria-hidden="true" className="shrink-0 tabular-nums text-muted-foreground">
              {group.items.length}
            </span>
            <span className="sr-only">, {group.items.length} pages</span>
            <ChevronRight
              aria-hidden="true"
              className={cn(
                "size-3 shrink-0 text-muted-foreground transition-transform duration-200 motion-reduce:transition-none",
                open && "rotate-90",
              )}
            />
          </button>
        </CollapsibleTrigger>
        <CollapsibleContent>
          <SidebarGroupContent>
            <SidebarMenu className="mt-0.5 gap-0.5">
              {group.items.map((item) => (
                <NavItemRow
                  key={item.id}
                  item={item}
                  isActive={item.id === activeItemId}
                  pendingApprovals={pendingApprovals}
                  programAlerts={programAlerts}
                />
              ))}
            </SidebarMenu>
          </SidebarGroupContent>
        </CollapsibleContent>
      </Collapsible>
    </SidebarGroup>
  );
}

interface NavItemRowProps {
  readonly item: NavItem;
  readonly isActive: boolean;
  readonly pendingApprovals: number;
  readonly programAlerts: number;
}

function NavItemRow({ item, isActive, pendingApprovals, programAlerts }: NavItemRowProps) {
  return (
    <SidebarMenuItem>
      <SidebarMenuButton
        asChild
        tooltip={item.title}
        isActive={isActive}
        aria-disabled={item.disabled}
        className={cn(
          "group/nav-item max-md:h-11 transition-colors duration-150 motion-reduce:transition-none",
          "hover:bg-[var(--signal-soft)] hover:text-sidebar-accent-foreground",
          "data-[active=true]:bg-[var(--signal-soft)] data-[active=true]:font-medium data-[active=true]:text-sidebar-accent-foreground data-[active=true]:shadow-[inset_2px_0_0_var(--signal)]",
        )}
      >
        <Link
          prefetch={false}
          href={item.url}
          target={item.newTab ? "_blank" : undefined}
          rel={item.newTab ? "noreferrer" : undefined}
          aria-current={isActive ? "page" : undefined}
        >
          <NavAnimatedIcon id={item.id} active={isActive} fallback={item.icon} />
          <span>{item.title}</span>
        </Link>
      </SidebarMenuButton>
      {item.id === APPROVALS_ITEM_ID ? (
        <ApprovalsBadge count={pendingApprovals} />
      ) : (
        <NavItemBadge badge={item.badge} />
      )}
      {item.id === PROGRAMS_ITEM_ID && <ProgramAlertsBadge count={programAlerts} />}
    </SidebarMenuItem>
  );
}

interface NavRailGroupProps {
  readonly group: NavGroup;
  readonly isFirst: boolean;
  readonly activeItemId: string | null;
  readonly pendingApprovals: number;
  readonly programAlerts: number;
}

/** Icon rail: one icon per group, its pages open as a labelled dropdown. */
function NavRailGroup({ group, isFirst, activeItemId, pendingApprovals, programAlerts }: NavRailGroupProps) {
  const isActive = group.items.some((item) => item.id === activeItemId);
  const approvalsWaiting = group.items.some((item) => item.id === APPROVALS_ITEM_ID) ? pendingApprovals : 0;
  const alertsWaiting = group.items.some((item) => item.id === PROGRAMS_ITEM_ID) ? programAlerts : 0;

  return (
    <SidebarMenuItem className={cn(!isFirst && "mt-2 border-t border-[var(--signal-line)]/60 pt-2")}>
      <DropdownMenu>
        <DropdownMenuTrigger asChild>
          <SidebarMenuButton
            tooltip={group.label}
            isActive={isActive}
            className={cn(
              "group/nav-item relative mx-auto transition-colors duration-150 motion-reduce:transition-none",
              "hover:bg-[var(--signal-soft)]",
              "data-[active=true]:bg-[var(--signal-soft)] data-[active=true]:shadow-[inset_2px_0_0_var(--signal)]",
            )}
          >
            <NavAnimatedIcon id={group.id} active={isActive} fallback={group.icon} />
            <span>{group.label}</span>
            {approvalsWaiting > 0 && (
              <span
                aria-hidden="true"
                className="absolute top-0 right-0 size-1.5 rounded-full bg-amber-400 ring-2 ring-sidebar"
              />
            )}
            {approvalsWaiting > 0 && (
              <span className="sr-only">
                , {approvalsWaiting} {approvalsWaiting === 1 ? "approval" : "approvals"} waiting
              </span>
            )}
            {alertsWaiting > 0 && (
              <span
                aria-hidden="true"
                className="absolute top-0 right-0 size-1.5 rounded-full bg-ion ring-2 ring-sidebar"
              />
            )}
            {alertsWaiting > 0 && <span className="sr-only">, {alertsLabel(alertsWaiting)}</span>}
          </SidebarMenuButton>
        </DropdownMenuTrigger>
        <DropdownMenuContent side="right" align="start" sideOffset={12} className="w-56">
          <DropdownMenuLabel className="flex items-center gap-2 font-mono text-[9px] font-medium uppercase tracking-[0.16em] text-muted-foreground">
            <span aria-hidden="true" className="h-3 w-[3px] shrink-0 rounded-full bg-[var(--signal)]" />
            {group.label}
          </DropdownMenuLabel>
          <DropdownMenuSeparator />
          <DropdownMenuGroup>
            {group.items.map((item) => {
              const ItemIcon = item.icon;
              const isCurrent = item.id === activeItemId;
              const waiting = item.id === APPROVALS_ITEM_ID ? pendingApprovals : 0;
              const alerts = item.id === PROGRAMS_ITEM_ID ? programAlerts : 0;

              return (
                <DropdownMenuItem key={item.id} asChild disabled={item.disabled}>
                  <Link
                    prefetch={false}
                    href={item.url}
                    target={item.newTab ? "_blank" : undefined}
                    rel={item.newTab ? "noreferrer" : undefined}
                    aria-current={isCurrent ? "page" : undefined}
                    className={cn(
                      "group/nav-item flex items-center gap-2",
                      isCurrent && "bg-[var(--signal-soft)] font-medium shadow-[inset_2px_0_0_var(--signal)]",
                    )}
                  >
                    <NavAnimatedIcon
                      id={item.id}
                      active={isCurrent}
                      fallback={ItemIcon}
                      className={cn("size-4 shrink-0", isCurrent && "text-signal")}
                    />
                    <span className="truncate">{item.title}</span>
                    {waiting > 0 && (
                      <span className="ml-auto font-mono text-[10px] tabular-nums text-amber-500">
                        {waiting > 99 ? "99+" : waiting}
                      </span>
                    )}
                    {alerts > 0 && (
                      <span
                        role="img"
                        aria-label={alertsLabel(alerts)}
                        className="ml-auto font-mono text-[10px] text-ion tabular-nums"
                      >
                        {alerts > 99 ? "99+" : alerts}
                      </span>
                    )}
                  </Link>
                </DropdownMenuItem>
              );
            })}
          </DropdownMenuGroup>
        </DropdownMenuContent>
      </DropdownMenu>
    </SidebarMenuItem>
  );
}

function ApprovalsBadge({ count }: { count: number }) {
  if (count === 0) return null;

  return (
    <SidebarMenuBadge className="flex h-4.5 min-w-[18px] items-center justify-center rounded-full bg-amber-500 px-1 text-[10px] font-semibold leading-none text-white shadow-sm ring-1 ring-amber-400/40">
      {count > 99 ? "99+" : count}
    </SidebarMenuBadge>
  );
}

/** Ion rather than amber: amber already means an approval is waiting on the operator. */
function ProgramAlertsBadge({ count }: { count: number }) {
  if (count === 0) return null;

  return (
    <SidebarMenuBadge
      role="img"
      aria-label={alertsLabel(count)}
      className="flex h-4.5 min-w-[18px] items-center justify-center rounded-full bg-ion px-1 font-semibold text-[10px] text-background leading-none ring-1 ring-ion/40 peer-hover/menu-button:text-background peer-data-active/menu-button:text-background"
    >
      {count > 99 ? "99+" : count}
    </SidebarMenuBadge>
  );
}

function NavItemBadge({ badge }: { badge?: NavBadge }) {
  if (!badge) {
    return null;
  }

  return (
    <SidebarMenuBadge
      className={cn(
        "rounded-sm border capitalize",
        badge === "new" &&
          "border-green-600 text-green-600 peer-hover/menu-button:text-green-600 peer-data-active/menu-button:text-green-600",
        badge === "soon" && "border-muted-foreground text-muted-foreground",
      )}
    >
      {badge}
    </SidebarMenuBadge>
  );
}
