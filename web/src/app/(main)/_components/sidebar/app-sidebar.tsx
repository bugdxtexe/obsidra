"use client";

import Link from "next/link";

import { Cpu, Crosshair, FolderOpen, Radar } from "lucide-react";
import { useShallow } from "zustand/react/shallow";

import { ObsidraLogo } from "@/components/fx/obsidra-logo";
import {
  Sidebar,
  SidebarContent,
  SidebarFooter,
  SidebarHeader,
  SidebarMenu,
  SidebarMenuButton,
  SidebarMenuItem,
} from "@/components/ui/sidebar";
import { APP_CONFIG } from "@/config/app-config";
import { useCurrentUser } from "@/hooks/use-current-user";
import { type NavGroup, type NavItem, sidebarItems } from "@/navigation/sidebar/sidebar-items";
import { usePreferencesStore } from "@/stores/preferences/preferences-provider";

import { NavMain } from "./nav-main";
import { NavUser } from "./nav-user";

/**
 * Obsidra-native sections, keyed by the stable item ids in sidebar-items.
 * Every existing route keeps its href; only grouping, order, and two labels
 * (Agent → Agents, Skill → Skills) change. Any item missing from this list
 * falls through to SYSTEM so a future route is never silently dropped.
 * Items marked hidden (the Assets Sources/Recon subroutes) stay searchable
 * but are not duplicated in the sidebar.
 */
const NAV_SECTIONS: readonly {
  id: string;
  label: string;
  icon: NavGroup["icon"];
  itemIds: readonly string[];
  renames?: Readonly<Record<string, string>>;
}[] = [
  {
    id: "operate",
    label: "Operate",
    icon: Crosshair,
    itemIds: ["dashboard", "chat", "tasks", "findings", "traffic"],
  },
  {
    id: "intel",
    label: "Assets",
    icon: Radar,
    itemIds: ["assets", "sync", "recon", "programs", "hunt-board"],
  },
  {
    id: "workspace",
    label: "Workspace",
    icon: FolderOpen,
    itemIds: ["workspace", "accounts", "tools", "skills", "mcp", "commands", "llm-records"],
    renames: { skills: "Skills" },
  },
  {
    id: "system",
    label: "System",
    icon: Cpu,
    itemIds: ["agents", "llm", "notify", "intercept", "asset-intercept", "approvals", "logs", "monitor", "settings"],
    renames: { agents: "Agents" },
  },
];

function buildNavGroups(): NavGroup[] {
  const byId = new Map<string, NavItem>();
  for (const group of sidebarItems) {
    for (const item of group.items) byId.set(item.id, item);
  }

  const placed = new Set<string>();
  const groups: NavGroup[] = NAV_SECTIONS.map((section) => {
    const items: NavItem[] = [];
    for (const id of section.itemIds) {
      const item = byId.get(id);
      if (!item) continue;
      placed.add(id);
      if (item.hidden) continue;
      const title = section.renames?.[id];
      items.push(title ? { ...item, title } : item);
    }
    return { id: section.id, label: section.label, icon: section.icon, items };
  });

  const unplaced = sidebarItems.flatMap((group) => group.items).filter((item) => !placed.has(item.id) && !item.hidden);
  if (unplaced.length > 0) {
    const system = groups[groups.length - 1];
    if (system) system.items.push(...unplaced);
  }

  return groups;
}

const NAV_GROUPS = buildNavGroups();

export function AppSidebar({ ...props }: React.ComponentProps<typeof Sidebar>) {
  const currentUser = useCurrentUser();
  const { sidebarVariant, sidebarCollapsible, isSynced } = usePreferencesStore(
    useShallow((s) => ({
      sidebarVariant: s.sidebarVariant,
      sidebarCollapsible: s.sidebarCollapsible,
      isSynced: s.isSynced,
    })),
  );

  const variant = isSynced ? sidebarVariant : props.variant;
  const collapsible = isSynced ? sidebarCollapsible : props.collapsible;

  return (
    <Sidebar {...props} variant={variant} collapsible={collapsible}>
      <SidebarHeader className="px-2 pt-2">
        <SidebarMenu>
          <SidebarMenuItem>
            <SidebarMenuButton asChild size="lg" className="h-auto py-1.5 hover:bg-transparent">
              <Link prefetch={false} href="/function/tasks" className="group/brand">
                <span className="relative flex size-9 shrink-0 items-center justify-center rounded-[10px] bg-[linear-gradient(145deg,#241536,#0a0618)] p-1 shadow-[0_0_16px_-4px_color-mix(in_oklab,var(--signal)_65%,transparent)] ring-1 ring-white/10 transition-[box-shadow,border-color] duration-300 group-hover/brand:shadow-[0_0_24px_-4px_color-mix(in_oklab,var(--signal-2)_70%,transparent)] group-hover/brand:ring-[var(--signal-line)]">
                  <ObsidraLogo size={29} interactive={false} />
                </span>
                <span className="grid min-w-0 flex-1 text-left leading-none group-data-[collapsible=icon]:hidden">
                  <span className="plasma-text truncate text-[16px] font-semibold tracking-[-0.02em]">
                    {APP_CONFIG.name}
                  </span>
                  <span className="mt-1.5 truncate font-mono text-[8px] uppercase tracking-[0.18em] text-muted-foreground">
                    Bug bounty hunter
                  </span>
                </span>
              </Link>
            </SidebarMenuButton>
          </SidebarMenuItem>
        </SidebarMenu>
      </SidebarHeader>
      <SidebarContent className="px-2">
        <NavMain items={NAV_GROUPS} />
      </SidebarContent>
      <SidebarFooter className="px-2 pb-2">
        <div className="signal-rule mb-2 opacity-60" aria-hidden="true" />
        <NavUser user={currentUser} />
      </SidebarFooter>
    </Sidebar>
  );
}
