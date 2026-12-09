"use client";

import Link from "next/link";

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
import { sidebarItems } from "@/navigation/sidebar/sidebar-items";
import { usePreferencesStore } from "@/stores/preferences/preferences-provider";

import { NavMain } from "./nav-main";
import { NavUser } from "./nav-user";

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
                <span className="relative flex size-9 shrink-0 items-center justify-center rounded-[10px] bg-[linear-gradient(145deg,#241536,#0a0618)] p-1 shadow-[0_0_16px_-4px_rgb(168_85_247/0.65)] ring-1 ring-white/10 transition-[box-shadow,border-color] duration-300 group-hover/brand:shadow-[0_0_24px_-4px_rgb(255_77_255/0.7)] group-hover/brand:ring-[var(--signal-line)]">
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
        <NavMain items={sidebarItems} />
      </SidebarContent>
      <SidebarFooter className="px-2 pb-2">
        <div className="signal-rule mb-2 opacity-60" aria-hidden="true" />
        <NavUser user={currentUser} />
      </SidebarFooter>
    </Sidebar>
  );
}
