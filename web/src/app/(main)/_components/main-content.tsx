"use client";

import { type ReactNode, useEffect, useState } from "react";

import { usePathname } from "next/navigation";

import { NavAnimatedIcon } from "@/components/fx/animated-icons";
import { LiveFleetIndicator } from "@/components/fx/live-fleet-indicator";
import { MotionToggle } from "@/components/fx/motion-toggle";
import { SpaceBgToggle } from "@/components/fx/space-bg-toggle";
import { Separator } from "@/components/ui/separator";
import { SidebarTrigger } from "@/components/ui/sidebar";
import { useCurrentUser } from "@/hooks/use-current-user";
import { api } from "@/lib/api";
import { cn } from "@/lib/utils";
import { sidebarItems } from "@/navigation/sidebar/sidebar-items";

import { LiveClock } from "./live-clock";
import { AccountSwitcher } from "./sidebar/account-switcher";
import { LayoutControls } from "./sidebar/layout-controls";
import { SearchDialog } from "./sidebar/search-dialog";
import { ThemeSwitcher } from "./sidebar/theme-switcher";

// The task detail page keeps its own header/tabs and padding, so we skip the global header here.
function isFullBleed(pathname: string) {
  const p = (() => {
    try {
      return decodeURIComponent(pathname);
    } catch {
      return pathname;
    }
  })();
  // Static export enables trailingSlash, so the list page pathname is "/function/tasks/".
  // Strip the trailing slash before the prefix check, or the list page looks like a
  // detail page and loses the global header.
  const normalized = p.replace(/\/+$/, "");
  return normalized.startsWith("/function/tasks/");
}

function currentPage(pathname: string): { id?: string; group?: string; title?: string } {
  const path = pathname.replace(/\/+$/, "") || "/";

  // Detail routes are not sidebar items, but they still need an honest
  // breadcrumb instead of falling back to "Console / Console".
  if (path.startsWith("/function/findings/detail")) {
    return { id: "findings", group: "Hunt", title: "Finding" };
  }
  if (path.startsWith("/function/tasks/detail")) {
    return { id: "tasks", group: "Hunt", title: "Task" };
  }
  if (path.startsWith("/function/programs/detail")) {
    return { id: "programs", group: "Assets", title: "Program" };
  }

  for (const group of sidebarItems) {
    for (const item of group.items) {
      if (item.url === path) return { id: item.id, group: group.label, title: item.title };
    }
  }
  return {};
}

export function MainContent({ children }: { children: ReactNode }) {
  const currentUser = useCurrentUser();
  const pathname = usePathname();
  const [version, setVersion] = useState("");
  const page = currentPage(pathname);

  useEffect(() => {
    api
      .health()
      .then((h) => setVersion((h.version ?? "").replace(/^v(?=\d)/, "")))
      .catch(() => setVersion(""));
  }, []);

  if (isFullBleed(pathname)) {
    return <>{children}</>;
  }

  return (
    <>
      <a
        href="#main-content"
        className="sr-only z-50 rounded-md bg-primary px-3 py-2 text-sm font-medium text-primary-foreground focus:not-sr-only focus:fixed focus:left-4 focus:top-4"
      >
        Skip to content
      </a>
      <header
        className={cn(
          "relative flex h-12 shrink-0 items-center gap-2 border-b bg-background/75 backdrop-blur-xl transition-[width,height] ease-linear group-has-data-[collapsible=icon]/sidebar-wrapper:h-12",
          "[html[data-navbar-style=sticky]_&]:sticky [html[data-navbar-style=sticky]_&]:top-0 [html[data-navbar-style=sticky]_&]:z-50 [html[data-navbar-style=sticky]_&]:overflow-hidden [html[data-navbar-style=sticky]_&]:rounded-t-[inherit]",
          "header-beam",
        )}
      >
        <div className="flex w-full items-center justify-between gap-3 px-3 lg:px-5">
          <div className="flex min-w-0 items-center gap-1.5 lg:gap-2">
            <SidebarTrigger className="-ml-1" />
            <Separator
              orientation="vertical"
              className="mx-1 data-[orientation=vertical]:h-4 data-[orientation=vertical]:self-center"
            />
            <div className="group hidden min-w-0 items-center gap-2 xl:flex">
              <span className="font-mono text-[9px] uppercase tracking-[0.16em] text-muted-foreground">
                {page.group ?? "Console"}
              </span>
              <span className="text-muted-foreground">/</span>
              {page.id && <NavAnimatedIcon id={page.id} active className="size-3.5 text-signal" />}
              <span className="truncate font-mono text-[10px] uppercase tracking-[0.1em] text-foreground/85">
                {page.title ?? "Console"}
              </span>
            </div>
            <div className="ml-1 min-w-0">
              <SearchDialog />
            </div>
          </div>
          <div className="flex shrink-0 items-center gap-2.5">
            <LiveFleetIndicator />
            <LiveClock />
            {version && (
              <span className="hidden font-mono text-[10px] tabular-nums text-muted-foreground lg:inline">
                build {version}
              </span>
            )}
            <MotionToggle />
            <SpaceBgToggle />
            <LayoutControls />
            <ThemeSwitcher />
            <AccountSwitcher users={[currentUser]} />
          </div>
        </div>
      </header>
      <div
        id="main-content"
        className="app-canvas min-h-0 min-w-0 flex-1 overflow-x-clip overflow-y-auto p-4 has-data-[content-padding=false]:p-0 md:p-6 md:has-data-[content-padding=false]:p-0"
      >
        <div
          key={pathname.replace(/\/+$/, "") || "/"}
          className="page-enter flex min-h-0 flex-1 flex-col"
        >
          {children}
        </div>
      </div>
    </>
  );
}
