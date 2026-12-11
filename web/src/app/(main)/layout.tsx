"use client";

import type { ReactNode } from "react";
import * as React from "react";

import { AppSidebar } from "@/app/(main)/_components/sidebar/app-sidebar";
import { SpaceBackground } from "@/components/fx/space-background";
import { SidebarInset, SidebarProvider } from "@/components/ui/sidebar";
import { primeSseTicket } from "@/lib/api";
import { auth } from "@/lib/auth";
import { getClientCookie } from "@/lib/cookie.client";
import {
  SIDEBAR_COLLAPSIBLE_VALUES,
  SIDEBAR_VARIANT_VALUES,
  type SidebarCollapsible,
  type SidebarVariant,
} from "@/lib/preferences/layout";
import { PREFERENCE_DEFAULTS } from "@/lib/preferences/preferences-config";
import { cn } from "@/lib/utils";

import { MainContent } from "./_components/main-content";

// Reads a layout-critical preference from the browser cookie (falls back to the
// default during static-export prerender where document is unavailable). Kept
// fully client-side so the app can be statically exported — no Server Actions /
// next/headers.
function readPref<T extends string>(key: string, allowed: readonly T[], fallback: T): T {
  if (typeof document === "undefined") return fallback;
  const value = getClientCookie(key);
  return value && (allowed as readonly string[]).includes(value) ? (value as T) : fallback;
}

interface LayoutPrefs {
  defaultOpen: boolean;
  variant: SidebarVariant;
  collapsible: SidebarCollapsible;
}

export default function Layout({ children }: Readonly<{ children: ReactNode }>) {
  // Client-side auth gate — replaces the Next proxy/middleware that static export
  // disables. No token → bounce to /login; render nothing until confirmed so no
  // protected UI (or its API calls) flashes for a logged-out visitor.
  //
  // Layout prefs are read in this same effect, not during render (FE-11):
  // cookie reads during render disagree with the prerendered defaults and
  // SidebarProvider only honors defaultOpen at mount, so the first committed
  // render must already carry the real prefs. Render null until ready.
  const [prefs, setPrefs] = React.useState<LayoutPrefs | null>(null);
  React.useEffect(() => {
    let cancelled = false;
    const ready = () => {
      if (cancelled) return;
      primeSseTicket();
      setPrefs({
        defaultOpen: getClientCookie("sidebar_state") !== "false",
        variant: readPref<SidebarVariant>(
          "sidebar_variant",
          SIDEBAR_VARIANT_VALUES,
          PREFERENCE_DEFAULTS.sidebar_variant,
        ),
        collapsible: readPref<SidebarCollapsible>(
          "sidebar_collapsible",
          SIDEBAR_COLLAPSIBLE_VALUES,
          PREFERENCE_DEFAULTS.sidebar_collapsible,
        ),
      });
    };
    if (auth.getToken()) {
      ready();
    } else {
      // FE-1: no in-memory token after a reload — the HttpOnly session
      // cookie may still be valid. Probe it before bouncing to /login; a
      // failed probe means genuinely signed out.
      void auth.probeSession().then((ok) => {
        if (cancelled) return;
        if (ok) {
          ready();
        } else {
          auth.clearToken();
          window.location.href = "/login";
        }
      });
    }
    return () => {
      cancelled = true;
    };
  }, []);

  if (!prefs) return null;
  const { defaultOpen, variant, collapsible } = prefs;

  return (
    <SidebarProvider
      defaultOpen={defaultOpen}
      style={
        {
          "--sidebar-width": "calc(var(--spacing) * 68)",
        } as React.CSSProperties
      }
    >
      <SpaceBackground />
      <AppSidebar variant={variant} collapsible={collapsible} />
      <SidebarInset
        className={cn(
          "[html[data-content-layout=centered]_&>*]:mx-auto",
          "[html[data-content-layout=centered]_&>*]:w-full",
          "[html[data-content-layout=centered]_&>*]:max-w-screen-2xl",
          "peer-data-[variant=inset]:border",
          "[--dashboard-header-height:--spacing(12)]",
          "min-w-0 min-h-0 overflow-x-clip",
          // Let the orbital background show through; panels keep their surfaces.
          "bg-transparent",
        )}
      >
        <MainContent>{children}</MainContent>
      </SidebarInset>
    </SidebarProvider>
  );
}
