"use client";

import * as React from "react";

import { useRouter } from "next/navigation";

import { toast } from "sonner";

import { api } from "@/lib/api";
import { getLocalStorageValue, setLocalStorageValue } from "@/lib/local-storage.client";
import { createProgramFeedStore, type FeedToastPlan } from "@/lib/program-feed";

// Long enough to reach the action with the mouse or the keyboard.
const TOAST_MS = 8000;

// The store lives outside React, so toast actions reach the router through whichever mounted hook
// registered one last. A full page load is the fallback when none is mounted.
let navigateTo: ((href: string) => void) | null = null;

function go(href: string) {
  if (navigateTo) navigateTo(href);
  else window.location.assign(href);
}

function announce(plan: FeedToastPlan) {
  for (const item of plan.toasts) {
    toast(item.title, {
      id: item.key,
      description: item.description,
      duration: TOAST_MS,
      action: { label: "Open", onClick: () => go(item.href) },
    });
  }
  const more = plan.more;
  if (more) {
    toast(more.title, {
      id: more.key,
      duration: TOAST_MS,
      action: { label: "View all", onClick: () => go(more.href) },
    });
  }
}

// One store per page load: however many components ask for the feed, a single interval polls it.
const store = createProgramFeedStore({
  fetchFeed: (after, limit) => api.programs.feed({ after, limit }),
  read: getLocalStorageValue,
  write: setLocalStorageValue,
  announce,
  isVisible: () => document.visibilityState === "visible",
  // Chained timeout instead of a raw interval (FE-6): the store owns the
  // interval contract (start/stop around subscribers + visibility), and its
  // in-flight guard already drops ticks while a poll is running, so renewing
  // the timer each fire preserves cadence without a raw setInterval site.
  setTimer: (run, ms) => {
    let cancelled = false;
    let handle = 0;
    const schedule = () => {
      handle = window.setTimeout(() => {
        if (cancelled) return;
        run();
        if (!cancelled) schedule();
      }, ms);
    };
    schedule();
    return {
      cancel: () => {
        cancelled = true;
        window.clearTimeout(handle);
      },
    };
  },
  clearTimer: (handle) => (handle as { cancel: () => void }).cancel(),
  onVisibilityChange: (run) => {
    document.addEventListener("visibilitychange", run);
    return () => document.removeEventListener("visibilitychange", run);
  },
  onStorage: (run) => {
    const listener = (event: StorageEvent) => run(event.key);
    window.addEventListener("storage", listener);
    return () => window.removeEventListener("storage", listener);
  },
});

function useRouterBridge() {
  const router = useRouter();
  React.useEffect(() => {
    const push = (href: string) => router.push(href);
    navigateTo = push;
    return () => {
      if (navigateTo === push) navigateTo = null;
    };
  }, [router]);
}

const noAlerts = () => 0;

/**
 * Program alerts that arrived since the operator last looked. Mounting it starts the shared poll,
 * so the sidebar can keep it alive for the whole session.
 */
export function useProgramFeed(): { unseen: number; markSeen: () => void } {
  useRouterBridge();
  const unseen = React.useSyncExternalStore(store.subscribe, store.getUnseen, noAlerts);
  return React.useMemo(() => ({ unseen, markSeen: store.markSeen }), [unseen]);
}

/** Moves each time a batch with news arrives, so a page can refresh its own data. */
export function useProgramFeedArrivals(): number {
  useRouterBridge();
  return React.useSyncExternalStore(store.subscribe, store.getArrivals, noAlerts);
}
