"use client";

import * as React from "react";

import { usePolling } from "@/hooks/use-polling";
import { api } from "@/lib/api";

const POLL_MS = 5000;

/**
 * Pending intercept approvals, polled the way the sidebar row has always polled
 * them. The count lives at the nav root because two surfaces need it: the
 * Approvals row and the Admin group header while that group is closed.
 */
export function usePendingApprovals(): number {
  const [count, setCount] = React.useState(0);

  usePolling(
    async (signal) => {
      try {
        const list = await api.interceptPending();
        if (!signal.aborted) setCount(list.length);
      } catch {
        // Keep the last known count; the next tick retries.
      }
    },
    { intervalMs: POLL_MS },
  );

  return count;
}
