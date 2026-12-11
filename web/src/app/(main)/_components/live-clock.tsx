"use client";

import * as React from "react";

/**
 * Local wall clock for the console header. It is the only text on screen that
 * changes every second, which is the point: operators can correlate an event
 * they just saw with the timestamp in the log stream.
 */
export function LiveClock() {
  const [now, setNow] = React.useState<Date | null>(null);

  React.useEffect(() => {
    setNow(new Date());
    // Intentional local tick: wall-clock display only, never fetches (FE-6 guard).
    const timer = window.setInterval(() => setNow(new Date()), 1000);
    return () => window.clearInterval(timer);
  }, []);

  const time = now
    ? now.toLocaleTimeString(undefined, { hour12: false, hour: "2-digit", minute: "2-digit", second: "2-digit" })
    : "--:--:--";

  return (
    <div className="hidden items-center gap-2 font-mono text-[10px] tabular-nums text-muted-foreground md:flex">
      <span className="live-eq" aria-hidden="true" title="Live polling">
        <span />
        <span />
        <span />
        <span />
      </span>
      <span className="sr-only">Local time</span>
      <span>{time}</span>
      <span className="text-[8px] uppercase tracking-[0.16em] text-muted-foreground">local</span>
    </div>
  );
}
