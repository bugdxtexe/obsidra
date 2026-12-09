"use client";

import type * as React from "react";

import Link from "next/link";

import { CountUp } from "@/components/fx/count-up";
import { Card } from "@/components/ui/card";
import { cn } from "@/lib/utils";

type StatTone = "signal" | "ion" | "rose" | "amber" | "muted";

const toneIcon: Record<StatTone, string> = {
  signal:
    "bg-gradient-to-br from-violet-500/35 to-fuchsia-500/10 text-signal shadow-[0_0_14px_rgb(168_85_247/0.35)] ring-1 ring-inset ring-violet-400/25",
  ion: "bg-gradient-to-br from-cyan-400/30 to-cyan-500/10 text-ion shadow-[0_0_14px_rgb(34_211_238/0.3)] ring-1 ring-inset ring-cyan-300/25",
  rose: "bg-gradient-to-br from-rose-500/35 to-rose-500/10 text-rose-400 shadow-[0_0_14px_rgb(244_63_94/0.35)] ring-1 ring-inset ring-rose-400/25",
  amber:
    "bg-gradient-to-br from-amber-400/35 to-amber-500/10 text-amber-500 shadow-[0_0_14px_rgb(245_158_11/0.35)] ring-1 ring-inset ring-amber-300/30 dark:text-amber-300",
  muted: "bg-muted text-muted-foreground",
};

interface StatCardProps {
  label: string;
  value: number | null | undefined;
  icon: React.ComponentType<{ className?: string }>;
  hint?: React.ReactNode;
  href?: string;
  tone?: StatTone;
  format?: (value: number) => string;
  /** Renders the number in the plasma gradient. Use for one card per row. */
  emphasis?: boolean;
  children?: React.ReactNode;
  className?: string;
}

export function StatCard({
  label,
  value,
  icon: Icon,
  hint,
  href,
  tone = "signal",
  format,
  emphasis = false,
  children,
  className,
}: StatCardProps) {
  const handleSpotlight = (e: React.PointerEvent<HTMLDivElement>) => {
    const rect = e.currentTarget.getBoundingClientRect();
    e.currentTarget.style.setProperty("--mx", `${e.clientX - rect.left}px`);
    e.currentTarget.style.setProperty("--my", `${e.clientY - rect.top}px`);
  };

  const body = (
    <Card
      onPointerMove={handleSpotlight}
      className={cn(
        "card-lift spotlight-surface relative h-full gap-3 overflow-hidden p-4 ring-1 ring-border",
        href && "group-hover:ring-[var(--signal-line)]",
        className,
      )}
    >
      <div className="flex items-start justify-between gap-2">
        <span className="font-mono text-[9px] uppercase leading-tight tracking-[0.13em] text-muted-foreground">
          {label}
        </span>
        <span
          className={cn(
            "flex size-7 shrink-0 items-center justify-center rounded-lg transition-transform duration-300 ease-out group-hover/card:scale-110 group-hover/card:-rotate-6",
            toneIcon[tone],
          )}
        >
          <Icon className="size-3.5" />
        </span>
      </div>

      <div className="flex items-baseline gap-1.5 text-foreground">
        <CountUp
          value={value}
          format={format}
          className={cn(
            "text-[26px] font-semibold leading-none tracking-[-0.02em]",
            emphasis && "plasma-strong plasma-sweep",
          )}
        />
      </div>

      {hint && <div className="text-[10px] leading-snug text-muted-foreground">{hint}</div>}
      {children}
    </Card>
  );

  if (!href) return body;

  return (
    <Link
      href={href}
      prefetch={false}
      className="group block h-full rounded-xl focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring focus-visible:ring-offset-2 focus-visible:ring-offset-background"
    >
      {body}
    </Link>
  );
}
