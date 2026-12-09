"use client";

import * as React from "react";

import { usePathname } from "next/navigation";

import { NavAnimatedIcon } from "@/components/fx/animated-icons";
import { AnimatedWords } from "@/components/fx/animated-words";
import { cn } from "@/lib/utils";
import { sidebarItems } from "@/navigation/sidebar/sidebar-items";

interface PageHeaderMeta {
  label: string;
  value: React.ReactNode;
}

interface PageHeaderProps {
  /** Lead words rendered in the plasma gradient. */
  title: string;
  /** Optional remainder of the title, rendered in chrome. */
  accent?: string;
  eyebrow?: React.ReactNode;
  description?: React.ReactNode;
  actions?: React.ReactNode;
  meta?: PageHeaderMeta[];
  status?: React.ReactNode;
  /** Explicit animated icon id (auto-inferred from route when omitted). */
  iconId?: string;
  className?: string;
  /** Hero for primary screens, compact for utility pages. */
  size?: "hero" | "compact";
}

function inferIconId(pathname: string, title: string): string | null {
  const path = pathname.replace(/\/+$/, "") || "/";
  for (const group of sidebarItems) {
    for (const item of group.items) {
      if (path === item.url || path.startsWith(`${item.url}/`)) return item.id;
    }
  }
  const low = title.toLowerCase();
  if (low.includes("task")) return "tasks";
  if (low.includes("finding")) return "findings";
  if (low.includes("traffic")) return "traffic";
  if (low.includes("asset")) return "assets";
  if (low.includes("program")) return "programs";
  if (low.includes("hunt")) return "hunt-board";
  if (low.includes("agent")) return "agents";
  if (low.includes("llm")) return "llm";
  if (low.includes("mcp")) return "mcp";
  if (low.includes("skill")) return "skills";
  if (low.includes("tool")) return "tools";
  if (low.includes("intercept") || low.includes("approval")) return "intercept";
  if (low.includes("notif")) return "notify";
  if (low.includes("setting")) return "settings";
  if (low.includes("log") || low.includes("command")) return "commands";
  return null;
}

/**
 * The one place a page introduces itself. The gradient title and interactive
 * domain emblem establish the identity moment; everything below stays calm so
 * the accent keeps its meaning.
 */
export function PageHeader({
  title,
  accent,
  eyebrow,
  description,
  actions,
  meta,
  status,
  iconId,
  className,
  size = "hero",
}: PageHeaderProps) {
  const pathname = usePathname();
  const resolvedIcon = iconId ?? inferIconId(pathname, title);

  const handleSpotlight = React.useCallback((e: React.PointerEvent<HTMLElement>) => {
    const rect = e.currentTarget.getBoundingClientRect();
    e.currentTarget.style.setProperty("--mx", `${e.clientX - rect.left}px`);
    e.currentTarget.style.setProperty("--my", `${e.clientY - rect.top}px`);
  }, []);

  if (size === "compact") {
    return (
      <header className={cn("group flex flex-wrap items-end justify-between gap-4", className)}>
        <div className="flex min-w-0 items-start gap-3">
          {resolvedIcon && (
            <span className="mt-1 hidden size-9 shrink-0 items-center justify-center rounded-xl border border-border/80 bg-[linear-gradient(145deg,color-mix(in_oklab,var(--card)_78%,var(--signal)_22%),var(--card))] text-signal shadow-[0_0_16px_-4px_rgb(168_85_247/0.6)] transition-all duration-300 group-hover:border-[var(--signal-line)] group-hover:shadow-[0_0_22px_-4px_rgb(168_85_247/0.8)] sm:flex">
              <NavAnimatedIcon id={resolvedIcon} active className="size-[18px]" />
            </span>
          )}
          <div className="min-w-0">
            {eyebrow && <div className="eyebrow">{eyebrow}</div>}
            <h1 className="mt-2 text-[24px] font-semibold leading-none tracking-[-0.025em]">
              <AnimatedWords text={title} gradient />
              {accent && (
                <span className="text-foreground">
                  {" "}
                  <AnimatedWords text={accent} delay={title.split(" ").length * 75} />
                </span>
              )}
            </h1>
            {description && (
              <p className="mt-2 max-w-2xl text-[12px] leading-relaxed text-muted-foreground">{description}</p>
            )}
            {status && <div className="mt-3 flex flex-wrap items-center gap-2">{status}</div>}
            {meta && meta.length > 0 && (
              <div className="mt-3 flex flex-wrap items-center gap-x-5 gap-y-1.5">
                {meta.map((item) => (
                  <div key={item.label} className="flex items-baseline gap-1.5">
                    <span className="font-mono text-[9px] uppercase tracking-[0.12em] text-muted-foreground">
                      {item.label}
                    </span>
                    <span className="font-mono text-[10px] tabular-nums text-foreground/85">{item.value}</span>
                  </div>
                ))}
              </div>
            )}
          </div>
        </div>
        {actions && <div className="flex shrink-0 flex-wrap items-center gap-2">{actions}</div>}
      </header>
    );
  }

  return (
    <header
      onPointerMove={handleSpotlight}
      className={cn(
        "group hero-atmosphere hero-shear spotlight-surface rounded-2xl border px-4 py-4 shadow-[0_0_44px_-18px_rgb(168_85_247/0.55)] sm:px-5 sm:py-5 md:px-7 md:py-6",
        className,
      )}
    >
      <div className="hero-scan" aria-hidden="true" />
      <div className="relative flex flex-wrap items-start justify-between gap-5">
        <div className="flex min-w-0 items-start gap-3.5">
          {resolvedIcon && (
            <span className="mt-1 hidden size-11 shrink-0 items-center justify-center rounded-xl border border-border/80 bg-[linear-gradient(145deg,color-mix(in_oklab,var(--card)_72%,var(--signal)_28%),var(--card))] text-signal shadow-[0_0_22px_-4px_rgb(168_85_247/0.65)] transition-all duration-300 group-hover:border-[var(--signal-line)] group-hover:shadow-[0_0_30px_-4px_rgb(255_77_255/0.6)] sm:flex">
              <NavAnimatedIcon id={resolvedIcon} active className="size-5" />
            </span>
          )}
          <div className="min-w-0">
            {eyebrow && <div className="eyebrow">{eyebrow}</div>}
            <h1 className="mt-3 text-[22px] font-semibold leading-[1.05] tracking-[-0.025em] sm:text-[26px] md:text-[32px]">
              <AnimatedWords text={title} gradient />
              {accent && (
                <span className="text-foreground">
                  {" "}
                  <AnimatedWords text={accent} delay={title.split(" ").length * 75} />
                </span>
              )}
            </h1>
            {description && (
              <p className="mt-2.5 max-w-2xl text-[13px] leading-relaxed text-muted-foreground">{description}</p>
            )}
            {status && <div className="mt-4 flex flex-wrap items-center gap-2">{status}</div>}
          </div>
        </div>
        {actions && <div className="flex shrink-0 flex-wrap items-center gap-2">{actions}</div>}
      </div>

      {meta && meta.length > 0 && (
        <div className="relative mt-5 flex flex-wrap items-center gap-x-6 gap-y-2 border-t pt-4">
          {meta.map((item) => (
            <div key={item.label} className="flex items-baseline gap-2">
              <span className="font-mono text-[9px] uppercase tracking-[0.14em] text-muted-foreground">
                {item.label}
              </span>
              <span className="font-mono text-xs tabular-nums text-foreground">{item.value}</span>
            </div>
          ))}
        </div>
      )}
    </header>
  );
}
