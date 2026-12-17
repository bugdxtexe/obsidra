"use client";

import type { ReactNode } from "react";

import { CheckIcon } from "lucide-react";

import { AnimatedWords } from "@/components/fx/animated-words";
import { ObsidraLogo } from "@/components/fx/obsidra-logo";
import { APP_CONFIG } from "@/config/app-config";

const VERSION = APP_CONFIG.version;

// One-line product tagline from README.md ("Autonomous black-box bug bounty
// hunting platform"), plus capability ticks grounded in the same source:
// planner + parallel workers, evidence-bound triage (docs), and the 410
// auto-routed skills the README counts (418 SKILL.md dirs ship on disk).
const CAPABILITIES = [
  "Autonomous planner + parallel workers",
  "Evidence-bound triage",
  "410 auto-routed skills",
] as const;

function BrandPanel() {
  return (
    <aside className="dark relative hidden min-h-dvh flex-col justify-between overflow-hidden border-r bg-background px-10 py-10 text-foreground lg:flex xl:px-14 xl:py-12">
      <div
        aria-hidden="true"
        className="pointer-events-none absolute inset-0"
        style={{
          background:
            "radial-gradient(52rem 30rem at 12% -10%, color-mix(in oklab, var(--signal) 30%, transparent), transparent 62%), radial-gradient(38rem 26rem at 108% 108%, color-mix(in oklab, var(--signal-2) 20%, transparent), transparent 60%), radial-gradient(30rem 20rem at 80% 118%, color-mix(in oklab, var(--ion) 14%, transparent), transparent 65%), linear-gradient(180deg, color-mix(in oklab, var(--background) 92%, var(--signal) 8%), var(--background))",
        }}
      />

      <div className="relative">
        <span className="eyebrow">Operator sign-in</span>
      </div>

      <div className="relative flex flex-col items-center text-center">
        <div className="flex items-center justify-center rounded-full border border-white/10 bg-white/[0.03] p-8 shadow-[0_0_60px_-12px_var(--signal)]">
          <ObsidraLogo size="lg" interactive={false} live />
        </div>
        <AnimatedWords
          text="Obsidra"
          gradient
          className="block mt-8 text-[42px] font-semibold leading-none tracking-[-0.045em] xl:text-[52px]"
        />
        <p className="mt-4 max-w-xs text-sm leading-relaxed text-white/65">
          Autonomous black-box bug bounty hunting platform.
        </p>
        <ul className="mt-8 space-y-2.5 text-left">
          {CAPABILITIES.map((capability) => (
            <li key={capability} className="flex items-center gap-2.5 text-[13px] text-white/75">
              <span
                aria-hidden="true"
                className="flex size-5 shrink-0 items-center justify-center rounded-md bg-[var(--signal-soft)] text-[var(--signal-2)] ring-1 ring-[var(--signal-line)]"
              >
                <CheckIcon className="size-3" />
              </span>
              {capability}
            </li>
          ))}
        </ul>
      </div>

      <div className="relative">
        <div className="signal-rule mb-4" />
        <p className="font-mono text-[10px] uppercase leading-none tracking-[0.18em] text-white/55">
          v{VERSION} <span className="px-1 text-white/30">·</span> AGPL-3.0
        </p>
      </div>
    </aside>
  );
}

function MobileBrandHeader() {
  return (
    <header className="flex items-center justify-between gap-4 border-b px-5 py-4 sm:px-8 lg:hidden">
      <div className="flex min-w-0 items-center gap-3">
        <span className="flex size-9 shrink-0 items-center justify-center rounded-[10px] bg-[var(--signal-soft)] p-1 ring-1 ring-[var(--signal-line)]">
          <ObsidraLogo size={28} interactive />
        </span>
        <div className="min-w-0">
          <p className="text-[15px] font-semibold leading-none tracking-[-0.02em] text-foreground">Obsidra</p>
          <p className="mt-1 hidden truncate font-mono text-[9px] uppercase leading-none tracking-[0.18em] text-muted-foreground min-[360px]:block">
            Autonomous bug bounty hunter
          </p>
        </div>
      </div>
      <span className="shrink-0 font-mono text-[10px] tabular-nums tracking-[0.08em] text-muted-foreground">
        v{VERSION}
      </span>
    </header>
  );
}

/**
 * Split auth frame: a fixed obsidian brand panel on the left, a theme-aware
 * form column on the right. Below lg the panel drops and a compact brand
 * header sits above the form.
 */
export function AuthShell({ children }: { readonly children: ReactNode }) {
  return (
    <div className="min-h-dvh bg-background lg:grid lg:grid-cols-[minmax(0,42%)_minmax(0,1fr)]">
      <BrandPanel />
      <div className="app-canvas flex min-h-dvh flex-col">
        <MobileBrandHeader />
        <main className="flex flex-1 items-start justify-center px-5 pb-12 pt-10 sm:items-center sm:px-8 lg:px-10 lg:py-16">
          <div className="w-full max-w-[400px]">{children}</div>
        </main>
      </div>
    </div>
  );
}
