"use client";

import { type ReactNode, useCallback, useEffect, useState } from "react";

import { AnimatedWords } from "@/components/fx/animated-words";
import { ObsidraLogo } from "@/components/fx/obsidra-logo";
import { APP_CONFIG } from "@/config/app-config";

const VERSION = APP_CONFIG.version;
const TAGLINE = "AUTONOMOUS BUG BOUNTY HUNTER";

function TypedTagline() {
  const [count, setCount] = useState(0);

  useEffect(() => {
    if (window.matchMedia("(prefers-reduced-motion: reduce)").matches) {
      setCount(TAGLINE.length);
      return;
    }
    let index = 0;
    // Intentional local animation tick: typewriter effect only, never fetches (FE-6 guard).
    const timer = window.setInterval(() => {
      index += 1;
      setCount(index);
      if (index >= TAGLINE.length) window.clearInterval(timer);
    }, 42);
    return () => window.clearInterval(timer);
  }, []);

  return (
    <p className="mt-4 font-mono text-[10px] uppercase leading-none tracking-[0.28em] text-white/60">
      <span className="sr-only">{TAGLINE}</span>
      <span aria-hidden="true">
        {TAGLINE.slice(0, count)}
        <span className="type-caret" />
      </span>
    </p>
  );
}

function BrandPanel() {
  return (
    <aside className="dark relative hidden min-h-dvh flex-col justify-between overflow-hidden border-r bg-background px-10 py-10 text-foreground lg:flex xl:px-14 xl:py-12">
      <div
        aria-hidden="true"
        className="pointer-events-none absolute inset-0"
        style={{
          background:
            "radial-gradient(70rem 34rem at 18% -12%, rgba(168, 85, 247, 0.28), transparent 62%), radial-gradient(48rem 28rem at 112% 112%, rgba(255, 77, 255, 0.16), transparent 60%), radial-gradient(40rem 22rem at 55% 118%, rgba(34, 211, 238, 0.14), transparent 65%)",
        }}
      />
      <div className="aurora-blob aurora-blob-a" aria-hidden="true" />
      <div className="aurora-blob aurora-blob-b" aria-hidden="true" />
      <div className="aurora-blob aurora-blob-c" aria-hidden="true" />
      <div className="synth-grid synth-grid-move absolute inset-x-0 bottom-0 h-[46%]" aria-hidden="true" />
      <div className="hero-scan" aria-hidden="true" />

      <div className="relative">
        <span className="eyebrow">Operator sign-in</span>
      </div>

      <div className="relative flex flex-col items-center text-center">
        <RadarDial />
        <AnimatedWords
          text="Obsidra"
          gradient
          className="block mt-8 text-[42px] font-semibold leading-none tracking-[-0.045em] xl:text-[52px]"
        />
        <TypedTagline />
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

function RadarDial() {
  const size = "clamp(240px, 34vh, 360px)";
  const [pulseKey, setPulseKey] = useState(0);
  const [azimuth, setAzimuth] = useState<number | null>(null);

  const handlePointerMove = useCallback((e: React.PointerEvent<HTMLDivElement>) => {
    const rect = e.currentTarget.getBoundingClientRect();
    const dx = e.clientX - (rect.left + rect.width / 2);
    const dy = e.clientY - (rect.top + rect.height / 2);
    const deg = (Math.round((Math.atan2(dy, dx) * 180) / Math.PI) + 450) % 360;
    setAzimuth(deg);
  }, []);

  return (
    <div
      onPointerMove={handlePointerMove}
      onPointerLeave={() => setAzimuth(null)}
      onClick={() => setPulseKey((n) => n + 1)}
      className="group/dial relative flex cursor-pointer items-center justify-center"
      style={{ width: size, height: size }}
      title="Interactive Obsidra emblem — move pointer to tilt, click to ping"
    >
      <div className="absolute inset-x-[-18%] top-1/2 h-px -translate-y-1/2 bg-gradient-to-r from-transparent via-white/10 to-transparent" />
      <div className="absolute inset-y-[-10%] left-1/2 w-px -translate-x-1/2 bg-gradient-to-b from-transparent via-white/10 to-transparent" />

      <div
        className="obsidra-radar-sweep absolute inset-0 rounded-full opacity-80 transition-opacity duration-300 group-hover/dial:opacity-100"
        style={{
          background:
            "conic-gradient(from 0deg, transparent 0deg 288deg, rgba(155, 92, 255, 0.08) 300deg, rgba(155, 92, 255, 0.3) 342deg, rgba(244, 91, 224, 0.48) 356deg, rgba(244, 91, 224, 0.62) 360deg)",
          WebkitMaskImage: "radial-gradient(circle at center, transparent 0 26%, black 62%)",
          maskImage: "radial-gradient(circle at center, transparent 0 26%, black 62%)",
        }}
      />

      {/* Pointer azimuth tracking needle */}
      {azimuth !== null && (
        <div
          aria-hidden="true"
          className="pointer-events-none absolute inset-0 rounded-full transition-transform duration-75"
          style={{ transform: `rotate(${azimuth}deg)` }}
        >
          <div className="mx-auto h-1/2 w-px bg-gradient-to-t from-transparent via-cyan-300/60 to-cyan-300" />
        </div>
      )}

      {pulseKey > 0 && (
        <div
          key={`dial-sonar-${pulseKey}`}
          aria-hidden="true"
          className="obsidra-sonar-ring pointer-events-none absolute inset-[14%] rounded-full border border-fuchsia-400/65"
        />
      )}

      <div className="absolute inset-0 rounded-full border border-white/[0.08]" />
      <div className="absolute inset-[13%] rounded-full border border-dashed border-white/[0.11]" />
      <div className="absolute inset-[27%] rounded-full border border-white/[0.16]" />

      <div className="relative z-10 flex items-center justify-center">
        <ObsidraLogo size="lg" interactive={false} tilt live pulseKey={pulseKey} />
      </div>

      {azimuth !== null && (
        <span
          aria-hidden="true"
          className="pointer-events-none absolute -bottom-5 font-mono text-[9px] tabular-nums uppercase tracking-[0.2em] text-cyan-300/80"
        >
          AZ {String(azimuth).padStart(3, "0")}° · LOCK
        </span>
      )}
    </div>
  );
}

function MobileBrandHeader() {
  return (
    <header className="flex items-center justify-between gap-4 border-b px-5 py-4 sm:px-8 lg:hidden">
      <div className="flex min-w-0 items-center gap-3">
        <span className="flex size-9 shrink-0 items-center justify-center rounded-[10px] bg-[linear-gradient(145deg,#1b1826,#08080b)] p-1 ring-1 ring-white/10">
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
      <div className="flex min-h-dvh flex-col">
        <MobileBrandHeader />
        <main className="flex flex-1 items-start justify-center px-5 pb-12 pt-10 sm:items-center sm:px-8 lg:px-10 lg:py-16">
          <div className="w-full max-w-[400px]">{children}</div>
        </main>
      </div>
    </div>
  );
}
