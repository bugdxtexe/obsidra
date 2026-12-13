"use client";

import { Monitor, Moon, Sun } from "lucide-react";

import { Button } from "@/components/ui/button";
import { persistPreference } from "@/lib/preferences/preferences-storage";
import { usePreferencesStore } from "@/stores/preferences/preferences-provider";

const THEME_CYCLE = ["light", "dark", "system"] as const;

export function ThemeSwitcher() {
  const themeMode = usePreferencesStore((s) => s.themeMode);
  const setThemeMode = usePreferencesStore((s) => s.setThemeMode);

  const cycleTheme = () => {
    const currentIndex = THEME_CYCLE.indexOf(themeMode);
    const nextTheme = THEME_CYCLE[(currentIndex + 1) % THEME_CYCLE.length];

    setThemeMode(nextTheme);
    void persistPreference("theme_mode", nextTheme);
  };

  const nextTheme = THEME_CYCLE[(THEME_CYCLE.indexOf(themeMode) + 1) % THEME_CYCLE.length];

  return (
    <Button
      size="icon"
      variant="outline"
      className="bg-background/40 transition-colors hover:border-[var(--signal-line)] hover:bg-[var(--signal-soft)] hover:text-[var(--signal)]"
      onClick={cycleTheme}
      aria-label={`Theme: ${themeMode}. Switch to ${nextTheme}`}
    >
      {/* The icon names the current mode; clicking advances light, dark, system. */}
      <Monitor className="hidden size-4 [html[data-theme-mode=system]_&]:block" aria-hidden="true" />
      <Moon className="hidden size-4 [html[data-theme-mode=dark]_&]:block" aria-hidden="true" />
      <Sun className="hidden size-4 [html[data-theme-mode=light]_&]:block" aria-hidden="true" />
    </Button>
  );
}
