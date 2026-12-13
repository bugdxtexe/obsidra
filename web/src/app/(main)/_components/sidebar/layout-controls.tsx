"use client";

import type { ReactNode } from "react";

import { Check, Monitor, Moon, RotateCcw, Settings, Sun } from "lucide-react";

import { Button } from "@/components/ui/button";
import { Label } from "@/components/ui/label";
import { Popover, PopoverContent, PopoverTrigger } from "@/components/ui/popover";
import { Select, SelectContent, SelectGroup, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { ToggleGroup, ToggleGroupItem } from "@/components/ui/toggle-group";
import { type FontKey, fontOptions } from "@/lib/fonts/registry";
import type { ContentLayout, NavbarStyle, SidebarCollapsible, SidebarVariant } from "@/lib/preferences/layout";
import {
  applyContentLayout,
  applyFont,
  applyNavbarStyle,
  applySidebarCollapsible,
  applySidebarVariant,
} from "@/lib/preferences/layout-utils";
import { PREFERENCE_DEFAULTS } from "@/lib/preferences/preferences-config";
import { persistPreference } from "@/lib/preferences/preferences-storage";
import { THEME_PRESET_OPTIONS, type ThemeMode, type ThemePreset } from "@/lib/preferences/theme";
import { applyThemePreset } from "@/lib/preferences/theme-utils";
import { cn } from "@/lib/utils";
import { usePreferencesStore } from "@/stores/preferences/preferences-provider";

/** Every toggle group stretches to the popover width with equal-width segments. */
const SEGMENTED_GROUP_CLASS =
  "w-full [&_[data-slot=toggle-group-item]]:flex-1 [&_[data-slot=toggle-group-item]]:text-xs [&_[data-slot=toggle-group-item]]:gap-1.5";

/** Group heading: signal accent bar, small-caps label, fading rule (matches the sidebar sections). */
function ControlSection({ title, children }: { title: string; children: ReactNode }) {
  return (
    <section className="space-y-3 px-4 py-3.5">
      <div className="flex items-center gap-2">
        <span aria-hidden="true" className="h-3 w-[3px] shrink-0 rounded-full bg-[var(--signal)]" />
        <h5 className="font-mono text-[9px] font-medium uppercase tracking-[0.16em] text-muted-foreground">{title}</h5>
        <span
          aria-hidden="true"
          className="h-px min-w-3 flex-1 bg-[linear-gradient(90deg,var(--signal-line),transparent)]"
        />
      </div>
      {children}
    </section>
  );
}

function ControlField({ label, children }: { label: string; children: ReactNode }) {
  return (
    <div className="space-y-1.5">
      <Label className="font-medium text-xs">{label}</Label>
      {children}
    </div>
  );
}

export function LayoutControls() {
  const themeMode = usePreferencesStore((s) => s.themeMode);
  const resolvedThemeMode = usePreferencesStore((s) => s.resolvedThemeMode);
  const setThemeMode = usePreferencesStore((s) => s.setThemeMode);
  const themePreset = usePreferencesStore((s) => s.themePreset);
  const setThemePreset = usePreferencesStore((s) => s.setThemePreset);
  const contentLayout = usePreferencesStore((s) => s.contentLayout);
  const setContentLayout = usePreferencesStore((s) => s.setContentLayout);
  const navbarStyle = usePreferencesStore((s) => s.navbarStyle);
  const setNavbarStyle = usePreferencesStore((s) => s.setNavbarStyle);
  const variant = usePreferencesStore((s) => s.sidebarVariant);
  const setSidebarVariant = usePreferencesStore((s) => s.setSidebarVariant);
  const collapsible = usePreferencesStore((s) => s.sidebarCollapsible);
  const setSidebarCollapsible = usePreferencesStore((s) => s.setSidebarCollapsible);
  const font = usePreferencesStore((s) => s.font);
  const setFont = usePreferencesStore((s) => s.setFont);

  const onThemePresetChange = (preset: ThemePreset) => {
    applyThemePreset(preset);
    setThemePreset(preset);
    void persistPreference("theme_preset", preset);
  };

  const onThemeModeChange = (mode: ThemeMode | "") => {
    if (!mode) return;
    setThemeMode(mode);
    void persistPreference("theme_mode", mode);
  };

  const onContentLayoutChange = (layout: ContentLayout | "") => {
    if (!layout) return;
    applyContentLayout(layout);
    setContentLayout(layout);
    void persistPreference("content_layout", layout);
  };

  const onNavbarStyleChange = (style: NavbarStyle | "") => {
    if (!style) return;
    applyNavbarStyle(style);
    setNavbarStyle(style);
    void persistPreference("navbar_style", style);
  };

  const onSidebarStyleChange = (value: SidebarVariant | "") => {
    if (!value) return;
    setSidebarVariant(value);
    applySidebarVariant(value);
    void persistPreference("sidebar_variant", value);
  };

  const onSidebarCollapseModeChange = (value: SidebarCollapsible | "") => {
    if (!value) return;
    setSidebarCollapsible(value);
    applySidebarCollapsible(value);
    void persistPreference("sidebar_collapsible", value);
  };

  const onFontChange = (value: FontKey | "") => {
    if (!value) return;
    applyFont(value);
    setFont(value);
    void persistPreference("font", value);
  };

  const handleRestore = () => {
    onThemePresetChange(PREFERENCE_DEFAULTS.theme_preset);
    onThemeModeChange(PREFERENCE_DEFAULTS.theme_mode);
    onContentLayoutChange(PREFERENCE_DEFAULTS.content_layout);
    onNavbarStyleChange(PREFERENCE_DEFAULTS.navbar_style);
    onSidebarStyleChange(PREFERENCE_DEFAULTS.sidebar_variant);
    onSidebarCollapseModeChange(PREFERENCE_DEFAULTS.sidebar_collapsible);
    onFontChange(PREFERENCE_DEFAULTS.font);
  };

  return (
    <Popover>
      <PopoverTrigger asChild>
        <Button
          size="icon"
          variant="outline"
          aria-label="Layout and appearance"
          className="bg-background/40 transition-colors hover:border-[var(--signal-line)] hover:bg-[var(--signal-soft)] hover:text-[var(--signal)]"
        >
          <Settings aria-hidden="true" />
        </Button>
      </PopoverTrigger>
      <PopoverContent align="end" className="w-[340px] gap-0 overflow-hidden p-0">
        <div className="flex items-start gap-3 px-4 pt-4 pb-3.5">
          <span aria-hidden="true" className="mt-0.5 h-8 w-[3px] shrink-0 rounded-full bg-[var(--signal)]" />
          <div className="min-w-0 space-y-1">
            <h4 className="text-sm leading-none font-medium">Console appearance</h4>
            <p className="text-xs text-muted-foreground">
              Preset, mode, type, and shell layout. Changes save instantly.
            </p>
          </div>
        </div>

        <div className="divide-y divide-border/60 border-y border-border/60">
          <ControlSection title="Appearance">
            <ControlField label="Theme Preset">
              <fieldset className="grid grid-cols-2 gap-2" aria-label="Theme preset">
                {THEME_PRESET_OPTIONS.map((preset) => {
                  const selected = themePreset === preset.value;
                  return (
                    <button
                      key={preset.value}
                      type="button"
                      aria-pressed={selected}
                      onClick={() => onThemePresetChange(preset.value)}
                      className={cn(
                        "flex min-w-0 items-center gap-2 rounded-lg border px-2.5 py-2 text-left text-xs transition-colors duration-150 motion-reduce:transition-none",
                        "focus-visible:ring-2 focus-visible:ring-[var(--signal)] focus-visible:outline-none",
                        selected
                          ? "border-[var(--signal-line)] bg-[var(--signal-soft)] font-medium text-foreground ring-1 ring-[var(--signal)]"
                          : "border-border/70 text-muted-foreground hover:border-[var(--signal-line)] hover:bg-[var(--signal-soft)]/60 hover:text-foreground",
                      )}
                    >
                      <span
                        aria-hidden="true"
                        className="size-3 shrink-0 rounded-full ring-1 ring-black/10 dark:ring-white/15"
                        style={{
                          backgroundColor:
                            (resolvedThemeMode ?? "light") === "dark" ? preset.primary.dark : preset.primary.light,
                        }}
                      />
                      <span className="min-w-0 flex-1 truncate">{preset.label}</span>
                      {selected && <Check aria-hidden="true" className="size-3.5 shrink-0 text-[var(--signal)]" />}
                    </button>
                  );
                })}
              </fieldset>
            </ControlField>

            <ControlField label="Theme Mode">
              <ToggleGroup
                size="sm"
                spacing={0}
                variant="outline"
                type="single"
                value={themeMode}
                onValueChange={onThemeModeChange}
                className={SEGMENTED_GROUP_CLASS}
                aria-label="Theme mode"
              >
                <ToggleGroupItem value="light" aria-label="Toggle light">
                  <Sun aria-hidden="true" className="size-3.5" />
                  Light
                </ToggleGroupItem>
                <ToggleGroupItem value="dark" aria-label="Toggle dark">
                  <Moon aria-hidden="true" className="size-3.5" />
                  Dark
                </ToggleGroupItem>
                <ToggleGroupItem value="system" aria-label="Toggle system">
                  <Monitor aria-hidden="true" className="size-3.5" />
                  System
                </ToggleGroupItem>
              </ToggleGroup>
            </ControlField>

            <ControlField label="Fonts">
              <Select value={font} onValueChange={onFontChange}>
                <SelectTrigger size="sm" className="w-full text-xs">
                  <SelectValue placeholder="Select font" />
                </SelectTrigger>
                <SelectContent>
                  <SelectGroup>
                    {fontOptions.map((option) => (
                      <SelectItem key={option.key} className="text-xs" value={option.key}>
                        {option.label}
                      </SelectItem>
                    ))}
                  </SelectGroup>
                </SelectContent>
              </Select>
            </ControlField>
          </ControlSection>

          <ControlSection title="Layout">
            <ControlField label="Page Layout">
              <ToggleGroup
                size="sm"
                spacing={0}
                variant="outline"
                type="single"
                value={contentLayout}
                onValueChange={onContentLayoutChange}
                className={SEGMENTED_GROUP_CLASS}
                aria-label="Page layout"
              >
                <ToggleGroupItem value="centered" aria-label="Toggle centered">
                  Centered
                </ToggleGroupItem>
                <ToggleGroupItem value="full-width" aria-label="Toggle full-width">
                  Full Width
                </ToggleGroupItem>
              </ToggleGroup>
            </ControlField>

            <ControlField label="Navbar Behavior">
              <ToggleGroup
                size="sm"
                spacing={0}
                variant="outline"
                type="single"
                value={navbarStyle}
                onValueChange={onNavbarStyleChange}
                className={SEGMENTED_GROUP_CLASS}
                aria-label="Navbar behavior"
              >
                <ToggleGroupItem value="sticky" aria-label="Toggle sticky">
                  Sticky
                </ToggleGroupItem>
                <ToggleGroupItem value="scroll" aria-label="Toggle scroll">
                  Scroll
                </ToggleGroupItem>
              </ToggleGroup>
            </ControlField>
          </ControlSection>

          <ControlSection title="Sidebar">
            <ControlField label="Sidebar Style">
              <ToggleGroup
                size="sm"
                spacing={0}
                variant="outline"
                type="single"
                value={variant}
                onValueChange={onSidebarStyleChange}
                className={SEGMENTED_GROUP_CLASS}
                aria-label="Sidebar style"
              >
                <ToggleGroupItem value="inset" aria-label="Toggle inset">
                  Inset
                </ToggleGroupItem>
                <ToggleGroupItem value="sidebar" aria-label="Toggle sidebar">
                  Sidebar
                </ToggleGroupItem>
                <ToggleGroupItem value="floating" aria-label="Toggle floating">
                  Floating
                </ToggleGroupItem>
              </ToggleGroup>
            </ControlField>

            <ControlField label="Sidebar Collapse Mode">
              <ToggleGroup
                size="sm"
                spacing={0}
                variant="outline"
                type="single"
                value={collapsible}
                onValueChange={onSidebarCollapseModeChange}
                className={SEGMENTED_GROUP_CLASS}
                aria-label="Sidebar collapse mode"
              >
                <ToggleGroupItem value="icon" aria-label="Toggle icon">
                  Icon
                </ToggleGroupItem>
                <ToggleGroupItem value="offcanvas" aria-label="Toggle offcanvas">
                  OffCanvas
                </ToggleGroupItem>
              </ToggleGroup>
            </ControlField>
          </ControlSection>
        </div>

        <div className="px-4 py-3">
          <Button
            type="button"
            size="sm"
            variant="ghost"
            className="w-full gap-1.5 text-xs text-muted-foreground hover:bg-[var(--signal-soft)] hover:text-foreground"
            onClick={handleRestore}
          >
            <RotateCcw aria-hidden="true" className="size-3.5" />
            Restore Defaults
          </Button>
        </div>
      </PopoverContent>
    </Popover>
  );
}
