export const THEME_MODE_OPTIONS = [
  { label: "Light", value: "light" },
  { label: "Dark", value: "dark" },
  { label: "System", value: "system" },
] as const;

export const THEME_MODE_VALUES = THEME_MODE_OPTIONS.map((o) => o.value);
export type ThemeMode = (typeof THEME_MODE_VALUES)[number];
export type ResolvedThemeMode = "light" | "dark";

// --- generated:themePresets:start ---

export const THEME_PRESET_OPTIONS = [
  {
    label: "Default",
    value: "default",
    primary: {
      light: "oklch(0.205 0 0)",
      dark: "oklch(0.922 0 0)",
    },
  },
  {
    label: "Concrete",
    value: "brutalist",
    primary: {
      light: "oklch(0.5413 0.2466 293.01)",
      dark: "oklch(0.709 0.1592 293.54)",
    },
  },
  {
    label: "Signal Light",
    value: "soft-pop",
    primary: {
      light: "oklch(0.4907 0.2412 292.58)",
      dark: "oklch(0.709 0.1592 293.54)",
    },
  },
  {
    label: "Ember",
    value: "tangerine",
    primary: {
      light: "oklch(0.5553 0.1455 49)",
      dark: "oklch(0.7686 0.1647 70.08)",
    },
  },
] as const;

export const THEME_PRESET_VALUES = THEME_PRESET_OPTIONS.map((p) => p.value);

export type ThemePreset = (typeof THEME_PRESET_OPTIONS)[number]["value"];

// --- generated:themePresets:end ---
