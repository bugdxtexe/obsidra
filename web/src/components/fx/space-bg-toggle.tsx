"use client";

import * as React from "react";

import { OrbitIcon } from "lucide-react";

import { Button } from "@/components/ui/button";

export const SPACE_BG_STORAGE_KEY = "obsidra_space_bg";
export const SPACE_BG_EVENT = "obsidra:space-bg";

export function spaceBgEnabled(): boolean {
  try {
    return window.localStorage.getItem(SPACE_BG_STORAGE_KEY) === "on";
  } catch {
    return false;
  }
}

/**
 * Opt-in switch for the orbital EVA 3D background.
 *
 * Off by default: the scene streams a ~16MB rigged model, runs GTAO + bloom and
 * a continuous render loop, which is real GPU cost on a laptop. Nothing loads
 * while it is off — the canvas, the model and the textures are only fetched
 * after this is switched on.
 */
export function SpaceBgToggle() {
  const [enabled, setEnabled] = React.useState(false);

  React.useEffect(() => {
    setEnabled(spaceBgEnabled());
  }, []);

  const toggle = () => {
    const next = !enabled;
    setEnabled(next);
    try {
      window.localStorage.setItem(SPACE_BG_STORAGE_KEY, next ? "on" : "off");
    } catch {
      /* private mode: keep the in-memory state only */
    }
    window.dispatchEvent(new CustomEvent(SPACE_BG_EVENT, { detail: next }));
  };

  return (
    <Button
      size="icon"
      variant="outline"
      className="bg-background/40"
      onClick={toggle}
      aria-label={enabled ? "Disable 3D space background" : "Enable 3D space background"}
      aria-pressed={enabled}
      title={
        enabled
          ? "3D space background on — click to turn off (frees GPU)"
          : "Enable the 3D orbital background (heavier: loads a 16MB model)"
      }
    >
      <OrbitIcon
        aria-hidden="true"
        className={enabled ? "text-signal" : "text-muted-foreground"}
      />
    </Button>
  );
}