"use client";

import Link from "next/link";
import { usePathname } from "next/navigation";

import { BoxesIcon, FolderSyncIcon, type LucideIcon, ScanSearchIcon } from "lucide-react";

import { cn } from "@/lib/utils";

const TABS: { href: string; label: string; icon: LucideIcon }[] = [
  { href: "/function/assets", label: "Inventory", icon: BoxesIcon },
  { href: "/function/sync", label: "Sources", icon: FolderSyncIcon },
  { href: "/function/recon", label: "Recon", icon: ScanSearchIcon },
];

function normalizedPath(pathname: string): string {
  return pathname.replace(/\/+$/, "") || "/";
}

export function AssetsWorkspaceTabs({ className }: { className?: string }) {
  const path = normalizedPath(usePathname());
  return (
    <nav aria-label="Assets workspace" className={cn("flex flex-wrap items-center gap-1", className)}>
      {TABS.map((tab) => {
        const active = path === tab.href || path.startsWith(`${tab.href}/`);
        return (
          <Link
            key={tab.href}
            href={tab.href}
            aria-current={active ? "page" : undefined}
            className={cn(
              "inline-flex items-center gap-1.5 rounded-md px-3 py-1.5 text-xs font-medium transition-colors",
              active
                ? "bg-primary text-primary-foreground"
                : "text-muted-foreground hover:bg-muted hover:text-foreground",
            )}
          >
            <tab.icon className="size-3.5" aria-hidden="true" />
            {tab.label}
          </Link>
        );
      })}
    </nav>
  );
}
