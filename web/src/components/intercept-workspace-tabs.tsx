"use client";

import Link from "next/link";
import { usePathname } from "next/navigation";

import { BanIcon, ClipboardListIcon, type LucideIcon, ShieldAlertIcon } from "lucide-react";

import { cn } from "@/lib/utils";

const TABS: { href: string; label: string; icon: LucideIcon }[] = [
  { href: "/system/intercept", label: "Command rules", icon: ShieldAlertIcon },
  { href: "/system/intercept/assets", label: "Asset blocking", icon: BanIcon },
  { href: "/system/intercept/approvals", label: "Approvals", icon: ClipboardListIcon },
];

function normalizedPath(pathname: string): string {
  return pathname.replace(/\/+$/, "") || "/";
}

export function InterceptWorkspaceTabs({ className }: { className?: string }) {
  const path = normalizedPath(usePathname());
  const activeHref = TABS.filter((tab) => path === tab.href || path.startsWith(`${tab.href}/`)).sort(
    (a, b) => b.href.length - a.href.length,
  )[0]?.href;
  return (
    <nav aria-label="Intercept workspace" className={cn("flex flex-wrap items-center gap-1", className)}>
      {TABS.map((tab) => {
        const active = activeHref === tab.href;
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
