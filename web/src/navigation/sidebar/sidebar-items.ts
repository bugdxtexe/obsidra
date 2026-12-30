import {
  Activity,
  Ban,
  BellRing,
  Bot,
  Boxes,
  Brain,
  Bug,
  ClipboardList,
  Cpu,
  Crosshair,
  Flame,
  FolderOpen,
  FolderSync,
  Gauge,
  History,
  KeyRound,
  LayoutDashboard,
  type LucideIcon,
  MessageSquare,
  Network,
  Plug,
  Radar,
  Radio,
  ScanSearch,
  ScrollText,
  Settings2,
  ShieldAlert,
  ShieldCheck,
  Sparkles,
  Target,
  Terminal,
  Wrench,
} from "lucide-react";

export type NavBadge = "new" | "soon";

export interface NavItem {
  id: string;
  title: string;
  url: string;
  icon?: LucideIcon;
  badge?: NavBadge;
  disabled?: boolean;
  newTab?: boolean;
  /** Reachable from the Assets workspace tabs/search, not repeated in the sidebar. */
  hidden?: boolean;
}

/**
 * A disclosure group in the sidebar. The label and icon are the group's only
 * face when the rail is collapsed to icons, so both are required.
 */
export interface NavGroup {
  id: string;
  label: string;
  icon: LucideIcon;
  items: NavItem[];
}

export const sidebarItems: NavGroup[] = [
  {
    id: "hunt",
    label: "Hunt",
    icon: Crosshair,
    items: [
      { id: "dashboard", title: "Dashboard", url: "/dashboard", icon: LayoutDashboard },
      { id: "chat", title: "Chat", url: "/chat", icon: MessageSquare },
      { id: "tasks", title: "Tasks", url: "/function/tasks", icon: Target },
      { id: "findings", title: "Findings", url: "/function/findings", icon: Bug },
    ],
  },
  {
    id: "assets",
    label: "Assets",
    icon: Boxes,
    items: [
      { id: "assets", title: "Inventory", url: "/function/assets", icon: Network },
      { id: "sync", title: "Sources", url: "/function/sync", icon: FolderSync, hidden: true },
      { id: "recon", title: "Recon", url: "/function/recon", icon: ScanSearch, hidden: true },
      { id: "workspace", title: "Workspace", url: "/function/workspace", icon: FolderOpen },
      { id: "programs", title: "Programs", url: "/function/programs", icon: Radar },
      { id: "accounts", title: "Test accounts", url: "/function/accounts", icon: KeyRound },
      { id: "hunt-board", title: "Hunt board", url: "/function/hunt-board", icon: Flame },
    ],
  },
  {
    id: "records",
    label: "Observability",
    icon: History,
    items: [
      { id: "records", title: "Records", url: "/function/traffic", icon: Activity },
      { id: "commands", title: "Tool runs", url: "/function/commands", icon: Terminal, hidden: true },
      { id: "llm-records", title: "LLM records", url: "/function/llm-records", icon: Radio, hidden: true },
    ],
  },
  {
    id: "system",
    label: "System",
    icon: Cpu,
    items: [
      { id: "llm", title: "LLM", url: "/system/llm", icon: Brain },
      { id: "agents", title: "Agent", url: "/system/agents", icon: Bot },
      { id: "mcp", title: "MCP", url: "/system/mcp", icon: Plug },
      { id: "skills", title: "Skill", url: "/system/skills", icon: Sparkles },
      { id: "tools", title: "Tools", url: "/system/tools", icon: Wrench },
    ],
  },
  {
    id: "admin",
    label: "System",
    icon: ShieldCheck,
    items: [
      { id: "notify", title: "Notifications", url: "/system/notify", icon: BellRing },
      { id: "chat-bridge", title: "Chat Bot", url: "/system/chat-bridge", icon: MessageSquare },
      { id: "intercept", title: "Intercept", url: "/system/intercept", icon: ShieldAlert },
      {
        id: "asset-intercept",
        title: "Asset blocking",
        url: "/system/intercept/assets",
        icon: Ban,
        hidden: true,
      },
      { id: "approvals", title: "Approvals", url: "/system/intercept/approvals", icon: ClipboardList, hidden: true },
      { id: "logs", title: "Logs", url: "/system/logs", icon: ScrollText },
      { id: "monitor", title: "System Monitor", url: "/system/monitor", icon: Gauge },
      { id: "settings", title: "Settings", url: "/system/settings", icon: Settings2 },
      { id: "evolution", title: "Evolution Center", url: "/system/evolution", icon: Sparkles },
    ],
  },
];
