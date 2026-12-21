import {
  Activity,
  BellRing,
  Bot,
  Brain,
  Bug,
  ClipboardList,
  Crosshair,
  FolderOpen,
  Globe,
  HeartPulse,
  Inbox,
  LayoutDashboard,
  type LucideIcon,
  MessageSquare,
  Network,
  Plug,
  Radio,
  ScrollText,
  ShieldAlert,
  Target,
  Terminal,
  Wrench,
} from "lucide-react";

import { t } from "@/i18n";

export type NavBadge = "new" | "soon";

export interface NavSubItem {
  id: string;
  title: string;
  url: string;
  icon?: LucideIcon;
  badge?: NavBadge;
  disabled?: boolean;
  newTab?: boolean;
}

interface NavItemBase {
  id: string;
  title: string;
  icon?: LucideIcon;
  badge?: NavBadge;
  disabled?: boolean;
  newTab?: boolean;
}

// A page the nav item also stands for. Its route stays as it is; the nav item
// is highlighted on it, the page shows the group's section tabs, and search
// lists it.
export interface NavRelatedPage {
  id: string;
  title: string;
  url: string;
}

export interface NavMainLinkItem extends NavItemBase {
  url: string;
  subItems?: never;
  // Pages shown as section tabs beside this one (the first tab is the item itself).
  related?: NavRelatedPage[];
  // The item's own tab label when it has related pages.
  tabTitle?: string;
  // Routes under the item (detail pages) that keep it highlighted.
  prefixes?: string[];
}

export interface NavMainParentItem extends NavItemBase {
  subItems: NavSubItem[];
}

export type NavMainItem = NavMainLinkItem | NavMainParentItem;

export interface NavGroup {
  id: number;
  label?: string;
  items: NavMainItem[];
}

export const sidebarItems: NavGroup[] = [
  {
    id: 1,
    items: [
      { id: "dashboard", title: t("Command Center"), url: "/dashboard", icon: LayoutDashboard },
      { id: "inbox", title: t("Needs you"), url: "/inbox", icon: Inbox },
      {
        id: "tasks",
        title: t("Engagements"),
        url: "/function/tasks",
        icon: Target,
        prefixes: ["/function/tasks/"],
      },
      {
        id: "findings",
        title: t("Findings"),
        url: "/function/findings",
        icon: Bug,
        prefixes: ["/function/findings/"],
      },
      {
        id: "assets",
        title: t("Assets"),
        url: "/function/assets",
        tabTitle: t("Assets & companies"),
        icon: Network,
        related: [{ id: "sync", title: t("Asset sync"), url: "/function/sync" }],
      },
      { id: "traffic", title: t("Traffic"), url: "/function/traffic", icon: Activity },
      { id: "chat", title: t("Chat"), url: "/chat", icon: MessageSquare },
    ],
  },
  {
    id: 3,
    label: t("Evidence"),
    items: [
      { id: "workspace", title: t("Workspace"), url: "/function/workspace", icon: FolderOpen },
      { id: "browser", title: t("Shared browser"), url: "/function/browser", icon: Globe },
      { id: "commands", title: t("Tool execution"), url: "/function/commands", icon: Terminal },
      { id: "llm-records", title: t("LLM recording"), url: "/function/llm-records", icon: Radio },
    ],
  },
  {
    id: 4,
    label: t("Configure"),
    items: [
      { id: "health", title: t("Setup & health"), url: "/system/health", icon: HeartPulse },
      { id: "llm", title: t("AI models"), url: "/system/llm", icon: Brain },
      {
        id: "agents",
        title: t("Agents & skills"),
        url: "/system/agents",
        tabTitle: t("Agents"),
        icon: Bot,
        prefixes: ["/system/agents/"],
        related: [{ id: "skills", title: t("Skill library"), url: "/system/skills" }],
      },
      { id: "tools", title: t("Custom tools"), url: "/system/tools", icon: Wrench },
      { id: "mcp", title: t("MCP connections"), url: "/system/mcp", icon: Plug },
      {
        id: "intercept",
        title: t("Approval rules"),
        url: "/system/intercept",
        tabTitle: t("Interception Rules"),
        icon: ShieldAlert,
        related: [{ id: "asset-intercept", title: t("Asset Interception"), url: "/system/intercept/assets" }],
      },
      { id: "approvals", title: t("Approval history"), url: "/system/intercept/approvals", icon: ClipboardList },
      // Author: Suhail Akhtar - Enhancement: opt-in ARTEX Red (rules of engagement) console.
      { id: "red-team", title: t("Red team"), url: "/system/red", icon: Crosshair },
      {
        id: "notify",
        title: t("Notifications & chat bot"),
        url: "/system/notify",
        tabTitle: t("Notification channels"),
        icon: BellRing,
        related: [{ id: "chat-bridge", title: t("Chat bot"), url: "/system/chat-bridge" }],
      },
      {
        id: "logs",
        title: t("Logs & settings"),
        url: "/system/logs",
        tabTitle: t("System logs"),
        icon: ScrollText,
        related: [{ id: "settings", title: t("System Settings"), url: "/system/settings" }],
      },
    ],
  },
];

function trimSlash(path: string) {
  return path.length > 1 ? path.replace(/\/+$/, "") : path;
}

// navItemForPath returns the link item a route belongs to: its own url, one of
// its related pages, or a route under one of its prefixes.
export function navItemForPath(rawPath: string): NavMainLinkItem | null {
  const path = trimSlash(rawPath);
  for (const group of sidebarItems) {
    for (const item of group.items) {
      if (item.subItems) continue;
      if (trimSlash(item.url) === path) return item;
      if (item.related?.some((r) => trimSlash(r.url) === path)) return item;
      if (item.prefixes?.some((p) => path.startsWith(trimSlash(p)) && path !== trimSlash(item.url))) return item;
    }
  }
  return null;
}
