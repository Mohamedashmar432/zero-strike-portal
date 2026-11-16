import {
  Bell,
  ChartColumn,
  Database,
  FileText,
  FolderKanban,
  FolderSearch,
  Gauge,
  Inbox,
  KeyRound,
  LayoutDashboard,
  Cog,
  Plug,
  ScrollText,
  ShieldCheck,
  Settings,
  Sparkles,
  User,
  Users,
  Wand2,
} from "lucide-react";

export const mainLinks = [
  { href: "/dashboard", label: "Dashboard", icon: LayoutDashboard },
  { href: "/projects", label: "Projects", icon: FolderKanban },
];

export const adminLinks = [
  { href: "/admin/users", label: "Users", icon: Users },
  { href: "/admin/control-panel", label: "Control Panel", icon: FolderSearch },
  { href: "/admin/auto-fix-requests", label: "Project Requests", icon: Inbox },
  { href: "/admin/finding-reviews", label: "Finding Reviews", icon: ShieldCheck },
  { href: "/admin/audit-log", label: "Audit Log", icon: ScrollText },
  { href: "/admin/operations", label: "Operations", icon: Gauge },
  { href: "/admin/scan-engine", label: "Scan Engine", icon: Cog },
  { href: "/admin/ai-analytics", label: "AI Analytics", icon: ChartColumn },
];

/** The only admin-area page an Auditor can open. */
export const auditorLinks = adminLinks.filter((l) => l.href === "/admin/audit-log");

export const settingsLinks = [
  { href: "/settings/profile", label: "Profile", icon: User },
  { href: "/settings/security", label: "Security", icon: KeyRound },
  { href: "/settings/integrations", label: "Integrations", icon: Plug },
  { href: "/settings/general", label: "General", icon: Settings },
  { href: "/settings/ai-provider", label: "AI Provider", icon: Sparkles },
  { href: "/settings/auto-fix", label: "Auto-fix", icon: Wand2 },
  { href: "/settings/notifications", label: "Notifications", icon: Bell },
  { href: "/settings/report-templates", label: "Report Templates", icon: FileText },
  { href: "/settings/data", label: "Data Management", icon: Database },
];
