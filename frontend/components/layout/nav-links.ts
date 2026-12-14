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
import type { LucideIcon } from "lucide-react";
import type { Access } from "@/lib/auth/access";

export const mainLinks: { href: string; label: string; icon: LucideIcon; access?: Access }[] = [
  { href: "/dashboard", label: "Dashboard", icon: LayoutDashboard },
  { href: "/projects", label: "Projects", icon: FolderKanban },
  { href: "/notifications", label: "Notifications", icon: Bell },
];

export const adminLinks: { href: string; label: string; icon: LucideIcon; access: Access }[] = [
  { href: "/admin/users", label: "Users", icon: Users, access: "admin" },
  { href: "/admin/control-panel", label: "Control Panel", icon: FolderSearch, access: "admin" },
  { href: "/admin/auto-fix-requests", label: "Project Requests", icon: Inbox, access: "admin" },
  { href: "/admin/finding-reviews", label: "Finding Reviews", icon: ShieldCheck, access: "admin" },
  { href: "/admin/audit-log", label: "Audit Log", icon: ScrollText, access: "admin_or_auditor" },
  { href: "/admin/operations", label: "Operations", icon: Gauge, access: "admin" },
  { href: "/admin/scan-engine", label: "Scan Engine", icon: Cog, access: "admin" },
  { href: "/admin/ai-analytics", label: "AI Analytics", icon: ChartColumn, access: "admin" },
];

export const settingsLinks: { href: string; label: string; icon: LucideIcon; access: Access }[] = [
  { href: "/settings/profile", label: "Profile", icon: User, access: "all" },
  { href: "/settings/security", label: "Security", icon: KeyRound, access: "all" },
  { href: "/settings/integrations", label: "Integrations", icon: Plug, access: "all" },
  { href: "/settings/general", label: "General", icon: Settings, access: "admin" },
  { href: "/settings/ai-provider", label: "AI Provider", icon: Sparkles, access: "admin" },
  { href: "/settings/auto-fix", label: "Auto-fix", icon: Wand2, access: "admin" },
  { href: "/settings/notifications", label: "Notification settings", icon: Bell, access: "all" },
  { href: "/settings/report-templates", label: "Report Templates", icon: FileText, access: "admin" },
  { href: "/settings/data", label: "Data Management", icon: Database, access: "admin" },
];
