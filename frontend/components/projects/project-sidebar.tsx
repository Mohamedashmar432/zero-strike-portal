"use client";

import {
  Activity,
  ChevronsLeft,
  ChevronsRight,
  Code2,
  FolderGit2,
  History,
  Key,
  LayoutDashboard,
  Radar,
  ScrollText,
  Settings,
  ShieldAlert,
  ShieldCheck,
  Sparkles,
  Swords,
  Users,
  Wand2,
} from "lucide-react";
import Link from "next/link";
import { usePathname, useSearchParams } from "next/navigation";
import { useState } from "react";
import { useHasRole } from "@/lib/hooks/use-has-role";
import { cn } from "@/lib/utils";
import type { Project } from "@/lib/api/projects";

/**
 * A group is now purely a visual cluster — a hairline and some space between related items,
 * no heading. The headings ("SECURITY ENGINES", "AI & AUTOMATION", …) shouted four labels at
 * a rail of eleven items, which is more chrome than the items themselves. The grouping still
 * carries the meaning; it just does it with spacing instead of words.
 */
export interface ProjectSidebarCategory {
  /** Not rendered — kept as the React key and as a note on what the cluster is. */
  title: string;
  items: {
    id: string;
    label: string;
    icon: typeof LayoutDashboard;
    badge?: string | number;
    isPreview?: boolean;
    /** Unreleased — omitted from the rail but the tab still exists. */
    hidden?: boolean;
    /** Navigates to its own route instead of switching the in-page tab. The vulnerability
     *  work queue is a route rather than a tab because its rows deep-link to a detail page
     *  under the same segment, and `?tab=` cannot carry that. */
    href?: string;
  }[];
}

interface ProjectSidebarProps {
  project: Project;
  counts?: {
    scans?: number;
    repos?: number;
    autoFixProposals?: number;
    members?: number;
  };
}

const COLLAPSE_KEY = "project-sidebar-collapsed";

/** Which rail item a URL belongs to: the project page itself is driven by `?tab=`, while the
 *  nested routes (a scan, an audit, the vulnerability queue…) light up their parent section. */
function activeItemId(pathname: string, projectId: string, tab: string | null): string {
  const rest = pathname.slice(`/projects/${projectId}`.length).split("/")[1] ?? "";
  if (rest === "") return tab || "overview";
  return rest; // scans | vulnerabilities | compliance | auto-fix | repos — ids match the segment
}

export function ProjectSidebar({ project, counts }: ProjectSidebarProps) {
  const pathname = usePathname();
  const tab = useSearchParams().get("tab");
  const activeTab = activeItemId(pathname, project.id, tab);
  const isOverview = activeTab === "overview";
  const base = `/projects/${project.id}`;
  // Cosmetic only: the audit-overview endpoint is require_admin, so the server is the gate.
  const isAdmin = useHasRole("admin");

  // Collapse is a per-browser preference. The layout mounts this only after the client-side
  // project query resolves, so reading storage in the initializer can't mismatch SSR.
  const [collapsed, setCollapsed] = useState(() => {
    try {
      return localStorage.getItem(COLLAPSE_KEY) === "1";
    } catch {
      return false;
    }
  });
  function toggle() {
    setCollapsed((c) => {
      try {
        localStorage.setItem(COLLAPSE_KEY, c ? "0" : "1");
      } catch {}
      return !c;
    });
  }

  const categories: ProjectSidebarCategory[] = [
    {
      title: "SECURITY ENGINES",
      items: [
        { id: "scans", label: "SAST Code Scanner", icon: Code2, badge: counts?.scans },
        // DAST and Attack Simulation are unreleased — no scan engine exists
        // server-side yet. Hidden rather than deleted: drop `hidden` to bring
        // them back once the engines ship. The tab components and their
        // PreviewNotice markers are untouched.
        { id: "dast", label: "DAST Endpoints", icon: Activity, isPreview: true, hidden: true },
        { id: "attack-sim", label: "Attack Simulation", icon: Swords, isPreview: true, hidden: true },
        {
          id: "vulnerabilities",
          label: "Vulnerabilities",
          icon: ShieldAlert,
          href: `${base}/vulnerabilities`,
        },
        { id: "history", label: "Scan History", icon: History },
      ],
    },
    {
      title: "AI & AUTOMATION",
      items: [
        { id: "auto-fix", label: "AI Auto-Fix", icon: Wand2, badge: counts?.autoFixProposals },
        { id: "ai-usage", label: "AI Auditor & Tokens", icon: Sparkles },
      ],
    },
    {
      title: "GOVERNANCE & AUDITS",
      items: [
        { id: "compliance", label: "Compliance Audits", icon: ShieldCheck },
        { id: "owasp", label: "OWASP Top 10", icon: Radar },
        { id: "audit", label: "Audit Log", icon: ScrollText, hidden: !isAdmin },
      ],
    },
    {
      title: "SETTINGS & CONFIG",
      items: [
        { id: "compliance-config", label: "Compliance Config", icon: Settings },
        { id: "repos", label: "Repositories", icon: FolderGit2, badge: counts?.repos },
        { id: "members", label: "Members & Access", icon: Users, badge: counts?.members },
        { id: "keys", label: "Project Tokens", icon: Key },
        { id: "settings", label: "Project Settings", icon: Settings },
      ],
    },
  ];

  const itemClass = (active: boolean) =>
    cn(
      "group relative flex w-full items-center py-1.5 font-mono tracking-[-0.01em] transition-colors duration-150",
      collapsed ? "justify-center px-0" : "justify-between pl-3.5 pr-2.5 text-[12px]",
      active
        ? "bg-accent font-semibold text-foreground"
        : "text-muted-foreground hover:bg-accent/60 hover:text-foreground"
    );

  return (
    <aside
      className={cn(
        "relative flex shrink-0 flex-col rounded-lg border border-border bg-card py-2.5 transition-[width] duration-200",
        collapsed ? "w-full lg:w-12" : "w-full lg:w-56"
      )}
    >
      <Link
        href={base}
        title="Project Overview"
        className={cn(itemClass(isOverview), "mb-3 py-2", !collapsed && "text-[13px]")}
      >
        {isOverview && <span className="absolute inset-y-0 left-0 w-[3px] bg-signal" />}
        <div className="flex items-center gap-2.5">
          <LayoutDashboard className={cn("size-4", isOverview ? "text-signal" : "text-muted-foreground")} />
          {!collapsed && <span>Project Overview</span>}
        </div>
      </Link>

      {/* Navigation. Clusters separated by a hairline, not by a heading. */}
      <nav className="flex-1 overflow-y-auto overflow-x-hidden">
        {categories.map((cat, i) => (
          <div key={cat.title} className={cn("py-1.5", i > 0 && "mt-1.5 border-t border-border/60")}>
            <div className="space-y-0.5">
              {cat.items.filter((item) => !item.hidden).map((item) => {
                const Icon = item.icon;
                const isActive = activeTab === item.id;
                return (
                  <Link
                    key={item.id}
                    href={item.href ?? `${base}?tab=${item.id}`}
                    title={collapsed ? item.label : undefined}
                    className={itemClass(isActive)}
                  >
                    {isActive && <span className="absolute inset-y-0 left-0 w-[3px] bg-signal" />}
                    <div className="flex min-w-0 items-center gap-2.5">
                      <Icon
                        className={cn(
                          "size-3.5 shrink-0 transition-colors",
                          isActive ? "text-signal" : "text-muted-foreground group-hover:text-foreground"
                        )}
                      />
                      {!collapsed && <span className="truncate">{item.label}</span>}
                    </div>
                    {!collapsed && (
                      <div className="flex shrink-0 items-center gap-1">
                        {item.isPreview && (
                          <span
                            title="Design preview — no scan engine connected"
                            className="rounded-sm border-l-2 border-severity-medium bg-severity-medium-tint px-1 font-mono text-[9px] font-bold text-severity-medium"
                          >
                            PREVIEW
                          </span>
                        )}
                        {item.badge !== undefined && item.badge !== 0 && (
                          <span
                            className={cn(
                              "rounded-sm px-1.5 font-mono text-[10px] font-semibold tabular-nums",
                              isActive ? "bg-signal/20 text-signal" : "bg-muted-foreground/15 text-muted-foreground"
                            )}
                          >
                            {item.badge}
                          </span>
                        )}
                      </div>
                    )}
                  </Link>
                );
              })}
            </div>
          </div>
        ))}
      </nav>

      {/* Handle straddling the rail's top-right edge; hidden on stacked (narrow) layouts. */}
      <button
        type="button"
        onClick={toggle}
        aria-label={collapsed ? "Expand project navigation" : "Collapse project navigation"}
        title={collapsed ? "Expand" : "Collapse"}
        className="absolute -right-3 top-3 z-10 hidden size-6 cursor-pointer items-center justify-center rounded-full border border-border bg-card text-muted-foreground shadow-sm hover:bg-accent hover:text-foreground lg:flex"
      >
        {collapsed ? <ChevronsRight className="size-3.5" /> : <ChevronsLeft className="size-3.5" />}
      </button>
    </aside>
  );
}
