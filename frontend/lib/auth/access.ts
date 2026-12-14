import type { User } from "@/lib/api/auth";

/**
 * Who may SEE a navigation entry or open a route. Client-side only: it removes UI, it never
 * enforces access -- the backend's require_admin is the real gate. A surface a user cannot use
 * is absent, never rendered disabled or tagged "admin only".
 */
export type Access = "all" | "admin" | "admin_or_auditor";

type Viewer = Pick<User, "role"> | null | undefined;

export function canSee(access: Access | undefined, user: Viewer): boolean {
  if (!access || access === "all") return true;
  if (!user) return false; // role still loading: show nothing admin-flavoured (no flash)
  if (access === "admin") return user.role === "admin";
  return user.role === "admin" || user.role === "auditor";
}

export function filterLinks<T extends { access?: Access }>(links: readonly T[], user: Viewer): T[] {
  return links.filter((l) => canSee(l.access, user));
}

/** Settings pages that only a portal admin can use. Their layout 404s for everyone else. */
export const ADMIN_SETTINGS_PATHS = [
  "/settings/general",
  "/settings/ai-provider",
  "/settings/auto-fix",
  "/settings/report-templates",
  "/settings/data",
] as const;

/** The one admin-area page an Auditor can open. */
export const AUDITOR_ADMIN_PATH = "/admin/audit-log";

function under(pathname: string, prefix: string): boolean {
  return pathname === prefix || pathname.startsWith(`${prefix}/`);
}

/** False when `pathname` is an admin-only route the viewer must get a 404 for. */
export function canOpenPath(pathname: string | null | undefined, user: Viewer): boolean {
  if (!pathname) return true;
  if (under(pathname, "/admin")) {
    return under(pathname, AUDITOR_ADMIN_PATH) ? canSee("admin_or_auditor", user) : canSee("admin", user);
  }
  if (ADMIN_SETTINGS_PATHS.some((p) => under(pathname, p))) return canSee("admin", user);
  return true;
}
