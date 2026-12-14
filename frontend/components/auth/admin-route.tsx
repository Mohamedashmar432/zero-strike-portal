"use client";

import { notFound, usePathname } from "next/navigation";
import type { ReactNode } from "react";
import { canOpenPath } from "@/lib/auth/access";
import { useAuth } from "@/providers/auth-provider";

/**
 * Guards a route subtree that only some roles may open. Everyone else gets the app's own 404
 * (app/not-found.tsx), indistinguishable from a page that does not exist -- not an "Admins only"
 * placeholder. While the session is still restoring nothing renders, so admin content can never
 * flash before the role is known. The backend's require_admin remains the real gate, and because the
 * subtree never mounts, no admin request is fired on a non-admin's behalf.
 */
export function AdminRoute({ children }: { children: ReactNode }) {
  const { user, isRestoringSession } = useAuth();
  const pathname = usePathname();
  if (isRestoringSession || !user) return null;
  if (!canOpenPath(pathname, user)) notFound();
  return <>{children}</>;
}
