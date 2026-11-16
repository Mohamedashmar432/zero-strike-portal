"use client";

import Link from "next/link";
import { usePathname, useRouter } from "next/navigation";
import { useEffect, useState } from "react";
import { MobileNav } from "@/components/layout/mobile-nav";
import { Sidebar } from "@/components/layout/sidebar";
import { cn } from "@/lib/utils";
import { useAuth } from "@/providers/auth-provider";

export default function DashboardLayout({ children }: { children: React.ReactNode }) {
  const { user, isAuthenticating, isRestoringSession } = useAuth();
  const router = useRouter();
  const pathname = usePathname();
  // Pinned = sticky/always-expanded rail; unpinned = narrow rail that expands on hover.
  const [pinned, setPinned] = useState(false);

  useEffect(() => {
    if (isAuthenticating || isRestoringSession || user) return;
    // Keep the page they were heading to. A link from an alert (?src=alert) is most likely opened by
    // someone who may not have an account yet, so it lands on Register first; everyone else on Sign in.
    const here = window.location.pathname + window.location.search;
    const gate = new URLSearchParams(window.location.search).get("src") === "alert" ? "register" : "login";
    router.replace(`/${gate}?next=${encodeURIComponent(here)}`);
  }, [user, isAuthenticating, isRestoringSession, router]);

  // A workspace that asks admins for MFA flags those without it: send them to enrol. Sign-in itself is
  // never blocked, so the Security page stays reachable and nothing else is locked.
  const mustEnrol = Boolean(user?.mfa_enrollment_required);
  const onSecurityPage = pathname?.startsWith("/settings/security") ?? false;
  useEffect(() => {
    if (mustEnrol && !onSecurityPage) router.replace("/settings/security");
  }, [mustEnrol, onSecurityPage, router]);

  if (!user) return null;

  return (
    <div className="min-h-screen">
      <Sidebar pinned={pinned} onTogglePin={() => setPinned((p) => !p)} />
      {/* Mobile: the sidebar is hidden; a floating trigger opens the drawer nav. */}
      <div className="fixed left-3 top-3 z-50 md:hidden">
        <MobileNav />
      </div>
      {/* Desktop leaves room for the rail; pinned reserves the full width, unpinned just the icons.
          `app-canvas` lays a 22px dot grid under the content — panels need something
          to sit on, and a flat fill is the flattest possible generic-UI tell. */}
      <main
        className={cn(
          "app-canvas min-h-screen p-6 pt-16 transition-[margin] duration-200 md:pt-8 md:px-8",
          pinned ? "md:ml-60" : "md:ml-16"
        )}
      >
        {/* Content is capped and centred inside whatever space the rail leaves.
            Without this it stretched edge-to-edge, so on a wide window the page
            read as pushed against the right side rather than composed, and
            tables grew to absurd line lengths. mx-auto keeps the remaining
            gutter even on both sides. */}
        <div className="mx-auto w-full max-w-[1680px]">
          {mustEnrol && (
            <p
              role="status"
              className="mb-4 rounded-sm border-l-2 border-severity-medium bg-severity-medium-tint px-2.5 py-2 font-mono text-[11px] leading-relaxed text-severity-medium"
            >
              This workspace asks admins to turn on multi-factor authentication.{" "}
              <Link href="/settings/security" className="underline underline-offset-4">
                Set it up on the Security page.
              </Link>
            </p>
          )}
          {children}
        </div>
      </main>
    </div>
  );
}
