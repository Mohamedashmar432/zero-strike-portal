"use client";

import { Bell } from "lucide-react";
import Link from "next/link";
import { buttonVariants } from "@/components/ui/button";
import { useUnreadCounts } from "@/lib/notifications/use-unread";
import { cn } from "@/lib/utils";

/** A plain link to the notifications page with an unread dot. No popup. */
export function NotificationBell() {
  const unread = useUnreadCounts().data?.unread_count ?? 0;

  return (
    <Link
      href="/notifications"
      aria-label={unread ? `Notifications (${unread} unread)` : "Notifications"}
      className={cn(
        buttonVariants({ variant: "ghost", size: "icon-xs" }),
        "relative text-sidebar-foreground/55 hover:bg-sidebar-accent hover:text-sidebar-foreground"
      )}
    >
      <Bell className="size-4" />
      {unread > 0 && <span className="absolute right-0.5 top-0.5 size-1.5 rounded-full bg-signal" />}
    </Link>
  );
}
