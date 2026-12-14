"use client";

import { useMutation, useQueryClient } from "@tanstack/react-query";
import { CheckCheck } from "lucide-react";
import Link from "next/link";
import { useRouter, useSearchParams } from "next/navigation";
import { Suspense, useState } from "react";
import { toast } from "sonner";
import { PageHeader } from "@/components/layout/page-header";
import { BroadcastPanel } from "@/components/notifications/broadcast-panel";
import { NotificationList } from "@/components/notifications/notification-list";
import { Button } from "@/components/ui/button";
import { Tabs, TabsList, TabsTrigger } from "@/components/ui/tabs";
import { ApiError } from "@/lib/api/client";
import {
  CATEGORY_LABEL,
  NOTIFICATION_CATEGORIES,
  markNotificationsRead,
  parseCategory,
  unreadFor,
} from "@/lib/api/notifications";
import { queryKeys } from "@/lib/api/query-keys";
import { useHasRole } from "@/lib/hooks/use-has-role";
import { useUnreadCounts } from "@/lib/notifications/use-unread";

const BROADCASTS_TAB = "broadcasts";

function NotificationsView() {
  const router = useRouter();
  const qc = useQueryClient();
  const searchParams = useSearchParams();
  const isAdmin = useHasRole("admin");
  const rawTab = searchParams.get("tab");
  // "broadcasts" exists only for portal admins; for anyone else (or while the role loads) it is the default tab.
  const showBroadcasts = rawTab === BROADCASTS_TAB && isAdmin;
  const tab = parseCategory(rawTab);
  const [unreadOnly, setUnreadOnly] = useState(false);
  const counts = useUnreadCounts().data;

  const markAll = useMutation({
    mutationFn: () => markNotificationsRead({ category: tab }),
    onSuccess: (c) => {
      qc.setQueryData(queryKeys.notifications.counts(), c);
      qc.invalidateQueries({ queryKey: ["notifications", "page"] });
    },
    onError: (err) => toast.error(err instanceof ApiError ? err.message : "Could not mark as read."),
  });

  const tabUnread = unreadFor(counts, tab);

  return (
    <div className="space-y-6">
      <PageHeader
        title="Notifications"
        description="What happened in your projects, the portal and the scanner."
        actions={
          <div className="flex items-center gap-2">
            {!showBroadcasts && (
              <Button
                size="sm"
                variant="outline"
                onClick={() => markAll.mutate()}
                disabled={markAll.isPending || tabUnread === 0}
              >
                <CheckCheck className="size-3.5" /> Mark all read in {CATEGORY_LABEL[tab]}
              </Button>
            )}
            <Link
              href="/settings/notifications"
              className="font-mono text-[11px] text-muted-foreground hover:text-foreground"
            >
              Notification settings
            </Link>
          </div>
        }
      />

      <div className="flex flex-wrap items-center justify-between gap-3">
        <Tabs
          value={showBroadcasts ? BROADCASTS_TAB : tab}
          onValueChange={(v) => router.replace(`/notifications?tab=${v as string}`, { scroll: false })}
        >
          <TabsList variant="line">
            {NOTIFICATION_CATEGORIES.map((c) => {
              const n = unreadFor(counts, c);
              return (
                <TabsTrigger key={c} value={c}>
                  {CATEGORY_LABEL[c]}
                  {n > 0 ? ` (${n})` : ""}
                </TabsTrigger>
              );
            })}
            {/* Not rendered at all for anyone but a portal admin. */}
            {isAdmin && <TabsTrigger value={BROADCASTS_TAB}>Broadcasts</TabsTrigger>}
          </TabsList>
        </Tabs>
        {!showBroadcasts && (
        <label className="flex cursor-pointer items-center gap-2 text-sm text-muted-foreground">
          <input
            type="checkbox"
            className="size-4"
            checked={unreadOnly}
            onChange={(e) => setUnreadOnly(e.target.checked)}
          />
          Unread only
        </label>
        )}
      </div>

      {showBroadcasts ? (
        <BroadcastPanel />
      ) : (
        <NotificationList key={`${tab}-${unreadOnly}`} category={tab} unreadOnly={unreadOnly} />
      )}
    </div>
  );
}

export default function NotificationsPage() {
  return (
    <Suspense fallback={null}>
      <NotificationsView />
    </Suspense>
  );
}
