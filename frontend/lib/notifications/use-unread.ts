"use client";

import { useQuery } from "@tanstack/react-query";
import { getUnreadCounts } from "@/lib/api/notifications";
import { queryKeys } from "@/lib/api/query-keys";

// Notifications arrive from background work, so counts are polled rather than pushed. One shared
// query key means the bell, the sidebar chip and the page tabs cost a single request a minute.
const POLL_MS = 60_000;

export function useUnreadCounts() {
  return useQuery({
    queryKey: queryKeys.notifications.counts(),
    queryFn: getUnreadCounts,
    refetchInterval: POLL_MS,
  });
}
