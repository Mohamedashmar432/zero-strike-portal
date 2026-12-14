"use client";

import { useInfiniteQuery, useMutation, useQueryClient } from "@tanstack/react-query";
import Link from "next/link";
import { useRouter } from "next/navigation";
import { toast } from "sonner";
import { Button } from "@/components/ui/button";
import { Skeleton } from "@/components/ui/skeleton";
import { ApiError } from "@/lib/api/client";
import {
  type Notification,
  type NotificationCategory,
  listNotifications,
  markNotificationsRead,
} from "@/lib/api/notifications";
import { queryKeys } from "@/lib/api/query-keys";
import { cn } from "@/lib/utils";

const SEVERITY_DOT: Record<string, string> = {
  error: "bg-severity-critical",
  warning: "bg-severity-medium",
  success: "bg-status-success",
  info: "bg-signal",
};

const EMPTY: Record<NotificationCategory, string> = {
  project: "No project notifications yet.",
  portal: "No portal updates yet.",
  scanner: "No scanner updates yet.",
};

function parseDate(iso: string): Date {
  // The API tags these UTC; if an offset is ever missing `new Date()` would read local time.
  const hasOffset = /(Z|[+-]\d{2}:?\d{2})$/.test(iso);
  return new Date(hasOffset ? iso : iso + "Z");
}

export function relativeTime(iso: string): string {
  const seconds = Math.max(0, (Date.now() - parseDate(iso).getTime()) / 1000);
  if (seconds < 60) return "just now";
  const minutes = Math.floor(seconds / 60);
  if (minutes < 60) return `${minutes}m ago`;
  const hours = Math.floor(minutes / 60);
  if (hours < 24) return `${hours}h ago`;
  return `${Math.floor(hours / 24)}d ago`;
}

export function NotificationList({
  category,
  unreadOnly,
}: {
  category: NotificationCategory;
  unreadOnly: boolean;
}) {
  const router = useRouter();
  const qc = useQueryClient();

  const query = useInfiniteQuery({
    queryKey: queryKeys.notifications.page(category, unreadOnly),
    queryFn: ({ pageParam }) => listNotifications({ category, unreadOnly, cursor: pageParam }),
    initialPageParam: null as string | null,
    getNextPageParam: (last) => last.next_cursor ?? undefined,
  });

  const markRead = useMutation({
    mutationFn: (id: string) => markNotificationsRead({ notificationId: id }),
    onSuccess: (counts) => {
      qc.setQueryData(queryKeys.notifications.counts(), counts);
      qc.invalidateQueries({ queryKey: ["notifications", "page"] });
    },
    onError: (err) => toast.error(err instanceof ApiError ? err.message : "Could not mark as read."),
  });

  // Pages are cursor-based, so a refetch can repeat a row across a page boundary: dedupe by id.
  const seen = new Set<string>();
  const items: Notification[] = [];
  for (const page of query.data?.pages ?? []) {
    for (const n of page.items) {
      if (!seen.has(n.id)) {
        seen.add(n.id);
        items.push(n);
      }
    }
  }

  if (query.isLoading) {
    return (
      <div className="space-y-2">
        <Skeleton className="h-16 w-full" />
        <Skeleton className="h-16 w-full" />
        <Skeleton className="h-16 w-full" />
      </div>
    );
  }
  if (query.isError) {
    return <p className="text-sm text-muted-foreground">Could not load notifications.</p>;
  }
  if (items.length === 0) {
    return (
      <p className="py-10 text-center text-sm text-muted-foreground">
        {unreadOnly ? "Nothing unread here." : EMPTY[category]}
      </p>
    );
  }

  function open(n: Notification) {
    if (!n.read_at) markRead.mutate(n.id);
    if (n.link) router.push(n.link);
  }

  return (
    <div className="space-y-4">
      <ul className="divide-y divide-border/60 border-y border-border/60">
        {items.map((n) => {
          const unread = !n.read_at;
          const deletedProject = !!n.project_id && !n.project_name;
          return (
            <li key={n.id} className="flex items-start gap-3 py-3">
              <span
                className={cn(
                  "mt-2 size-1.5 shrink-0 rounded-full",
                  unread ? SEVERITY_DOT[n.severity] ?? "bg-signal" : "bg-transparent"
                )}
              />
              <button
                type="button"
                onClick={() => open(n)}
                className="min-w-0 flex-1 cursor-pointer text-left"
              >
                <span
                  className={cn(
                    "block text-sm",
                    unread ? "font-medium text-foreground" : "text-muted-foreground"
                  )}
                >
                  {n.title}
                </span>
                {n.body && (
                  <span className="mt-0.5 block whitespace-pre-wrap text-xs text-muted-foreground">
                    {n.body}
                  </span>
                )}
                <span className="mt-1 flex flex-wrap items-center gap-2">
                  {deletedProject ? (
                    <span className="legend text-muted-foreground">Deleted project</span>
                  ) : (
                    n.project_name && <span className="legend text-muted-foreground">{n.project_name}</span>
                  )}
                  <span
                    className="font-mono text-[10px] text-muted-foreground"
                    title={parseDate(n.created_at).toLocaleString()}
                  >
                    {relativeTime(n.created_at)}
                  </span>
                </span>
              </button>
              {n.event === "finding.review_query" && n.link && !deletedProject && (
                <Button
                  size="sm"
                  variant="outline"
                  nativeButton={false}
                  render={<Link href={n.link} onClick={() => unread && markRead.mutate(n.id)} />}
                >
                  Answer
                </Button>
              )}
            </li>
          );
        })}
      </ul>

      {query.hasNextPage && (
        <div className="flex justify-center">
          <Button
            variant="outline"
            size="sm"
            onClick={() => query.fetchNextPage()}
            disabled={query.isFetchingNextPage}
          >
            {query.isFetchingNextPage ? "Loading…" : "Load more"}
          </Button>
        </div>
      )}
    </div>
  );
}
