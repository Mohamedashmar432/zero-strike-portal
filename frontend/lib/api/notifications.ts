import { apiFetch } from "./client";

export type NotificationCategory = "project" | "portal" | "scanner";

export const NOTIFICATION_CATEGORIES: readonly NotificationCategory[] = ["project", "portal", "scanner"];

export const CATEGORY_LABEL: Record<NotificationCategory, string> = {
  project: "Project",
  portal: "Portal updates",
  scanner: "Scanner updates",
};

export interface Notification {
  id: string;
  event: string;
  category: NotificationCategory;
  title: string;
  body: string;
  severity: "info" | "success" | "warning" | "error";
  project_id: string | null;
  /** Null for a deleted project: the UI must not link to it. */
  project_name: string | null;
  link: string | null;
  read_at: string | null;
  created_at: string;
}

export interface UnreadCounts {
  unread_count: number;
  unread_by_category: Partial<Record<NotificationCategory, number>>;
}

export interface NotificationList extends UnreadCounts {
  items: Notification[];
  next_cursor: string | null;
}

export interface NotificationEvent {
  key: string;
  label: string;
  description: string;
  /** "admin" events are only ever delivered to portal admins, whatever a user subscribes to. */
  audience: "project" | "admin" | "all";
  category: NotificationCategory;
  emailable: boolean;
  /** Delivered in-app whatever is saved; shown as "Always on", not toggleable. */
  always_in_app: boolean;
}

export interface EmailHealth {
  last_success_at: string | null;
  last_failure_at: string | null;
  last_failure_type: string | null;
}

export interface NotificationPreferences {
  events: NotificationEvent[];
  in_app: string[];
  email: string[];
  /** False until SMTP is configured — email preferences save, but nothing is sent yet. */
  email_delivery_configured: boolean;
  /** Portal admins only (null for everyone else): process-local hint of the last send outcome. */
  email_health?: EmailHealth | null;
}

export interface ListNotificationsParams {
  category?: NotificationCategory;
  unreadOnly?: boolean;
  cursor?: string | null;
  limit?: number;
}

export function listNotifications(params: ListNotificationsParams = {}) {
  const q = new URLSearchParams();
  if (params.category) q.set("category", params.category);
  if (params.unreadOnly) q.set("unread_only", "true");
  if (params.cursor) q.set("cursor", params.cursor);
  q.set("limit", String(params.limit ?? 30));
  return apiFetch<NotificationList>(`/notifications?${q.toString()}`);
}

export function getUnreadCounts() {
  return apiFetch<UnreadCounts>("/notifications/unread-count");
}

/** Neither argument marks everything read; `category` scopes it to one tab. */
export function markNotificationsRead(target: { notificationId?: string; category?: NotificationCategory } = {}) {
  return apiFetch<UnreadCounts>("/notifications/read", {
    method: "POST",
    body: JSON.stringify({
      notification_id: target.notificationId ?? null,
      category: target.category ?? null,
    }),
  });
}

export function getNotificationPreferences() {
  return apiFetch<NotificationPreferences>("/notifications/preferences");
}

export function updateNotificationPreferences(payload: { in_app?: string[]; email?: string[] }) {
  return apiFetch<NotificationPreferences>("/notifications/preferences", {
    method: "PUT",
    body: JSON.stringify(payload),
  });
}

/** Parse the `?tab=` value; anything unknown falls back to the default tab. */
export function parseCategory(value: string | null | undefined): NotificationCategory {
  return NOTIFICATION_CATEGORIES.find((c) => c === value) ?? "project";
}

/** Unread count for one tab (a missing key means zero). */
export function unreadFor(counts: UnreadCounts | undefined, category: NotificationCategory): number {
  return counts?.unread_by_category?.[category] ?? 0;
}
