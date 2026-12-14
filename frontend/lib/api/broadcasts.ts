import { ApiError, apiFetch } from "./client";

// Admin Broadcast center (backend: routers/admin_broadcasts.py). A broadcast is drafted, previewed
// and only then sent through `approve`, which needs the exact recipient counts the admin confirmed.

export type BroadcastKind = "manual" | "portal_release" | "scanner_release" | "rule_pack";
export type BroadcastStatus = "draft" | "sending" | "sent" | "partially_failed" | "rejected";
export type BroadcastChannel = "in_app" | "email";
export type AudienceType = "all" | "admins" | "projects" | "test";

export interface BroadcastAudience {
  type: AudienceType;
  project_ids: string[];
  test_user_ids: string[];
}

export interface BroadcastCounts {
  in_app_delivered: number;
  email_sent: number;
  email_failed: number;
  email_not_configured: number;
  email_opted_out: number;
  email_unknown: number;
}

export interface Broadcast {
  id: string;
  kind: BroadcastKind;
  status: BroadcastStatus;
  revision: number;
  title: string;
  body: string;
  link: string | null;
  severity: "info" | "warning";
  channels: BroadcastChannel[];
  audience: BroadcastAudience;
  source: { version?: string; previous_version?: string | null } & Record<string, unknown>;
  created_by_user_id: string | null;
  created_by_name: string | null;
  created_at: string;
  updated_at: string;
  approved_by_name: string | null;
  approved_at: string | null;
  confirmed_counts: { in_app?: number; email?: number } | null;
  rejected_by_name: string | null;
  rejected_at: string | null;
  reject_reason: string | null;
  sent_at: string | null;
  counts: BroadcastCounts;
}

export interface BroadcastList {
  items: Broadcast[];
  next_cursor: string | null;
  draft_count: number;
}

export interface BroadcastPreview {
  in_app: number;
  email: number;
  email_configured: boolean;
  opted_out_email: number;
  by_role: { admin: number; user: number; auditor: number };
  rule: string;
  live_allowed: boolean;
}

export type DeliveryStatus = "pending" | "claimed" | "sent" | "failed" | "not_configured" | "opted_out" | "unknown";

export interface Delivery {
  user_name: string | null;
  user_email_masked: string | null;
  channel: BroadcastChannel;
  status: DeliveryStatus;
  error_type: string | null;
  updated_at: string;
}

export interface DeliveryList {
  items: Delivery[];
  next_cursor: string | null;
  /** Over the whole broadcast (ignores the filters): {channel: {status: n}}. */
  counts: Record<string, Record<string, number>>;
}

export interface BroadcastInput {
  title: string;
  body: string;
  link: string | null;
  severity: "info" | "warning";
  channels: BroadcastChannel[];
  audience: BroadcastAudience;
}

/** The safe default: a test audience of only the acting admin. Nothing else is ever pre-selected. */
export const DEFAULT_AUDIENCE: BroadcastAudience = { type: "test", project_ids: [], test_user_ids: [] };

export const MAX_TEST_ACCOUNTS = 5;
export const MAX_AUDIENCE_PROJECTS = 20;
/** At or below this many recipients a checkbox confirms; above it the admin types the number. */
export const TYPED_CONFIRMATION_ABOVE = 10;

export const KIND_LABEL: Record<BroadcastKind, string> = {
  manual: "Manual",
  portal_release: "Portal release",
  scanner_release: "Scanner release",
  rule_pack: "Rule pack",
};

export const STATUS_LABEL: Record<BroadcastStatus, string> = {
  draft: "Draft",
  sending: "Sending",
  sent: "Sent",
  partially_failed: "Partially failed",
  rejected: "Rejected",
};

// "Sent" is shown only for a delivery that really was sent.
export const DELIVERY_STATUS_LABEL: Record<DeliveryStatus, string> = {
  sent: "Sent",
  failed: "Failed",
  not_configured: "Not configured",
  opted_out: "Opted out",
  unknown: "Unknown (not retried)",
  pending: "Pending",
  claimed: "Pending",
};

export const CHANNEL_LABEL: Record<BroadcastChannel, string> = {
  in_app: "In-app notification",
  email: "Email",
};

export function audienceSummary(a: BroadcastAudience): string {
  switch (a.type) {
    case "all":
      return "Everyone (all active, approved accounts)";
    case "admins":
      return "Portal admins";
    case "projects":
      return `Members of ${a.project_ids.length} ${a.project_ids.length === 1 ? "project" : "projects"}`;
    default:
      return a.test_user_ids.length === 0
        ? "Test: only me"
        : `Test: me and ${a.test_user_ids.length} chosen ${a.test_user_ids.length === 1 ? "account" : "accounts"}`;
  }
}

export function isLiveAudience(a: BroadcastAudience): boolean {
  return a.type !== "test";
}

/** People reached: email recipients are a subset of the audience, so the larger channel is the headcount. */
export function recipientTotal(p: Pick<BroadcastPreview, "in_app" | "email">): number {
  return Math.max(p.in_app, p.email);
}

export function needsTypedConfirmation(total: number): boolean {
  return total > TYPED_CONFIRMATION_ABOVE;
}

/** Whether what the admin confirmed matches the counts they were shown. */
export function isConfirmed(total: number, typed: string, checked: boolean): boolean {
  if (needsTypedConfirmation(total)) return typed.trim() === String(total);
  return checked;
}

export function approvePayload(revision: number, p: Pick<BroadcastPreview, "in_app" | "email">) {
  return { revision, confirm_in_app_count: p.in_app, confirm_email_count: p.email };
}

/** The 409 for a changed audience carries a fresh preview next to the message; null for any other error. */
export function previewFromConflict(err: unknown): BroadcastPreview | null {
  if (!(err instanceof ApiError) || err.status !== 409) return null;
  const body = err.body as { preview?: BroadcastPreview } | null;
  return body && typeof body === "object" && body.preview ? body.preview : null;
}

export function isDevGuardRefusal(err: unknown): boolean {
  return err instanceof ApiError && err.status === 409 && /Live broadcasts are off/i.test(err.message);
}

export function listBroadcasts(status: "drafts" | "history", cursor?: string | null, limit = 20) {
  const q = new URLSearchParams({ status, limit: String(limit) });
  if (cursor) q.set("cursor", cursor);
  return apiFetch<BroadcastList>(`/admin/broadcasts?${q.toString()}`);
}

export function createBroadcast(input: BroadcastInput) {
  return apiFetch<Broadcast>("/admin/broadcasts", { method: "POST", body: JSON.stringify(input) });
}

export function getBroadcast(id: string) {
  return apiFetch<Broadcast>(`/admin/broadcasts/${id}`);
}

export function updateBroadcast(id: string, revision: number, input: Partial<BroadcastInput>) {
  return apiFetch<Broadcast>(`/admin/broadcasts/${id}`, {
    method: "PATCH",
    body: JSON.stringify({ revision, ...input }),
  });
}

export function getBroadcastPreview(id: string) {
  return apiFetch<BroadcastPreview>(`/admin/broadcasts/${id}/preview`);
}

/** The only call that can send. The server re-counts and refuses (409) unless the confirmed counts match. */
export function approveBroadcast(id: string, payload: ReturnType<typeof approvePayload>) {
  return apiFetch<Broadcast>(`/admin/broadcasts/${id}/approve`, {
    method: "POST",
    body: JSON.stringify(payload),
  });
}

export function rejectBroadcast(id: string, reason?: string) {
  return apiFetch<Broadcast>(`/admin/broadcasts/${id}/reject`, {
    method: "POST",
    body: JSON.stringify({ reason: reason?.trim() || null }),
  });
}

export function listDeliveries(
  id: string,
  filters: { channel?: BroadcastChannel; status?: string; cursor?: string | null; limit?: number } = {}
) {
  const q = new URLSearchParams({ limit: String(filters.limit ?? 50) });
  if (filters.channel) q.set("channel", filters.channel);
  if (filters.status) q.set("status", filters.status);
  if (filters.cursor) q.set("cursor", filters.cursor);
  return apiFetch<DeliveryList>(`/admin/broadcasts/${id}/deliveries?${q.toString()}`);
}
