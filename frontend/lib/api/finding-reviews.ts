import { apiFetch } from "./client";
import type { FindingKind, FindingLocation, Severity } from "./findings";
import type { FindingReview, ReviewKind, ReviewStatus } from "./vulnerabilities";

// backend/app/schemas/finding_review.py -- the admin queue of requests for a finding to stop
// blocking CI (docs/FINDING_REVIEW.md).
export type FindingReviewItem = {
  vulnerability_id: string;
  project_id: string;
  /** null when the project was deleted since the request: show the id, never link it. */
  project_name: string | null;
  fingerprint: string;
  severity: Severity | null;
  kind_of_finding: FindingKind | null;
  rule_id: string | null;
  rule_name: string | null;
  message: string | null;
  location: FindingLocation | null;
  vulnerability_status: string;
  review: FindingReview;
  requested_by_email: string | null;
  requested_by_name: string | null;
  requested_by_project_role: FindingReview["requested_by_project_role"];
  reviewed_by_email: string | null;
  reviewed_by_name: string | null;
};

export type FindingReviewCounts = {
  pending: number;
  provisional: number;
  in_review: number;
  in_review_awaiting_admin: number;
  /** Risk acceptances with a request for more time waiting on a decision. */
  extension_pending?: number;
};

export type EndingDate = { date: string; count: number };

export type FindingReviewList = {
  items: FindingReviewItem[];
  /** The needs_action total: drives the nav badge. */
  pending_count: number;
  counts: FindingReviewCounts;
  /** Only for status=ending_soon: how many risk acceptances end on each (UTC) date, soonest first. */
  ending_by_date?: EndingDate[] | null;
};

/** `needs_action` is a pseudo-status: pending, auto-approved, and in-review awaiting an admin. */
export type FindingReviewStatusFilter = "needs_action" | "extension_pending" | "ending_soon" | ReviewStatus;

export type FindingReviewKindFilter = ReviewKind | "all";

/** The queue endpoint filters by status only, so the kind filter is applied to the returned page. */
export function filterByKind(items: FindingReviewItem[], kind: FindingReviewKindFilter): FindingReviewItem[] {
  return kind === "all" ? items : items.filter((i) => i.review.kind === kind);
}

export function listFindingReviews(status: FindingReviewStatusFilter, opts: { withinDays?: number } = {}) {
  const qs = status === "ending_soon" && opts.withinDays ? `&within_days=${opts.withinDays}` : "";
  return apiFetch<FindingReviewList>(`/admin/finding-reviews?status=${status}${qs}`);
}

export function decideFindingReview(
  vulnerabilityId: string,
  body: {
    decision: "accept" | "reject";
    comment?: string;
    expires_in_days?: number;
    /** A request that arrived with extra time can be decided in the same step. */
    extension_decision?: "approve" | "reject";
    extension_granted_days?: number;
  }
) {
  return apiFetch<FindingReviewItem>(`/admin/finding-reviews/${vulnerabilityId}/decide`, {
    method: "POST",
    body: JSON.stringify(body),
  });
}

export function revokeFindingReview(vulnerabilityId: string, comment: string) {
  return apiFetch<FindingReviewItem>(`/admin/finding-reviews/${vulnerabilityId}/revoke`, {
    method: "POST",
    body: JSON.stringify({ comment }),
  });
}

/** Shorten only: the server refuses an end later than the current one. Extra time goes through an extension. */
export function shortenFindingReviewEta(vulnerabilityId: string, body: { expires_in_days: number; comment?: string }) {
  return apiFetch<FindingReviewItem>(`/admin/finding-reviews/${vulnerabilityId}/expiry`, {
    method: "POST",
    body: JSON.stringify(body),
  });
}

/** Approve may grant fewer days than asked, never more; reject needs a comment (the server refuses otherwise). */
export function decideFindingReviewExtension(
  vulnerabilityId: string,
  body: { decision: "approve" | "reject"; granted_days?: number; comment?: string }
) {
  return apiFetch<FindingReviewItem>(`/admin/finding-reviews/${vulnerabilityId}/extension/decide`, {
    method: "POST",
    body: JSON.stringify(body),
  });
}

export const BULK_EXTEND_MAX_IDS = 100;

export type BulkExtendResult = { id: string; ok: boolean; detail: string | null; expires_at: string | null };

export function bulkExtendFindingReviews(body: { vulnerability_ids: string[]; days: number; comment: string }) {
  return apiFetch<{ results: BulkExtendResult[] }>("/admin/finding-reviews/bulk-extend", {
    method: "POST",
    body: JSON.stringify(body),
  });
}

/** "Ending soon" looks this many days ahead (the server default; its range is 1-60). */
export const ENDING_SOON_DAYS = 14;

/**
 * Query key for the "Ending soon" view. The plan assigns `admin.findingReviewsEnding(days)` in query-keys.ts to
 * WP3; defined locally so this module does not depend on it landing first. It shares the
 * ["admin", "finding-reviews"] prefix, so the existing invalidations cover it.
 */
export const endingSoonKey = (days: number) => ["admin", "finding-reviews", "ending_soon", days] as const;
