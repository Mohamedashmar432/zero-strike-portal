import type { FindingReview, ReviewStatus, RiskExtension } from "@/lib/api/vulnerabilities";

// Single label/tone map for the seven review statuses (backend ReviewStatus), used by the detail panel,
// the vulnerabilities table chip, the admin queue and the risk tab so the wording cannot drift.
export const REVIEW_STATUS_LABELS: Record<ReviewStatus, string> = {
  pending: "Pending",
  provisional: "Auto-approved",
  in_review: "In review",
  accepted: "Accepted",
  rejected: "Rejected",
  revoked: "Revoked",
  expired: "Expired",
};

export const REVIEW_STATUSES = Object.keys(REVIEW_STATUS_LABELS) as ReviewStatus[];

/** Tint + edge classes (Signal Room tokens) per status. */
export const REVIEW_TONE: Record<ReviewStatus, string> = {
  pending: "border-severity-medium bg-severity-medium-tint text-severity-medium",
  provisional: "border-status-progress bg-status-progress-tint text-status-progress",
  in_review: "border-severity-medium bg-severity-medium-tint text-severity-medium",
  accepted: "border-status-success bg-status-success-tint text-status-success",
  rejected: "border-severity-high bg-severity-high-tint text-severity-high",
  revoked: "border-severity-high bg-severity-high-tint text-severity-high",
  expired: "border-severity-high bg-severity-high-tint text-severity-high",
};

export const REVIEW_KIND_LABELS: Record<FindingReview["kind"], string> = {
  false_positive: "False positive",
  accepted_risk: "Accepted risk",
};

export const PROJECT_ROLE_LABELS = {
  owner: "Owner",
  collaborator: "Collaborator",
  viewer: "Viewer",
  admin: "Portal admin",
} as const;

export function roleLabel(role: FindingReview["requested_by_project_role"]): string {
  return role ? PROJECT_ROLE_LABELS[role] : "No longer a member";
}

/** The sentence under the panel title: what the status means for CI. */
export function reviewHeadline(review: Pick<FindingReview, "status" | "exempt"> & { expires_at?: string | null }): string {
  switch (review.status) {
    case "pending":
      return "Awaiting a portal admin. Still blocks CI.";
    case "provisional":
      return "Auto-approved. Not counted in CI while a portal admin reviews it.";
    case "in_review":
      return review.exempt
        ? "In review: an admin has a question. Still not counted in CI."
        : "In review: an admin has a question. Still blocks CI.";
    case "accepted":
      return review.expires_at
        ? `Accepted until ${new Date(review.expires_at).toLocaleDateString()}. Reported by the scanner, not counted in CI.`
        : "Accepted. Reported by the scanner in this file, but not counted in CI.";
    case "rejected":
      return "Rejected. Blocks CI.";
    case "revoked":
      return "Revoked. Blocks CI again.";
    case "expired":
      return "Risk acceptance ended. Blocks CI again until a new request is accepted.";
  }
}

/** Whole days until an ISO date (rounded up); negative once passed. */
export function daysLeft(iso: string | null | undefined, now: number = Date.now()): number | null {
  if (!iso) return null;
  return Math.ceil((new Date(iso).getTime() - now) / 86_400_000);
}

/** "12 days left", "1 day left", "expired". */
export function daysLeftLabel(iso: string | null | undefined, now?: number): string | null {
  const d = daysLeft(iso, now);
  if (d === null) return null;
  if (d <= 0) return "expired";
  return `${d} ${d === 1 ? "day" : "days"} left`;
}

/** First `max` chars of a justification, with an ellipsis. */
export function excerpt(text: string, max: number): string {
  const t = text.trim();
  return t.length > max ? `${t.slice(0, max).trimEnd()}…` : t;
}

/** The review's pending request for more time, or null. */
export function pendingExtension(review: { extension?: RiskExtension | null } | null | undefined): RiskExtension | null {
  return review?.extension?.status === "pending" ? review.extension : null;
}

/** "Extra time requested: 20 days, waiting for a portal admin. CI still counts this finding again after 3/1/2027 unless it is approved." */
export function extensionPendingLine(
  review: Pick<FindingReview, "exempt" | "expires_at" | "requested_expires_at"> & { extension?: RiskExtension | null }
): string | null {
  const ext = pendingExtension(review);
  if (!ext) return null;
  const end = review.exempt ? review.expires_at : (review.requested_expires_at ?? review.expires_at);
  const days = `${ext.requested_days} ${ext.requested_days === 1 ? "day" : "days"}`;
  return end
    ? `Extra time requested: ${days}, waiting for a portal admin. CI still counts this finding again after ${new Date(end).toLocaleDateString()} unless it is approved.`
    : `Extra time requested: ${days}, waiting for a portal admin.`;
}

/** "Extended by 10 of 20 days on 3/1/2027", "Extra time rejected on ...", "Extra time request lapsed". */
export function extensionHistoryLine(ext: RiskExtension, decidedBy?: string | null): string {
  const when = ext.decided_at ? ` on ${new Date(ext.decided_at).toLocaleDateString()}` : "";
  const by = decidedBy ? ` by ${decidedBy}` : "";
  if (ext.status === "approved") return `Extended by ${ext.granted_days ?? ext.requested_days} of ${ext.requested_days} days${when}${by}`;
  if (ext.status === "rejected") return `Request for ${ext.requested_days} more days rejected${when}${by}`;
  if (ext.status === "lapsed") return `Request for ${ext.requested_days} more days lapsed when the risk acceptance ended`;
  return `Request for ${ext.requested_days} more days is pending`;
}
