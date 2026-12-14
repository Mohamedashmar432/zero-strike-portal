import { apiFetch } from "./client";
import type { FindingReview } from "./vulnerabilities";

// backend/app/schemas/review_thread.py -- the admin <-> requester conversation on one review.
export type ReviewMessage = {
  id: string;
  author_side: "admin" | "requester";
  author_name: string | null;
  author_email: string | null;
  body: string;
  created_at: string;
};

export type ReviewThread = {
  review_id: string | null;
  status: string | null;
  awaiting: "requester" | "admin" | null;
  /** Computed by the server with the POST's own rules. */
  can_post: boolean;
  post_as: "admin" | "requester" | null;
  messages: ReviewMessage[];
  earlier: { review_id: string; messages: ReviewMessage[] }[];
};

export const MAX_MESSAGE_CHARS = 4000;

/**
 * Query key for a finding's thread. Same shape as the `projects.reviewThread` key the plan assigns to
 * query-keys.ts (WP3 owns that file); defined locally so this module does not depend on it landing first.
 */
export const reviewThreadKey = (projectId: string, vulnerabilityId: string) =>
  ["projects", projectId, "vulnerabilities", vulnerabilityId, "review-thread"] as const;

export function getReviewThread(projectId: string, vulnerabilityId: string) {
  return apiFetch<ReviewThread>(`/projects/${projectId}/vulnerabilities/${vulnerabilityId}/review/thread`);
}

export function postReviewMessage(projectId: string, vulnerabilityId: string, body: string) {
  return apiFetch<ReviewThread>(`/projects/${projectId}/vulnerabilities/${vulnerabilityId}/review/messages`, {
    method: "POST",
    body: JSON.stringify({ body }),
  });
}

/** POST .../review/extension: the thread after the request, plus the review so the page shows the pending extension. */
export function requestReviewExtension(
  projectId: string,
  vulnerabilityId: string,
  body: { days: number; justification: string }
) {
  return apiFetch<ReviewThread & { review: FindingReview }>(
    `/projects/${projectId}/vulnerabilities/${vulnerabilityId}/review/extension`,
    { method: "POST", body: JSON.stringify(body) }
  );
}
