"use client";

import { useMutation, useQueryClient } from "@tanstack/react-query";
import { Check, Hourglass, Timer, Undo2, X } from "lucide-react";
import { useState } from "react";
import { toast } from "sonner";
import { Button } from "@/components/ui/button";
import {
  Dialog,
  DialogBody,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from "@/components/ui/dialog";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Segmented } from "@/components/ui/segmented";
import { Textarea } from "@/components/ui/textarea";
import { ApiError } from "@/lib/api/client";
import {
  decideFindingReview,
  decideFindingReviewExtension,
  revokeFindingReview,
  shortenFindingReviewEta,
} from "@/lib/api/finding-reviews";
import type { FindingReview } from "@/lib/api/vulnerabilities";
import { REVIEW_KIND_LABELS, daysLeft, daysLeftLabel, pendingExtension, roleLabel } from "@/lib/review-labels";

export type DecisionMode = "decide" | "revoke" | "shorten" | "extension";

type ExtensionChoice = "leave" | "approve" | "reject";

/** What the dialog needs about one review; both the admin queue row and the detail page can supply it. */
export type DecisionTarget = {
  vulnerabilityId: string;
  ruleName: string | null;
  message: string | null;
  review: FindingReview;
  /**
   * Who asked. The admin queue carries this on the item, not inside `review`, so that caller passes it here;
   * when omitted the dialog reads it off `review` (the detail panel). A `role` of null means the backend says
   * the requester is no longer a member; undefined means unknown and shows no role.
   */
  requester?: {
    name: string | null;
    email: string | null;
    role: FindingReview["requested_by_project_role"] | undefined;
  };
};

const ACCEPT_TOAST = "Accepted. The next CI run reports this finding but no longer counts it.";

/**
 * Accept / reject / revoke / shorten / decide-extension for one review. One component for the admin queue and the
 * finding's detail page so the copy and the refusal handling cannot drift. Every server refusal (403
 * self-approval, 409 closed or lapsed, 422 "never extend") is shown verbatim as a toast.
 */
export function ReviewDecisionDialog({
  target,
  mode,
  onClose,
}: {
  target: DecisionTarget | null;
  mode: DecisionMode;
  onClose: () => void;
}) {
  const qc = useQueryClient();
  const [comment, setComment] = useState("");
  const [shortenTo, setShortenTo] = useState("");
  const [extChoice, setExtChoice] = useState<ExtensionChoice>("leave");
  const [granted, setGranted] = useState("");
  const review = target?.review;
  const ext = pendingExtension(review);
  const requestedDays = ext?.requested_days ?? 1;
  // Approve may grant fewer days than asked, never more; blank means everything that was asked.
  const grantedValid =
    granted.trim() === "" ||
    (Number.isInteger(Number(granted)) && Number(granted) >= 1 && Number(granted) <= requestedDays);
  const grantedDays = granted.trim() === "" ? undefined : Number(granted);
  const isRisk = review?.kind === "accepted_risk";
  const requesterName = target?.requester ? target.requester.name : review?.requested_by_name;
  const requesterEmail = target?.requester ? target.requester.email : review?.requested_by_email;
  const requesterRole = target?.requester ? target.requester.role : review?.requested_by_project_role;
  // While not yet accepted the date shown is the remediation due date; once exempt it is the risk accepted until date.
  const currentEta = review ? (review.exempt ? review.expires_at : (review.requested_expires_at ?? review.expires_at)) : null;
  const left = daysLeft(currentEta);
  const maxShorten = left !== null ? Math.max(1, left - 1) : 365;
  const shortenValid =
    shortenTo.trim() !== "" &&
    Number.isInteger(Number(shortenTo)) &&
    Number(shortenTo) >= 1 &&
    Number(shortenTo) <= maxShorten;
  const optionalShortenValid = !shortenTo.trim() || shortenValid;

  function finish(message: string) {
    toast.success(message);
    setComment("");
    setShortenTo("");
    setExtChoice("leave");
    setGranted("");
    qc.invalidateQueries({ queryKey: ["admin", "finding-reviews"] });
    qc.invalidateQueries({ queryKey: ["projects"] });
    onClose();
  }
  const onError = (err: unknown) =>
    toast.error(err instanceof ApiError ? err.message : "Could not record the decision.");

  const decide = useMutation({
    mutationFn: (accept: boolean) =>
      decideFindingReview(target!.vulnerabilityId, {
        decision: accept ? "accept" : "reject",
        ...(comment.trim() ? { comment: comment.trim() } : {}),
        ...(accept && isRisk && shortenTo.trim() ? { expires_in_days: Number(shortenTo) } : {}),
        // A request that arrived with extra time can be decided in the same step; "leave" keeps it pending.
        ...(accept && ext && extChoice !== "leave"
          ? {
              extension_decision: extChoice,
              ...(extChoice === "approve" && grantedDays ? { extension_granted_days: grantedDays } : {}),
            }
          : {}),
      }),
    onSuccess: (r) =>
      finish(r.review.status === "accepted" ? ACCEPT_TOAST : "Rejected. The finding keeps blocking CI."),
    onError,
  });
  const revoke = useMutation({
    mutationFn: () => revokeFindingReview(target!.vulnerabilityId, comment.trim()),
    onSuccess: () => finish("Revoked. The finding blocks CI again from the next run."),
    onError,
  });
  const shorten = useMutation({
    mutationFn: () =>
      shortenFindingReviewEta(target!.vulnerabilityId, {
        expires_in_days: Number(shortenTo),
        ...(comment.trim() ? { comment: comment.trim() } : {}),
      }),
    onSuccess: () => finish("Risk acceptance shortened. CI counts this finding again after the new date."),
    onError,
  });
  const decideExt = useMutation({
    mutationFn: (approve: boolean) =>
      decideFindingReviewExtension(target!.vulnerabilityId, {
        decision: approve ? "approve" : "reject",
        ...(approve && grantedDays ? { granted_days: grantedDays } : {}),
        ...(comment.trim() ? { comment: comment.trim() } : {}),
      }),
    onSuccess: (_r, approve) =>
      finish(approve ? "Extra time approved. The end date moved." : "Request for more time rejected. The end date is unchanged."),
    onError,
  });
  const busy = decide.isPending || revoke.isPending || shorten.isPending || decideExt.isPending;

  const title =
    mode === "revoke"
      ? "Revoke exemption"
      : mode === "shorten"
        ? "Shorten acceptance"
        : mode === "extension"
          ? "Decide request for more time"
          : `Review ${review ? REVIEW_KIND_LABELS[review.kind].toLowerCase() : ""} request`;
  const description =
    mode === "revoke"
      ? "The finding blocks CI again from the next run."
      : mode === "shorten"
        ? "The finding blocks CI again after the new date."
        : null;
  const commentHint =
    mode === "decide" ? "Required to reject. Shown to the requester."
      : mode === "revoke" ? "Required."
        : mode === "extension" ? "Required to reject."
          : "Optional.";

  return (
    <Dialog
      open={target !== null}
      onOpenChange={(o) => {
        if (!o) {
          setComment("");
          setShortenTo("");
          setExtChoice("leave");
          setGranted("");
          onClose();
        }
      }}
    >
      <DialogContent size="lg">
        <DialogHeader>
          <DialogTitle>{title}</DialogTitle>
          {description && <DialogDescription>{description}</DialogDescription>}
        </DialogHeader>

        {target && review && (
          <DialogBody>
            <div className="min-w-0 space-y-1 rounded-sm border-l-2 border-border bg-muted/40 px-3 py-2">
              <p className="text-sm font-semibold text-foreground">{target.ruleName ?? "Finding"}</p>
              <p className="font-mono text-xs text-muted-foreground [overflow-wrap:anywhere]">{review.file_path}</p>
              <p className="pt-1 text-xs text-muted-foreground">
                Reason from {requesterName ?? requesterEmail ?? "the requester"}
                {requesterRole !== undefined && <> ({roleLabel(requesterRole)})</>}
              </p>
              <p className="whitespace-pre-wrap text-sm leading-relaxed text-foreground [overflow-wrap:anywhere]">
                {review.request_comment}
              </p>
              {isRisk && currentEta && (
                <p className="pt-1 text-xs text-muted-foreground">
                  {review.exempt ? "Accepted until" : "Due"} {new Date(currentEta).toLocaleDateString()} (
                  {daysLeftLabel(currentEta)})
                </p>
              )}
            </div>

            {ext && (mode === "extension" || mode === "decide") && (
              <div className="min-w-0 space-y-3 rounded-sm border-l-2 border-status-progress bg-status-progress-tint px-3 py-3">
                <p className="text-sm font-semibold text-foreground">
                  Asks for {ext.requested_days} more {ext.requested_days === 1 ? "day" : "days"}
                </p>
                <p className="whitespace-pre-wrap text-sm leading-relaxed text-foreground [overflow-wrap:anywhere]">
                  {ext.justification}
                </p>
                {mode === "decide" && (
                  <div className="space-y-1.5">
                    <Label>Extra time</Label>
                    <Segmented
                      ariaLabel="Extra time"
                      value={extChoice}
                      onChange={setExtChoice}
                      options={[
                        { value: "leave", label: "Decide later" },
                        { value: "approve", label: "Approve" },
                        { value: "reject", label: "Reject" },
                      ]}
                    />
                  </div>
                )}
                {(mode === "extension" || extChoice === "approve") && (
                  <div className="space-y-1.5">
                    <Label htmlFor="review-granted">Days to grant</Label>
                    <Input
                      id="review-granted"
                      type="number"
                      inputMode="numeric"
                      min={1}
                      max={requestedDays}
                      value={granted}
                      onChange={(e) => setGranted(e.target.value)}
                      aria-invalid={!grantedValid}
                      className="w-full sm:w-40 no-spinner"
                    />
                    <p className="text-xs text-muted-foreground">
                      Up to {requestedDays}. Blank grants {requestedDays}.
                    </p>
                    {!grantedValid && (
                      <p role="alert" className="text-xs text-destructive">
                        Grant 1 to {requestedDays} days.
                      </p>
                    )}
                  </div>
                )}
              </div>
            )}

            {isRisk && mode !== "revoke" && mode !== "extension" && (
              <div className="space-y-1.5">
                <Label htmlFor="review-shorten">
                  {mode === "shorten" ? "New end (days from today)" : "Shorten to (days from today)"}
                </Label>
                <Input
                  id="review-shorten"
                  type="number"
                  inputMode="numeric"
                  min={1}
                  max={maxShorten}
                  value={shortenTo}
                  onChange={(e) => setShortenTo(e.target.value)}
                  aria-invalid={mode === "shorten" ? !shortenValid && shortenTo !== "" : !optionalShortenValid}
                  className="w-full sm:w-40 no-spinner"
                />
                <p className="text-xs text-muted-foreground">
                  {mode === "shorten" ? `1 to ${maxShorten}.` : `Optional. 1 to ${maxShorten}.`}
                </p>
                {shortenTo !== "" && !shortenValid && (
                  <p role="alert" className="text-xs text-destructive">
                    Enter 1 to {maxShorten} days.
                  </p>
                )}
              </div>
            )}

            <div className="space-y-1.5">
              <Label htmlFor="review-comment">Comment</Label>
              <Textarea
                id="review-comment"
                value={comment}
                onChange={(e) => setComment(e.target.value)}
                className="min-h-24 w-full"
              />
              <p className="text-xs text-muted-foreground">{commentHint}</p>
            </div>
          </DialogBody>
        )}

        <DialogFooter>
          <Button variant="outline" onClick={onClose}>
            Cancel
          </Button>
          {mode === "revoke" ? (
            <Button variant="destructive" disabled={busy || !comment.trim()} onClick={() => revoke.mutate()}>
              <Undo2 /> {revoke.isPending ? "Saving…" : "Revoke"}
            </Button>
          ) : mode === "shorten" ? (
            <Button disabled={busy || !shortenValid} onClick={() => shorten.mutate()}>
              <Timer /> {shorten.isPending ? "Saving…" : "Shorten acceptance"}
            </Button>
          ) : mode === "extension" ? (
            <>
              <Button variant="destructive" disabled={busy || !comment.trim()} onClick={() => decideExt.mutate(false)}>
                <X /> Reject
              </Button>
              <Button disabled={busy || !grantedValid} onClick={() => decideExt.mutate(true)}>
                <Hourglass /> {decideExt.isPending ? "Saving…" : "Approve"}
              </Button>
            </>
          ) : (
            <>
              <Button variant="destructive" disabled={busy || !comment.trim()} onClick={() => decide.mutate(false)}>
                <X /> Reject
              </Button>
              <Button
                disabled={busy || !optionalShortenValid || (extChoice === "approve" && !grantedValid)}
                onClick={() => decide.mutate(true)}
              >
                <Check /> {decide.isPending ? "Saving…" : "Accept"}
              </Button>
            </>
          )}
        </DialogFooter>
      </DialogContent>
    </Dialog>
  );
}
