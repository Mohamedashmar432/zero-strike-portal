"use client";

import { Hourglass, Timer, Undo2 } from "lucide-react";
import { useState } from "react";
import { RelativeTime } from "@/components/common/relative-time";
import { ExtensionRequestDialog } from "@/components/vulnerabilities/extension-request-dialog";
import {
  ReviewDecisionDialog,
  type DecisionMode,
  type DecisionTarget,
} from "@/components/vulnerabilities/review-decision-dialog";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import type { FindingReview } from "@/lib/api/vulnerabilities";
import {
  REVIEW_KIND_LABELS,
  REVIEW_STATUS_LABELS,
  REVIEW_TONE,
  daysLeft,
  daysLeftLabel,
  extensionHistoryLine,
  extensionPendingLine,
  pendingExtension,
  reviewHeadline,
  roleLabel,
} from "@/lib/review-labels";
import { cn } from "@/lib/utils";

function Field({ label, children }: { label: string; children: React.ReactNode }) {
  return (
    <div className="min-w-0 space-y-1">
      <dt className="legend text-muted-foreground">{label}</dt>
      <dd className="text-sm text-foreground [overflow-wrap:anywhere]">{children}</dd>
    </div>
  );
}

const OPEN: FindingReview["status"][] = ["pending", "provisional", "in_review"];

/**
 * "Exemption request": who asked, in what role, when, the full justification, where it stands and (for a
 * risk) the remediation due date and until when it is accepted. Replaces the one-line banner. The requester,
 * a project owner or an admin can request more time; admins also get accept / reject / revoke / shorten here
 * and decide an extension, through the same dialog as the admin queue.
 */
export function ReviewPanel({
  review,
  vulnerabilityId,
  ruleName,
  message,
  isAdmin,
  projectId,
  canRequestMoreTime = false,
}: {
  review: FindingReview;
  vulnerabilityId: string;
  ruleName: string | null;
  message: string | null;
  isAdmin: boolean;
  projectId?: string;
  /** Requester, project owner or portal admin; the server enforces the same rule. */
  canRequestMoreTime?: boolean;
}) {
  const [extensionOpen, setExtensionOpen] = useState(false);
  const [mode, setMode] = useState<DecisionMode>("decide");
  const [open, setOpen] = useState(false);
  const target: DecisionTarget | null = open ? { vulnerabilityId, ruleName, message, review } : null;
  const act = (m: DecisionMode) => {
    setMode(m);
    setOpen(true);
  };

  const isRisk = review.kind === "accepted_risk";
  const eta = review.exempt ? review.expires_at : (review.requested_expires_at ?? review.expires_at);
  const left = daysLeft(eta);
  const lapsing = review.exempt && left !== null && left > 0 && left <= 7;
  const isOpen = OPEN.includes(review.status);
  const pendingExt = pendingExtension(review);
  const pendingLine = extensionPendingLine(review);
  const decidedExtensions = (review.extension_history ?? []).filter((e) => e.status !== "pending");
  const approvedCount = decidedExtensions.filter((e) => e.status === "approved").length;
  // Only an exempt or still-open accepted risk can be given more time; the server holds the real rules.
  const headroom = review.extension_max_days;
  const mayAsk =
    canRequestMoreTime && !!projectId && isRisk && (isOpen || review.status === "accepted" || review.exempt);
  const canAskMoreTime =
    mayAsk && !pendingExt && approvedCount < 3 && (headroom === undefined || (headroom !== null && headroom > 0));
  const moreTimeNote = mayAsk && !canAskMoreTime && !pendingExt ? (review.extension_unavailable_reason ?? null) : null;

  return (
    <Card>
      <CardHeader>
        <CardTitle>Exemption request</CardTitle>
      </CardHeader>
      <CardContent className="space-y-4">
        <p role="status" className={cn("rounded-sm border-l-2 px-3 py-2 text-sm font-medium", REVIEW_TONE[review.status])}>
          <span className="font-mono text-[11px] uppercase tracking-[0.08em]">{REVIEW_STATUS_LABELS[review.status]}</span>
          <span className="ml-2 [overflow-wrap:anywhere]">{reviewHeadline(review)}</span>
        </p>

        <dl className="grid gap-4 sm:grid-cols-2 lg:grid-cols-3">
          <Field label="Requested by">
            <span className="block [overflow-wrap:anywhere]">{review.requested_by_name ?? review.requested_by_email ?? "A member"}</span>
            {review.requested_by_name && review.requested_by_email && (
              <span className="block font-mono text-xs text-muted-foreground [overflow-wrap:anywhere]">{review.requested_by_email}</span>
            )}
            <span className="legend mt-1 inline-block rounded-sm border-l-2 border-border px-1.5 py-0.5 text-muted-foreground">
              {roleLabel(review.requested_by_project_role)}
            </span>
          </Field>
          <Field label="Requested">
            <span className="block">{new Date(review.requested_at).toLocaleString()}</span>
            <RelativeTime iso={review.requested_at} className="text-xs text-muted-foreground" />
          </Field>
          <Field label="Kind">{REVIEW_KIND_LABELS[review.kind]}</Field>
          <Field label="File">
            <span className="font-mono text-xs [overflow-wrap:anywhere]">{review.file_path}</span>
          </Field>
          {isRisk && eta && (
            <Field label={review.exempt ? "Risk accepted until" : "Remediation due date"}>
              <span className="block">{new Date(eta).toLocaleDateString()}</span>
              <span className={cn("text-xs", lapsing ? "text-severity-medium" : "text-muted-foreground")}>
                {daysLeftLabel(eta)}
              </span>
            </Field>
          )}
          {isRisk && !eta && review.status === "accepted" && <Field label="Risk accepted until">No end date</Field>}
          {isRisk && review.exempt && review.requested_expires_at && eta !== review.requested_expires_at && (
            <Field label="Remediation due date">{new Date(review.requested_expires_at).toLocaleDateString()}</Field>
          )}
          {review.reviewed_at && (
            <Field label="Decided by">
              <span className="block">{review.reviewed_by_name ?? review.reviewed_by_email ?? "An admin"}</span>
              <RelativeTime iso={review.reviewed_at} className="text-xs text-muted-foreground" />
            </Field>
          )}
        </dl>

        <div className="space-y-1">
          <h3 className="legend text-muted-foreground">Justification</h3>
          <p className="whitespace-pre-wrap border-l-2 border-border pl-3 text-sm leading-relaxed text-foreground [overflow-wrap:anywhere]">
            {review.request_comment}
          </p>
        </div>

        {pendingLine && (
          <div className="space-y-1">
            <p role="status" className="rounded-sm border-l-2 border-status-progress bg-status-progress-tint px-3 py-2 text-sm text-status-progress">
              {pendingLine}
            </p>
            {pendingExt && (
              <p className="whitespace-pre-wrap border-l-2 border-border pl-3 text-sm leading-relaxed text-foreground [overflow-wrap:anywhere]">
                {pendingExt.justification}
              </p>
            )}
          </div>
        )}

        {decidedExtensions.length > 0 && (
          <ul className="space-y-0.5 text-xs text-muted-foreground">
            {decidedExtensions.map((e) => (
              <li key={e.id}>{extensionHistoryLine(e)}</li>
            ))}
          </ul>
        )}

        {review.review_comment && (
          <div className="space-y-1">
            <h3 className="legend text-muted-foreground">Admin comment</h3>
            <p className="whitespace-pre-wrap border-l-2 border-border pl-3 text-sm leading-relaxed text-foreground [overflow-wrap:anywhere]">
              {review.review_comment}
            </p>
          </div>
        )}

        {moreTimeNote && <p className="text-xs text-muted-foreground">{moreTimeNote}</p>}

        {(canAskMoreTime || (isAdmin && (isOpen || review.status === "accepted" || (isRisk && review.exempt)))) && (
          <div className="flex flex-wrap gap-2 border-t border-border pt-3">
            {canAskMoreTime && (
              <Button variant="outline" onClick={() => setExtensionOpen(true)}>
                <Hourglass /> Request more time
              </Button>
            )}
            {isAdmin && pendingExt && (
              <Button onClick={() => act("extension")}>Decide extension</Button>
            )}
            {isAdmin && (<>
            {isOpen && <Button onClick={() => act("decide")}>Accept or reject</Button>}
            {review.status === "accepted" && (
              <Button variant="outline" onClick={() => act("revoke")}>
                <Undo2 /> Revoke
              </Button>
            )}
            {isRisk && review.exempt && (
              <Button variant="outline" onClick={() => act("shorten")}>
                <Timer /> Shorten acceptance
              </Button>
            )}
            </>)}
          </div>
        )}
      </CardContent>
      <ReviewDecisionDialog target={target} mode={mode} onClose={() => setOpen(false)} />
      {projectId && (
        <ExtensionRequestDialog
          projectId={projectId}
          vulnerabilityId={vulnerabilityId}
          maxDays={review.extension_max_days}
          currentEnd={eta}
          open={extensionOpen}
          onOpenChange={setExtensionOpen}
        />
      )}
    </Card>
  );
}
