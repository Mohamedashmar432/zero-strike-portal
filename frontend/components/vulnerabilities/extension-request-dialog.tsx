"use client";

import { useMutation, useQueryClient } from "@tanstack/react-query";
import { Timer } from "lucide-react";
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
import { Textarea } from "@/components/ui/textarea";
import { parseExtensionDays, useRiskPolicy } from "@/components/vulnerabilities/risk-eta-field";
import { ApiError } from "@/lib/api/client";
import { requestReviewExtension, reviewThreadKey } from "@/lib/api/review-threads";
import { queryKeys } from "@/lib/api/query-keys";
import { MIN_RISK_COMMENT_CHARS, checkRiskComment } from "@/lib/risk-comment";
import { cn } from "@/lib/utils";

/**
 * "Request more time" on a risk acceptance: extra days and why (40+ characters). Shown to the requester, a
 * project owner or a portal admin; the server enforces that and the caps, and every refusal (409 already
 * pending, 409 extended 3 times, 422 beyond the maximum, 403) is shown verbatim as a toast. A pending request
 * never moves the end date: only a portal admin's approval does.
 */
export function ExtensionRequestDialog({
  projectId,
  vulnerabilityId,
  maxDays,
  currentEnd,
  open,
  onOpenChange,
}: {
  projectId: string;
  vulnerabilityId: string;
  /** Most extra days that can be asked for now, from the server (`extension_max_days`); null/undefined = unknown. */
  maxDays?: number | null;
  /** The date the risk acceptance currently ends. */
  currentEnd?: string | null;
  open: boolean;
  onOpenChange: (open: boolean) => void;
}) {
  const qc = useQueryClient();
  const policy = useRiskPolicy();
  const headroom = maxDays ?? policy.maxDays;
  const limit = policy.maxDays;
  const [days, setDays] = useState("");
  const [why, setWhy] = useState("");
  const parsed = parseExtensionDays(days, headroom);
  const check = checkRiskComment(why);
  const touched = days.trim() !== "" || why.trim() !== "";
  const blockReason =
    parsed === null
      ? `Extra days: 1 to ${headroom}.`
      : check.ok
        ? null
        : why.trim() === ""
          ? "Justification is required."
          : `Justification: ${check.chars} of ${MIN_RISK_COMMENT_CHARS} characters.`;

  function close() {
    setDays("");
    setWhy("");
    onOpenChange(false);
  }

  const request = useMutation({
    mutationFn: () => requestReviewExtension(projectId, vulnerabilityId, { days: parsed!, justification: why.trim() }),
    onSuccess: (res) => {
      // The response is the thread after the request (it carries the new message) plus the review.
      const { review: _review, ...thread } = res;
      void _review;
      qc.setQueryData(reviewThreadKey(projectId, vulnerabilityId), thread);
      qc.invalidateQueries({ queryKey: queryKeys.projects.vulnerability(projectId, vulnerabilityId) });
      qc.invalidateQueries({ queryKey: ["projects", projectId, "risk-acceptances"] });
      qc.invalidateQueries({ queryKey: ["admin", "finding-reviews"] });
      toast.success("Request sent. A portal admin will decide; the end date does not move until then.");
      close();
    },
    onError: (e) => {
      toast.error(e instanceof ApiError ? e.message : "Could not request more time.");
      qc.invalidateQueries({ queryKey: queryKeys.projects.vulnerability(projectId, vulnerabilityId) });
    },
  });

  return (
    <Dialog open={open} onOpenChange={(o) => (o ? onOpenChange(true) : close())}>
      <DialogContent size="lg">
        <DialogHeader>
          <DialogTitle>Request more time</DialogTitle>
          <DialogDescription>The end date moves only if a portal admin approves.</DialogDescription>
        </DialogHeader>

        <DialogBody>
          {currentEnd && (
            <p className="text-sm text-muted-foreground">Currently ends {new Date(currentEnd).toLocaleDateString()}</p>
          )}
          {headroom < 1 ? (
            <p className="text-sm text-muted-foreground">
              No extra time is available: this already ends at the {limit}-day limit.
            </p>
          ) : (
            <>
              <div className="space-y-1.5">
                <Label htmlFor="extension-days">Extra days</Label>
                <Input
                  id="extension-days"
                  type="number"
                  inputMode="numeric"
                  min={1}
                  max={headroom}
                  step={1}
                  value={days}
                  onChange={(e) => setDays(e.target.value)}
                  aria-invalid={days !== "" && parsed === null}
                  className="w-full sm:w-40 no-spinner"
                />
                <p className="text-xs text-muted-foreground">Up to {headroom} days.</p>
              </div>
              <div className="space-y-1.5">
                <Label htmlFor="extension-why">Why more time is needed</Label>
                <Textarea
                  id="extension-why"
                  value={why}
                  onChange={(e) => setWhy(e.target.value)}
                  placeholder="What blocks the fix, and when will it land?"
                  className="min-h-24 w-full"
                />
                <p
                  aria-live="polite"
                  className={cn("font-mono text-[11px]", check.ok ? "text-status-success" : "text-muted-foreground")}
                >
                  {check.chars}/{MIN_RISK_COMMENT_CHARS} characters
                </p>
              </div>
            </>
          )}
        </DialogBody>

        {headroom >= 1 && touched && blockReason && (
          <p aria-live="polite" className="-mt-2 shrink-0 text-xs text-muted-foreground">
            {blockReason}
          </p>
        )}
        <DialogFooter>
          <Button variant="outline" onClick={close}>
            Cancel
          </Button>
          {headroom >= 1 && (
            <Button disabled={parsed === null || !check.ok || request.isPending} onClick={() => request.mutate()}>
              <Timer /> {request.isPending ? "Sending…" : "Request more time"}
            </Button>
          )}
        </DialogFooter>
      </DialogContent>
    </Dialog>
  );
}
