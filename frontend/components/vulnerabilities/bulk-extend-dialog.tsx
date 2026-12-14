"use client";

import { useMutation, useQueryClient } from "@tanstack/react-query";
import { Hourglass } from "lucide-react";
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
import { useRiskPolicy } from "@/components/vulnerabilities/risk-eta-field";
import { ApiError } from "@/lib/api/client";
import { BULK_EXTEND_MAX_IDS, bulkExtendFindingReviews, type BulkExtendResult } from "@/lib/api/finding-reviews";

/**
 * Admin: give selected risk acceptances more days in one go (max 100, audited per row). The server reports
 * each row on its own, so a refused one is listed with why and the rest still apply. Refused rows are handed
 * back through `onDone` so the page can keep exactly those selected.
 */
export function BulkExtendDialog({
  ids,
  nameOf,
  open,
  onOpenChange,
  onDone,
}: {
  ids: string[];
  /** Human name for a vulnerability id, for the per-row result list. */
  nameOf: (id: string) => string;
  open: boolean;
  onOpenChange: (open: boolean) => void;
  /** Ids the server refused (empty when every row was extended). */
  onDone: (failedIds: string[]) => void;
}) {
  const qc = useQueryClient();
  const { maxDays } = useRiskPolicy();
  const [days, setDays] = useState("");
  const [comment, setComment] = useState("");
  const [results, setResults] = useState<BulkExtendResult[] | null>(null);
  const n = Number(days);
  const daysOk = days.trim() !== "" && Number.isInteger(n) && n >= 1 && n <= 365;
  const tooMany = ids.length > BULK_EXTEND_MAX_IDS;
  const blockReason = !daysOk
    ? "Extra days: 1 to 365."
    : !comment.trim()
      ? "Comment is required."
      : null;
  const touched = days.trim() !== "" || comment.trim() !== "";

  function reset() {
    setDays("");
    setComment("");
    setResults(null);
  }

  const extend = useMutation({
    mutationFn: () => bulkExtendFindingReviews({ vulnerability_ids: ids, days: n, comment: comment.trim() }),
    onSuccess: (res) => {
      const failed = res.results.filter((r) => !r.ok);
      const ok = res.results.length - failed.length;
      qc.invalidateQueries({ queryKey: ["admin", "finding-reviews"] });
      qc.invalidateQueries({ queryKey: ["projects"] });
      if (failed.length === 0) {
        toast.success(`${ok} risk ${ok === 1 ? "acceptance" : "acceptances"} extended by ${n} ${n === 1 ? "day" : "days"}.`);
        reset();
        onOpenChange(false);
      } else {
        toast.warning(`${ok} extended, ${failed.length} refused. See the list in the dialog.`);
        setResults(res.results);
      }
      onDone(failed.map((f) => f.id));
    },
    onError: (e) => toast.error(e instanceof ApiError ? e.message : "Bulk extension failed."),
  });

  const failed = results?.filter((r) => !r.ok) ?? [];

  return (
    <Dialog
      open={open}
      onOpenChange={(o) => {
        if (!o) reset();
        onOpenChange(o);
      }}
    >
      <DialogContent size="lg">
        <DialogHeader>
          <DialogTitle>Extend {ids.length} risk {ids.length === 1 ? "acceptance" : "acceptances"}</DialogTitle>
          <DialogDescription>Rows the rules refuse are listed; the rest apply.</DialogDescription>
        </DialogHeader>

        <DialogBody>
          <div className="space-y-1.5">
            <Label htmlFor="bulk-extend-days">Extra days</Label>
            <Input
              id="bulk-extend-days"
              type="number"
              inputMode="numeric"
              min={1}
              max={365}
              value={days}
              onChange={(e) => setDays(e.target.value)}
              aria-invalid={days !== "" && !daysOk}
              className="w-full sm:w-40 no-spinner"
            />
            <p className="text-xs text-muted-foreground">Capped per row at the {maxDays}-day limit.</p>
          </div>
          <div className="space-y-1.5">
            <Label htmlFor="bulk-extend-comment">Comment</Label>
            <Textarea
              id="bulk-extend-comment"
              value={comment}
              onChange={(e) => setComment(e.target.value.slice(0, 500))}
              className="min-h-24 w-full"
            />
            <p className="text-xs text-muted-foreground">Required. Shown to each requester.</p>
          </div>
          {tooMany && (
            <p role="alert" className="text-xs text-destructive">
              Select at most {BULK_EXTEND_MAX_IDS} at a time.
            </p>
          )}
          {failed.length > 0 && (
            <div role="alert" className="rounded-sm border-l-2 border-severity-high bg-severity-high-tint px-3 py-2 text-xs">
              <p className="font-medium">{failed.length} not extended. They stay selected.</p>
              <ul className="mt-1 max-h-32 space-y-0.5 overflow-y-auto">
                {failed.map((f) => (
                  <li key={f.id}>
                    <span className="font-semibold">{nameOf(f.id)}</span>
                    <span className="text-muted-foreground">: {f.detail ?? "Refused"}</span>
                  </li>
                ))}
              </ul>
            </div>
          )}
        </DialogBody>

        {touched && blockReason && (
          <p aria-live="polite" className="-mt-2 shrink-0 text-xs text-muted-foreground">
            {blockReason}
          </p>
        )}
        <DialogFooter>
          <Button variant="outline" onClick={() => onOpenChange(false)}>
            Cancel
          </Button>
          <Button
            disabled={!daysOk || !comment.trim() || ids.length === 0 || tooMany || extend.isPending}
            onClick={() => extend.mutate()}
          >
            <Hourglass /> {extend.isPending ? "Extending…" : "Extend"}
          </Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  );
}
