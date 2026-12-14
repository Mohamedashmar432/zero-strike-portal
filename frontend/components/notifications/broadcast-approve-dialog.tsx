"use client";

import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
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
import {
  type Broadcast,
  type BroadcastPreview,
  approveBroadcast,
  approvePayload,
  getBroadcastPreview,
  isConfirmed,
  isDevGuardRefusal,
  isLiveAudience,
  needsTypedConfirmation,
  previewFromConflict,
  recipientTotal,
} from "@/lib/api/broadcasts";
import { ApiError } from "@/lib/api/client";
import { queryKeys } from "@/lib/api/query-keys";

/**
 * The count-confirmation step. The admin sees who the broadcast reaches and must confirm the exact
 * number (a checkbox up to 10 people, typing the number above that) before "Send" enables. The
 * confirmed counts are posted back and the server refuses if the audience moved in the meantime.
 */
export function BroadcastApproveDialog({
  broadcast,
  onOpenChange,
}: {
  /** Null closes the dialog. */
  broadcast: Broadcast | null;
  onOpenChange: (open: boolean) => void;
}) {
  const qc = useQueryClient();
  const [checked, setChecked] = useState(false);
  const [typed, setTyped] = useState("");
  // A fresh preview handed back by a 409 replaces the fetched one and clears the confirmation.
  const [override, setOverride] = useState<BroadcastPreview | null>(null);

  const id = broadcast?.id ?? "";
  const fetched = useQuery({
    queryKey: queryKeys.admin.broadcastPreview(id),
    queryFn: () => getBroadcastPreview(id),
    enabled: Boolean(broadcast),
    // The counts must be what the server sees now, never a cached earlier look.
    staleTime: 0,
    gcTime: 0,
  });
  const preview = override ?? fetched.data;

  const approve = useMutation({
    mutationFn: (p: BroadcastPreview) => approveBroadcast(id, approvePayload(broadcast!.revision, p)),
    onSuccess: () => {
      toast.success("Broadcast approved. Delivery has started.");
      qc.invalidateQueries({ queryKey: queryKeys.admin.broadcasts() });
      qc.invalidateQueries({ queryKey: queryKeys.notifications.list() });
      close();
    },
    onError: (err) => {
      const fresh = previewFromConflict(err);
      if (fresh) {
        setOverride(fresh);
        setChecked(false);
        setTyped("");
        toast.error("The audience changed. Review the new counts and confirm again.");
        return;
      }
      if (isDevGuardRefusal(err)) {
        toast.error("Live broadcasts are off in development. Use a test audience.");
        return;
      }
      toast.error(err instanceof ApiError ? err.message : "Could not send the broadcast.");
      qc.invalidateQueries({ queryKey: queryKeys.admin.broadcasts() });
    },
  });

  function close() {
    setChecked(false);
    setTyped("");
    setOverride(null);
    onOpenChange(false);
  }

  const live = broadcast ? isLiveAudience(broadcast.audience) : false;
  const total = preview ? recipientTotal(preview) : 0;
  const blockedByEnvironment = Boolean(preview && live && !preview.live_allowed);
  const emailChosen = broadcast?.channels.includes("email") ?? false;
  const canSend =
    Boolean(preview) && total > 0 && !blockedByEnvironment && isConfirmed(total, typed, checked) && !approve.isPending;

  return (
    <Dialog open={Boolean(broadcast)} onOpenChange={(o) => (o ? undefined : close())}>
      <DialogContent size="lg">
        <DialogHeader>
          <DialogTitle>Review and send</DialogTitle>
          <DialogDescription>{broadcast?.title}</DialogDescription>
        </DialogHeader>

        <DialogBody>
          {fetched.isLoading && !preview && <p className="text-sm text-muted-foreground">Counting recipients…</p>}
          {fetched.isError && !preview && (
            <p className="text-sm text-destructive">Could not count the recipients, so nothing can be sent.</p>
          )}

          {preview && (
            <div className="space-y-4 text-sm">
              <dl className="grid grid-cols-[auto_1fr] gap-x-6 gap-y-1.5">
                <dt className="text-muted-foreground">Audience</dt>
                <dd>{preview.rule}</dd>
                <dt className="text-muted-foreground">In-app</dt>
                <dd>
                  <strong>{preview.in_app}</strong> {preview.in_app === 1 ? "person" : "people"}
                </dd>
                {emailChosen && (
                  <>
                    <dt className="text-muted-foreground">Email</dt>
                    <dd>
                      <strong>{preview.email}</strong> {preview.email === 1 ? "person" : "people"} (
                      {preview.opted_out_email} opted out)
                    </dd>
                  </>
                )}
              </dl>
              {emailChosen && !preview.email_configured && (
                <p className="rounded-sm border border-border/60 p-2 text-xs text-muted-foreground">
                  Email is not configured (no SMTP host). No email will be sent; {preview.email} recipients will be
                  recorded as Not configured.
                </p>
              )}
              {blockedByEnvironment && (
                <p className="rounded-sm border border-destructive/40 p-2 text-xs text-destructive">
                  Live broadcasts are off in this environment. Only test audiences can be sent.
                </p>
              )}

              {total === 0 ? (
                <p className="text-xs text-muted-foreground">
                  This audience has no recipients, so there is nothing to send.
                </p>
              ) : needsTypedConfirmation(total) ? (
                <div className="space-y-1.5">
                  <label htmlFor="bc-confirm-count" className="text-sm font-medium">
                    Type {total} to confirm
                  </label>
                  <Input
                    id="bc-confirm-count"
                    inputMode="numeric"
                    autoComplete="off"
                    value={typed}
                    onChange={(e) => setTyped(e.target.value)}
                    className="w-full no-spinner"
                  />
                </div>
              ) : (
                <label className="flex cursor-pointer items-center gap-2">
                  <input
                    type="checkbox"
                    className="size-4"
                    checked={checked}
                    onChange={(e) => setChecked(e.target.checked)}
                  />
                  I confirm this reaches {total} {total === 1 ? "person" : "people"}
                </label>
              )}
            </div>
          )}
        </DialogBody>

        <DialogFooter>
          <Button variant="outline" onClick={close} disabled={approve.isPending}>
            Cancel
          </Button>
          <Button onClick={() => preview && approve.mutate(preview)} disabled={!canSend}>
            {approve.isPending ? "Sending…" : "Send"}
          </Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  );
}
