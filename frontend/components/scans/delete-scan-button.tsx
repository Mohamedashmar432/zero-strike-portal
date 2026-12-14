"use client";

import { useMutation, useQueryClient } from "@tanstack/react-query";
import { Trash2 } from "lucide-react";
import { useState } from "react";
import { toast } from "sonner";
import { Button } from "@/components/ui/button";
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from "@/components/ui/dialog";
import { ApiError } from "@/lib/api/client";
import { queryKeys } from "@/lib/api/query-keys";
import { deleteScan, type Scan } from "@/lib/api/scans";
import { useAuth } from "@/providers/auth-provider";

/** Portal admins only (renders nothing for anyone else): delete one scan in any state, after a confirm. */
export function DeleteScanButton({
  scan,
  iconOnly = false,
  onDeleted,
}: {
  scan: Pick<Scan, "id" | "project_id" | "status" | "scan_type" | "branch">;
  iconOnly?: boolean;
  onDeleted?: () => void;
}) {
  const { user } = useAuth();
  const queryClient = useQueryClient();
  const [open, setOpen] = useState(false);

  const remove = useMutation({
    mutationFn: () => deleteScan(scan.id),
    onSuccess: () => {
      toast.success("Scan deleted");
      setOpen(false);
      // Not removeQueries on the scan's own detail: while its page is still mounted that refetches the
      // now-deleted scan (a 404) before onDeleted navigates away. The project prefix covers its scan list, history, stats and vulnerability counts.
      queryClient.invalidateQueries({ queryKey: queryKeys.projects.detail(scan.project_id) });
      onDeleted?.();
    },
    // 409s say why (running cloud scan, legal hold, Auto-Fix job in progress) -- show that text.
    onError: (err) => toast.error(err instanceof ApiError ? err.message : "Failed to delete the scan"),
  });

  if (user?.role !== "admin") return null;

  return (
    <>
      <Button
        variant="destructive"
        size={iconOnly ? "icon-sm" : "default"}
        aria-label="Delete scan"
        title="Delete scan (portal admins only)"
        onClick={() => setOpen(true)}
      >
        <Trash2 />
        {!iconOnly && "Delete"}
      </Button>
      <Dialog open={open} onOpenChange={setOpen}>
        <DialogContent size="sm">
          <DialogHeader>
            <DialogTitle>Delete this scan?</DialogTitle>
            <DialogDescription>
              This {scan.status} {scan.scan_type === "cicd" ? "CI/CD" : "cloud"} scan
              {scan.branch ? ` of ${scan.branch}` : ""} is removed with its findings, report and AI results. This
              cannot be undone. Vulnerabilities seen in other scans are kept, and accepted reviews and comments
              are never deleted. The deletion is recorded in the audit log.
            </DialogDescription>
          </DialogHeader>
          <DialogFooter>
            <Button variant="outline" onClick={() => setOpen(false)}>
              Cancel
            </Button>
            <Button variant="destructive" disabled={remove.isPending} onClick={() => remove.mutate()}>
              {remove.isPending ? "Deleting…" : "Delete scan"}
            </Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>
    </>
  );
}
