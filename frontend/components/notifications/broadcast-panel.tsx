"use client";

import { useInfiniteQuery, useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { ChevronDown, ChevronRight, Megaphone, Plus } from "lucide-react";
import { Fragment, useState } from "react";
import { toast } from "sonner";
import { ConfirmDialog } from "@/components/common/confirm-dialog";
import { RelativeTime } from "@/components/common/relative-time";
import { BroadcastApproveDialog } from "@/components/notifications/broadcast-approve-dialog";
import { BroadcastEditor } from "@/components/notifications/broadcast-editor";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { Skeleton } from "@/components/ui/skeleton";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import {
  type Broadcast,
  type BroadcastChannel,
  CHANNEL_LABEL,
  DELIVERY_STATUS_LABEL,
  type DeliveryStatus,
  KIND_LABEL,
  STATUS_LABEL,
  audienceSummary,
  listBroadcasts,
  listDeliveries,
  rejectBroadcast,
} from "@/lib/api/broadcasts";
import { ApiError } from "@/lib/api/client";
import { queryKeys } from "@/lib/api/query-keys";

const ANY = "__any__";
const STATUS_FILTERS: DeliveryStatus[] = ["sent", "failed", "not_configured", "opted_out", "unknown", "pending"];

function channelsText(b: Broadcast): string {
  return b.channels.map((c) => CHANNEL_LABEL[c]).join(", ");
}

function DraftCard({
  draft,
  onEdit,
  onReview,
  onReject,
}: {
  draft: Broadcast;
  onEdit: () => void;
  onReview: () => void;
  onReject: () => void;
}) {
  const version = draft.source?.version;
  const previous = draft.source?.previous_version;
  return (
    <div className="rounded-sm border border-border/60 bg-card p-4" data-testid="broadcast-draft">
      <div className="flex flex-wrap items-center gap-2">
        <Badge variant="outline">{KIND_LABEL[draft.kind]}</Badge>
        {draft.severity === "warning" && <Badge variant="outline">Warning</Badge>}
        <h3 className="font-mono text-sm font-semibold">{draft.title}</h3>
      </div>
      {draft.body && <p className="mt-2 whitespace-pre-wrap text-sm text-muted-foreground">{draft.body}</p>}
      {version && (
        <p className="mt-2 font-mono text-xs text-muted-foreground">
          {previous ? `${previous} -> ${version}` : version}
        </p>
      )}
      <p className="mt-2 text-xs text-muted-foreground">
        {audienceSummary(draft.audience)} · {channelsText(draft)} · {draft.created_by_name ?? "System"},{" "}
        <RelativeTime iso={draft.created_at} />
      </p>
      <div className="mt-3 flex flex-wrap gap-2">
        <Button size="sm" variant="outline" onClick={onEdit}>
          Edit
        </Button>
        <Button size="sm" onClick={onReview}>
          Review and send
        </Button>
        <Button size="sm" variant="outline" onClick={onReject}>
          Reject
        </Button>
      </div>
    </div>
  );
}

function Deliveries({ broadcast }: { broadcast: Broadcast }) {
  const [channel, setChannel] = useState<BroadcastChannel | typeof ANY>(ANY);
  const [status, setStatus] = useState<DeliveryStatus | typeof ANY>(ANY);
  const filters = { channel: channel === ANY ? undefined : channel, status: status === ANY ? undefined : status };
  const query = useInfiniteQuery({
    queryKey: queryKeys.admin.broadcastDeliveries(broadcast.id, filters),
    queryFn: ({ pageParam }) => listDeliveries(broadcast.id, { ...filters, cursor: pageParam }),
    initialPageParam: null as string | null,
    getNextPageParam: (last) => last.next_cursor,
  });
  const rows = query.data?.pages.flatMap((p) => p.items) ?? [];
  const counts = query.data?.pages[0]?.counts ?? {};

  return (
    <div className="space-y-3 p-3">
      <div className="flex flex-wrap items-center gap-3">
        <Select value={channel} onValueChange={(v) => setChannel((v as typeof channel) ?? ANY)}>
          <SelectTrigger className="w-44" aria-label="Channel">
            <SelectValue>{channel === ANY ? "All channels" : CHANNEL_LABEL[channel]}</SelectValue>
          </SelectTrigger>
          <SelectContent>
            <SelectItem value={ANY}>All channels</SelectItem>
            {(Object.keys(CHANNEL_LABEL) as BroadcastChannel[]).map((c) => (
              <SelectItem key={c} value={c}>
                {CHANNEL_LABEL[c]}
              </SelectItem>
            ))}
          </SelectContent>
        </Select>
        <Select value={status} onValueChange={(v) => setStatus((v as typeof status) ?? ANY)}>
          <SelectTrigger className="w-48" aria-label="Delivery status">
            <SelectValue>{status === ANY ? "All statuses" : DELIVERY_STATUS_LABEL[status]}</SelectValue>
          </SelectTrigger>
          <SelectContent>
            <SelectItem value={ANY}>All statuses</SelectItem>
            {STATUS_FILTERS.map((s) => (
              <SelectItem key={s} value={s}>
                {DELIVERY_STATUS_LABEL[s]}
              </SelectItem>
            ))}
          </SelectContent>
        </Select>
        <p className="font-mono text-xs text-muted-foreground">
          {Object.entries(counts)
            .map(
              ([ch, byStatus]) =>
                `${CHANNEL_LABEL[ch as BroadcastChannel] ?? ch}: ` +
                Object.entries(byStatus)
                  .map(([s, n]) => `${n} ${DELIVERY_STATUS_LABEL[s as DeliveryStatus] ?? s}`)
                  .join(", ")
            )
            .join(" · ")}
        </p>
      </div>
      {query.isLoading ? (
        <Skeleton className="h-16 w-full" />
      ) : rows.length === 0 ? (
        <p className="text-sm text-muted-foreground">No deliveries match.</p>
      ) : (
        <Table>
          <TableHeader>
            <TableRow>
              <TableHead>Recipient</TableHead>
              <TableHead>Channel</TableHead>
              <TableHead>Result</TableHead>
              <TableHead>Updated</TableHead>
            </TableRow>
          </TableHeader>
          <TableBody>
            {rows.map((d, i) => (
              <TableRow key={`${d.user_email_masked}-${d.channel}-${i}`}>
                <TableCell>
                  {d.user_name ?? "Unknown"}{" "}
                  <span className="text-muted-foreground">{d.user_email_masked}</span>
                </TableCell>
                <TableCell>{CHANNEL_LABEL[d.channel]}</TableCell>
                <TableCell>
                  {DELIVERY_STATUS_LABEL[d.status]}
                  {d.error_type ? <span className="text-muted-foreground"> ({d.error_type})</span> : null}
                </TableCell>
                <TableCell>
                  <RelativeTime iso={d.updated_at} />
                </TableCell>
              </TableRow>
            ))}
          </TableBody>
        </Table>
      )}
      {query.hasNextPage && (
        <Button size="sm" variant="outline" onClick={() => query.fetchNextPage()} disabled={query.isFetchingNextPage}>
          {query.isFetchingNextPage ? "Loading…" : "Load more"}
        </Button>
      )}
    </div>
  );
}

function emailSummary(b: Broadcast): string {
  if (!b.channels.includes("email")) return "Not sent";
  const c = b.counts;
  return [
    `${c.email_sent} sent`,
    `${c.email_failed} failed`,
    `${c.email_not_configured} not configured`,
    `${c.email_opted_out} opted out`,
    `${c.email_unknown} unknown`,
  ].join(" / ");
}

function History() {
  const [open, setOpen] = useState<string | null>(null);
  const query = useInfiniteQuery({
    queryKey: queryKeys.admin.broadcasts("history"),
    queryFn: ({ pageParam }) => listBroadcasts("history", pageParam),
    initialPageParam: null as string | null,
    getNextPageParam: (last) => last.next_cursor,
    // A broadcast that is still sending shows its counts moving.
    refetchInterval: (q) =>
      q.state.data?.pages.some((p) => p.items.some((b) => b.status === "sending")) ? 5000 : false,
  });
  const rows = query.data?.pages.flatMap((p) => p.items) ?? [];

  return (
    <section className="space-y-3">
      <h2 className="font-mono text-sm font-semibold">History</h2>
      {query.isLoading ? (
        <Skeleton className="h-24 w-full" />
      ) : rows.length === 0 ? (
        <p className="text-sm text-muted-foreground">No broadcasts have been sent or rejected yet.</p>
      ) : (
        <Table>
          <TableHeader>
            <TableRow>
              <TableHead />
              <TableHead>Title</TableHead>
              <TableHead>Kind</TableHead>
              <TableHead>Audience</TableHead>
              <TableHead>Approved by</TableHead>
              <TableHead>Status</TableHead>
              <TableHead>In-app delivered</TableHead>
              <TableHead>Email</TableHead>
            </TableRow>
          </TableHeader>
          <TableBody>
            {rows.map((b) => {
              const expanded = open === b.id;
              const hasDeliveries = b.status !== "rejected";
              return (
                <Fragment key={b.id}>
                  <TableRow>
                    <TableCell className="w-8">
                      {hasDeliveries && (
                        <button
                          type="button"
                          aria-label={expanded ? "Hide deliveries" : "Show deliveries"}
                          aria-expanded={expanded}
                          onClick={() => setOpen(expanded ? null : b.id)}
                          className="cursor-pointer text-muted-foreground hover:text-foreground"
                        >
                          {expanded ? <ChevronDown className="size-4" /> : <ChevronRight className="size-4" />}
                        </button>
                      )}
                    </TableCell>
                    <TableCell className="font-medium">{b.title}</TableCell>
                    <TableCell>{KIND_LABEL[b.kind]}</TableCell>
                    <TableCell>{audienceSummary(b.audience)}</TableCell>
                    <TableCell>
                      {b.approved_by_name ?? (b.status === "rejected" ? `Rejected by ${b.rejected_by_name ?? "an admin"}` : "-")}
                      {(b.approved_at ?? b.rejected_at) && (
                        <>
                          {" "}
                          <RelativeTime iso={(b.approved_at ?? b.rejected_at)!} className="text-muted-foreground" />
                        </>
                      )}
                    </TableCell>
                    <TableCell>{STATUS_LABEL[b.status]}</TableCell>
                    <TableCell>{b.status === "rejected" ? "-" : b.counts.in_app_delivered}</TableCell>
                    <TableCell className="text-xs">{b.status === "rejected" ? "-" : emailSummary(b)}</TableCell>
                  </TableRow>
                  {expanded && (
                    <TableRow>
                      <TableCell colSpan={8} className="bg-muted/30 p-0">
                        <Deliveries broadcast={b} />
                      </TableCell>
                    </TableRow>
                  )}
                </Fragment>
              );
            })}
          </TableBody>
        </Table>
      )}
      {query.hasNextPage && (
        <Button size="sm" variant="outline" onClick={() => query.fetchNextPage()} disabled={query.isFetchingNextPage}>
          {query.isFetchingNextPage ? "Loading…" : "Load more"}
        </Button>
      )}
    </section>
  );
}

/**
 * The admin Broadcast tab. Mounted only for portal admins (the notifications page does not render it,
 * and so fires none of these requests, for anyone else).
 */
export function BroadcastPanel() {
  const qc = useQueryClient();
  const [creating, setCreating] = useState(false);
  const [editing, setEditing] = useState<Broadcast | null>(null);
  const [reviewing, setReviewing] = useState<Broadcast | null>(null);
  const [rejecting, setRejecting] = useState<Broadcast | null>(null);

  const drafts = useQuery({
    queryKey: queryKeys.admin.broadcasts("drafts"),
    queryFn: () => listBroadcasts("drafts", null, 50),
  });

  const reject = useMutation({
    mutationFn: (b: Broadcast) => rejectBroadcast(b.id),
    onSuccess: () => {
      toast.success("Draft rejected. It stays in History.");
      qc.invalidateQueries({ queryKey: queryKeys.admin.broadcasts() });
      setRejecting(null);
    },
    onError: (err) => {
      toast.error(err instanceof ApiError ? err.message : "Could not reject the draft.");
      qc.invalidateQueries({ queryKey: queryKeys.admin.broadcasts() });
      setRejecting(null);
    },
  });

  const items = drafts.data?.items ?? [];

  return (
    <div className="space-y-8">
      <section className="space-y-3">
        <div className="flex items-center justify-between gap-3">
          <h2 className="font-mono text-sm font-semibold">Waiting for approval ({drafts.data?.draft_count ?? 0})</h2>
          <Button size="sm" variant="outline" onClick={() => setCreating(true)}>
            <Plus className="size-3.5" /> New broadcast
          </Button>
        </div>
        <p className="text-xs text-muted-foreground">
          Nothing here reaches anyone until you review the recipient count and send it. Portal, scanner and rule pack
          releases appear as drafts automatically.
        </p>
        {drafts.isLoading ? (
          <Skeleton className="h-24 w-full" />
        ) : drafts.isError ? (
          <p className="text-sm text-destructive">
            {drafts.error instanceof ApiError ? drafts.error.message : "Could not load drafts."}
          </p>
        ) : items.length === 0 ? (
          <div className="flex items-center gap-2 text-sm text-muted-foreground">
            <Megaphone className="size-4" /> No drafts are waiting.
          </div>
        ) : (
          <div className="space-y-3">
            {items.map((d) => (
              <DraftCard
                key={d.id}
                draft={d}
                onEdit={() => setEditing(d)}
                onReview={() => setReviewing(d)}
                onReject={() => setRejecting(d)}
              />
            ))}
          </div>
        )}
      </section>

      <History />

      {creating && <BroadcastEditor open onOpenChange={(o) => setCreating(o)} />}
      {editing && (
        <BroadcastEditor key={`${editing.id}-${editing.revision}`} open draft={editing} onOpenChange={(o) => !o && setEditing(null)} />
      )}
      <BroadcastApproveDialog broadcast={reviewing} onOpenChange={(o) => !o && setReviewing(null)} />
      <ConfirmDialog
        open={Boolean(rejecting)}
        onOpenChange={(o) => !o && setRejecting(null)}
        title="Reject this draft?"
        description="It will not be sent. The draft stays in History as rejected."
        confirmLabel="Reject"
        pendingLabel="Rejecting…"
        pending={reject.isPending}
        onConfirm={() => rejecting && reject.mutate(rejecting)}
      />
    </div>
  );
}
