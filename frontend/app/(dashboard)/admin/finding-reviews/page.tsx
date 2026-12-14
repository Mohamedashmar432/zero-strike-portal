"use client";

import { useQuery } from "@tanstack/react-query";
import { Hourglass, ShieldCheck, Timer, Undo2 } from "lucide-react";
import Link from "next/link";
import { useState } from "react";
import { DataTableCard } from "@/components/common/data-table-card";
import { EmptyState } from "@/components/common/empty-state";
import { FilterBar } from "@/components/common/filter-bar";
import { MetricStrip } from "@/components/common/metric-strip";
import { PageHeader } from "@/components/layout/page-header";
import { SeverityBadge } from "@/components/severity/severity-badge";
import { BulkExtendDialog } from "@/components/vulnerabilities/bulk-extend-dialog";
import {
  ReviewDecisionDialog,
  type DecisionMode,
} from "@/components/vulnerabilities/review-decision-dialog";
import { Button } from "@/components/ui/button";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import {
  type FindingReviewItem,
  type FindingReviewKindFilter,
  type FindingReviewStatusFilter,
  BULK_EXTEND_MAX_IDS,
  ENDING_SOON_DAYS,
  endingSoonKey,
  filterByKind,
  listFindingReviews,
} from "@/lib/api/finding-reviews";
import { queryKeys } from "@/lib/api/query-keys";
import {
  REVIEW_KIND_LABELS,
  REVIEW_STATUS_LABELS,
  REVIEW_TONE,
  daysLeft,
  daysLeftLabel,
  excerpt,
  extensionPendingLine,
  pendingExtension,
  roleLabel,
} from "@/lib/review-labels";
import { cn } from "@/lib/utils";

const FILTER_LABELS: Record<FindingReviewStatusFilter, string> = {
  needs_action: "Needs action",
  extension_pending: "Extra time requested",
  ending_soon: "Ending soon",
  ...REVIEW_STATUS_LABELS,
};
const FILTER_ORDER: FindingReviewStatusFilter[] = [
  "needs_action",
  "extension_pending",
  "ending_soon",
  "pending",
  "provisional",
  "in_review",
  "accepted",
  "rejected",
  "revoked",
  "expired",
];

type Action = { item: FindingReviewItem; mode: DecisionMode };

export default function FindingReviewsPage() {
  const [filter, setFilter] = useState<FindingReviewStatusFilter>("needs_action");
  const [kindFilter, setKindFilter] = useState<FindingReviewKindFilter>("all");
  const [search, setSearch] = useState("");
  const [action, setAction] = useState<Action | null>(null);
  const [selected, setSelected] = useState<Set<string>>(new Set());
  const [extendOpen, setExtendOpen] = useState(false);
  const isEnding = filter === "ending_soon";

  const { data, isLoading, isError } = useQuery({
    // TODO(WP3): the plan's admin.findingReviewsEnding(days) key; declared locally until WP3 adds it to query-keys.ts.
    queryKey: isEnding ? endingSoonKey(ENDING_SOON_DAYS) : queryKeys.admin.findingReviews(filter),
    queryFn: () => listFindingReviews(filter, { withinDays: ENDING_SOON_DAYS }),
  });

  const items = filterByKind(data?.items ?? [], kindFilter).filter((r) => {
    const q = search.trim().toLowerCase();
    if (!q) return true;
    return [r.project_name, r.requested_by_email, r.rule_name, r.rule_id, r.review.file_path, r.review.request_comment]
      .some((v) => (v ?? "").toLowerCase().includes(q));
  });


  const counts = data?.counts;
  const isNeeds = filter === "needs_action";
  const byId = new Map((data?.items ?? []).map((i) => [i.vulnerability_id, i]));
  const nameOf = (id: string) => byId.get(id)?.rule_name ?? byId.get(id)?.rule_id ?? id;
  const toggle = (id: string) =>
    setSelected((cur) => {
      const next = new Set(cur);
      if (next.has(id)) next.delete(id);
      else next.add(id);
      return next;
    });
  const selectedIds = items.filter((i) => selected.has(i.vulnerability_id)).map((i) => i.vulnerability_id);
  const allVisibleSelected = items.length > 0 && selectedIds.length === items.length;

  return (
    <div className="space-y-7">
      <div className="signal-in">
        <PageHeader
          eyebrow="Administration / Requests"
          title="Finding Reviews"
          description="False positive and accepted risk requests. Review modes are set in Settings > General."
        />
      </div>

      <div className="signal-in" style={{ "--d": "60ms" } as React.CSSProperties}>
        <MetricStrip
          isLoading={isLoading}
          metrics={[
            {
              label: "Needs action",
              value: (data?.pending_count ?? 0).toLocaleString(),
              hint: "Pending, auto-approved, or answered",
              tone: (data?.pending_count ?? 0) > 0 ? ("medium" as const) : ("default" as const),
            },
            { label: "Pending", value: (counts?.pending ?? 0).toLocaleString(), hint: "Admin approves first" },
            {
              label: "Extra time requested",
              value: (counts?.extension_pending ?? 0).toLocaleString(),
              hint: "Waiting on an admin",
              tone: (counts?.extension_pending ?? 0) > 0 ? ("medium" as const) : ("default" as const),
            },
            { label: "Auto-approved", value: (counts?.provisional ?? 0).toLocaleString(), hint: "Awaiting confirmation" },
            {
              label: "In review",
              value: (counts?.in_review ?? 0).toLocaleString(),
              hint: `${counts?.in_review_awaiting_admin ?? 0} waiting on an admin`,
            },
            { label: "In this view", value: items.length.toLocaleString(), hint: `Status: ${FILTER_LABELS[filter]}` },
          ]}
        />
      </div>

      <div className="signal-in space-y-3" style={{ "--d": "120ms" } as React.CSSProperties}>
        <FilterBar
          search={search}
          onSearchChange={setSearch}
          searchPlaceholder="Project, requester, rule, file or reason…"
          facets={[
            {
              type: "select",
              value: filter,
              onChange: (v) => {
                setFilter(v as FindingReviewStatusFilter);
                setSelected(new Set());
              },
              placeholder: "Status",
              options: FILTER_ORDER.map((v) => ({ value: v, label: FILTER_LABELS[v] })),
            },
            {
              type: "select",
              value: kindFilter,
              onChange: (v) => setKindFilter(v as FindingReviewKindFilter),
              placeholder: "Kind",
              options: [
                { value: "all", label: "All kinds" },
                { value: "false_positive", label: "False positive" },
                { value: "accepted_risk", label: "Accepted risk" },
              ],
            },
          ]}
        />

        {isEnding && (
          <div className="space-y-2">
            {data?.ending_by_date && data.ending_by_date.length > 0 && (
              <ul aria-label="Risk acceptances ending by date" className="flex flex-wrap gap-2">
                {data.ending_by_date.map((d) => (
                  <li
                    key={d.date}
                    className="rounded-sm border-l-2 border-severity-medium bg-severity-medium-tint px-2.5 py-1 font-mono text-[11px] text-severity-medium"
                  >
                    {d.count} end on {new Date(`${d.date}T00:00:00Z`).toLocaleDateString(undefined, { timeZone: "UTC" })}
                  </li>
                ))}
              </ul>
            )}
            <div className="flex flex-wrap items-center gap-3">
              <span className="legend text-muted-foreground">
                {selectedIds.length} selected (up to {BULK_EXTEND_MAX_IDS})
              </span>
              <Button
                size="sm"
                disabled={selectedIds.length === 0 || selectedIds.length > BULK_EXTEND_MAX_IDS}
                onClick={() => setExtendOpen(true)}
              >
                <Hourglass /> Extend selected
              </Button>
            </div>
          </div>
        )}

        <DataTableCard
          isLoading={isLoading}
          isError={isError}
          errorMessage="Failed to load finding reviews."
          isEmpty={items.length === 0}
          emptyState={
            <EmptyState
              icon={ShieldCheck}
              title={isNeeds ? "Nothing needs action" : "No reviews match"}
              description={
                isNeeds
                  ? "Requests appear here when a member requests a false positive or an accepted risk."
                  : "Try a different status or clear the search."
              }
            />
          }
        >
          <Table>
            <TableHeader>
              <TableRow>
                {isEnding && (
                  <TableHead className="w-8">
                    <input
                      type="checkbox"
                      aria-label="Select all shown"
                      checked={allVisibleSelected}
                      onChange={(e) =>
                        setSelected(e.target.checked ? new Set(items.map((i) => i.vulnerability_id)) : new Set())
                      }
                      className="size-3.5 accent-signal"
                    />
                  </TableHead>
                )}
                <TableHead>Finding</TableHead>
                <TableHead>Project</TableHead>
                <TableHead>Requested by</TableHead>
                <TableHead>Reason given</TableHead>
                <TableHead>Due / accepted until</TableHead>
                <TableHead>Status</TableHead>
                <TableHead className="sticky right-0 w-28 bg-card">
                  <span className="sr-only">Action</span>
                </TableHead>
              </TableRow>
            </TableHeader>
            <TableBody>
              {items.map((r) => {
                const rv = r.review;
                const isRisk = rv.kind === "accepted_risk";
                const eta = rv.exempt ? rv.expires_at : (rv.requested_expires_at ?? rv.expires_at);
                const left = daysLeft(eta);
                const open = rv.status === "pending" || rv.status === "provisional" || rv.status === "in_review";
                const threadHref = r.project_name
                  ? `/projects/${r.project_id}/vulnerabilities/${r.vulnerability_id}#review-thread`
                  : null;
                return (
                  <TableRow key={r.vulnerability_id}>
                    {isEnding && (
                      <TableCell>
                        <input
                          type="checkbox"
                          aria-label={`Select ${r.rule_name ?? r.rule_id ?? "finding"}`}
                          checked={selected.has(r.vulnerability_id)}
                          onChange={() => toggle(r.vulnerability_id)}
                          className="size-3.5 accent-signal"
                        />
                      </TableCell>
                    )}
                    <TableCell className="whitespace-normal">
                     <div className="w-44 min-w-0">
                      <div className="flex min-w-0 flex-wrap items-center gap-x-2 gap-y-1">
                        {r.severity && <SeverityBadge severity={r.severity} />}
                        <span className="legend rounded-sm border-l-2 border-border px-1.5 py-0.5 whitespace-nowrap">
                          {REVIEW_KIND_LABELS[rv.kind]}
                        </span>
                        <span className="min-w-0 text-[13px] font-semibold text-foreground [overflow-wrap:anywhere]">{r.rule_name ?? r.rule_id}</span>
                      </div>
                      <span className="mt-0.5 line-clamp-2 block font-mono text-[11px] text-muted-foreground [overflow-wrap:anywhere]" title={rv.file_path}>
                        {rv.file_path}
                        {r.location?.start_line ? `:${r.location.start_line}` : ""}
                      </span>
                     </div>
                    </TableCell>
                    <TableCell className="max-w-24">
                      {r.project_name ? (
                        <Link
                          href={`/projects/${r.project_id}/vulnerabilities/${r.vulnerability_id}`}
                          title={r.project_name}
                          className="block truncate font-mono text-[13px] font-semibold text-foreground underline-offset-4 transition-colors hover:text-signal hover:underline"
                        >
                          {r.project_name}
                        </Link>
                      ) : (
                        <span className="font-mono text-[11px] text-muted-foreground">deleted project</span>
                      )}
                    </TableCell>
                    <TableCell className="whitespace-normal text-[13px] [overflow-wrap:anywhere]">
                     <div className="w-32 min-w-0">
                      <span className="block text-[13px] text-foreground">
                        {r.requested_by_name ?? r.requested_by_email ?? "unknown"}
                      </span>
                      <span className="block font-mono text-[11px] text-muted-foreground">
                        {roleLabel(r.requested_by_project_role)} · {new Date(rv.requested_at).toLocaleString()}
                      </span>
                     </div>
                    </TableCell>
                    <TableCell className="whitespace-normal text-[13px] leading-relaxed text-muted-foreground">
                     <div className="w-44 min-w-0">
                      <span className="line-clamp-4 block whitespace-pre-wrap [overflow-wrap:anywhere]" title={rv.request_comment}>{excerpt(rv.request_comment, 200)}</span>
                      {threadHref && (
                        <Link
                          href={threadHref}
                          className="mt-1 block text-[12px] text-foreground underline-offset-4 hover:text-signal hover:underline"
                        >
                          Open finding{rv.message_count > 0 ? ` (${rv.message_count} in conversation)` : ""}
                        </Link>
                      )}
                     </div>
                    </TableCell>
                    <TableCell className="whitespace-normal text-[12px]">
                     <div className="w-24">
                      {isRisk && eta ? (
                        <>
                          <span className="block">{new Date(eta).toLocaleDateString()}</span>
                          <span
                            className={cn(
                              "block text-[11px]",
                              left !== null && left <= 7 && rv.exempt ? "text-severity-medium" : "text-muted-foreground"
                            )}
                          >
                            {rv.exempt ? daysLeftLabel(eta) : "due date, awaiting approval"}
                          </span>
                        </>
                      ) : (
                        <span className="text-muted-foreground">{isRisk ? "No end date" : "—"}</span>
                      )}
                     </div>
                    </TableCell>
                    <TableCell className="whitespace-normal">
                     <div className="w-36 min-w-0">
                      <span className={cn("legend rounded-sm border-l-2 px-1.5 py-0.5", REVIEW_TONE[rv.status])}>
                        {REVIEW_STATUS_LABELS[rv.status]}
                      </span>
                      {rv.status === "in_review" && rv.awaiting && (
                        <span className="mt-0.5 block text-[11px] text-muted-foreground">
                          Waiting on: {rv.awaiting === "admin" ? "Admin" : "Requester"}
                        </span>
                      )}
                      {pendingExtension(rv) && (
                        <span className="mt-0.5 block text-[11px] leading-snug text-status-progress [overflow-wrap:anywhere]">
                          {extensionPendingLine(rv)}
                        </span>
                      )}
                      {rv.exempt && rv.status !== "accepted" && (
                        <span className="mt-0.5 block text-[11px] text-muted-foreground">Not counted in CI</span>
                      )}
                      {rv.reviewed_at && (
                        <span className="mt-0.5 block text-[11px] leading-snug text-muted-foreground [overflow-wrap:anywhere]">
                          {r.reviewed_by_name ?? r.reviewed_by_email ?? "admin"}
                          {rv.review_comment ? `: “${rv.review_comment}”` : ""}
                        </span>
                      )}
                     </div>
                    </TableCell>
                    <TableCell className="sticky right-0 bg-card whitespace-normal">
                      <div className="flex w-28 flex-col items-start gap-1">
                        {open && (
                          <Button size="sm" variant="outline" onClick={() => setAction({ item: r, mode: "decide" })}>
                            Review
                          </Button>
                        )}
                        {rv.status === "accepted" && (
                          <Button size="sm" variant="outline" onClick={() => setAction({ item: r, mode: "revoke" })}>
                            <Undo2 /> Revoke
                          </Button>
                        )}
                        {pendingExtension(rv) && (
                          <Button size="sm" variant="outline" onClick={() => setAction({ item: r, mode: "extension" })}>
                            <Hourglass /> Decide extra time
                          </Button>
                        )}
                        {isRisk && rv.exempt && (
                          <Button size="sm" variant="ghost" onClick={() => setAction({ item: r, mode: "shorten" })}>
                            <Timer /> Shorten acceptance
                          </Button>
                        )}
                      </div>
                    </TableCell>
                  </TableRow>
                );
              })}
            </TableBody>
          </Table>
        </DataTableCard>
      </div>

      <ReviewDecisionDialog
        target={
          action
            ? {
                vulnerabilityId: action.item.vulnerability_id,
                ruleName: action.item.rule_name ?? action.item.rule_id,
                message: action.item.message,
                review: action.item.review,
                requester: {
                  name: action.item.requested_by_name,
                  email: action.item.requested_by_email,
                  role: action.item.requested_by_project_role,
                },
              }
            : null
        }
        mode={action?.mode ?? "decide"}
        onClose={() => setAction(null)}
      />

      <BulkExtendDialog
        ids={selectedIds}
        nameOf={nameOf}
        open={extendOpen}
        onOpenChange={setExtendOpen}
        // Rows the server extended leave the selection; refused ones stay selected so they can be retried.
        onDone={(failedIds) => setSelected(new Set(failedIds))}
      />
    </div>
  );
}
