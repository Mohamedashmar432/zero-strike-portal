"use client";

import { keepPreviousData, useQuery } from "@tanstack/react-query";
import { ScrollText } from "lucide-react";
import { useState } from "react";
import { DataTableCard } from "@/components/common/data-table-card";
import { EmptyState } from "@/components/common/empty-state";
import { MetricStrip } from "@/components/common/metric-strip";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import {
  getProjectAuditOverview,
  type AuditCategory,
  type ProjectAuditOverview,
} from "@/lib/api/admin-project-audit";
import { formatAuditAction } from "@/lib/api/audit-logs";
import { queryKeys } from "@/lib/api/query-keys";
import { cn, formatRelativeTime } from "@/lib/utils";

const PAGE_SIZE = 50;
const MAX_RANGE_DAYS = 92;
const ALL = "__all__";

const CATEGORY_TAG: Record<AuditCategory, string> = {
  privilege: "border-severity-high bg-severity-high-tint text-severity-high",
  project: "border-signal bg-signal/10 text-signal",
  admin: "border-muted-foreground/40 bg-muted text-muted-foreground",
};

const CATEGORY_OPTIONS: { value: string; label: string }[] = [
  { value: ALL, label: "All events" },
  { value: "privilege", label: "Privilege & access" },
  { value: "project", label: "Project activity" },
  { value: "admin", label: "Portal administration" },
];

/** YYYY-MM-DD in the admin's own timezone — what <input type="date"> reads and writes. */
const localDay = (d = new Date()) => d.toLocaleDateString("en-CA");

function defaultFrom() {
  const d = new Date();
  d.setDate(d.getDate() - 6);
  return localDay(d);
}

/** Whole local days [from 00:00, to + 1 day 00:00) as the UTC instants the API filters on. */
function toRange(from: string, to: string): { since: string; until: string } | string {
  const start = new Date(`${from}T00:00`);
  const end = new Date(`${to}T00:00`);
  end.setDate(end.getDate() + 1);
  if (Number.isNaN(start.getTime()) || Number.isNaN(end.getTime())) return "Pick both dates.";
  if (end <= start) return "The end date must be on or after the start date.";
  if (end.getTime() - start.getTime() > MAX_RANGE_DAYS * 86_400_000)
    return `A range can span at most ${MAX_RANGE_DAYS} days.`;
  return { since: start.toISOString(), until: end.toISOString() };
}

function splitHint(c: { completed: number; failed: number; active: number }) {
  return `${c.completed} completed · ${c.failed} failed · ${c.active} active`;
}

export function ProjectAuditTab({ projectId }: { projectId: string }) {
  const [from, setFrom] = useState(defaultFrom);
  const [to, setTo] = useState(() => localDay());
  const [category, setCategory] = useState(ALL);
  const [page, setPage] = useState(0);

  const range = toRange(from, to);
  const rangeError = typeof range === "string" ? range : null;
  const validRange = typeof range === "string" ? null : range;
  const cat = category === ALL ? undefined : (category as AuditCategory);

  const { data, isLoading, isError } = useQuery<ProjectAuditOverview>({
    queryKey: queryKeys.admin.projectAudit(projectId, { ...validRange, cat, page }),
    queryFn: () =>
      getProjectAuditOverview(projectId, { ...validRange!, category: cat, limit: PAGE_SIZE, offset: page * PAGE_SIZE }),
    enabled: validRange !== null,
    placeholderData: keepPreviousData,
    // "Active now" is a live figure; refresh it while the tab is open.
    refetchInterval: 60_000,
  });

  const k = data?.kpis;
  const shown = (data?.offset ?? 0) + (data?.timeline.length ?? 0);

  return (
    <div className="space-y-5">
      <div className="flex flex-wrap items-end gap-3">
        <label className="flex flex-col gap-1 text-xs text-muted-foreground">
          From
          <Input
            type="date"
            value={from}
            max={to}
            onChange={(e) => {
              setFrom(e.target.value);
              setPage(0);
            }}
            className="w-40"
          />
        </label>
        <label className="flex flex-col gap-1 text-xs text-muted-foreground">
          To
          <Input
            type="date"
            value={to}
            min={from}
            max={localDay()}
            onChange={(e) => {
              setTo(e.target.value);
              setPage(0);
            }}
            className="w-40"
          />
        </label>
        <div className="flex flex-col gap-1 text-xs text-muted-foreground">
          Category
          <Select
            value={category}
            onValueChange={(v) => {
              setCategory(v ?? ALL);
              setPage(0);
            }}
          >
            <SelectTrigger size="sm" className="w-52">
              <SelectValue>{CATEGORY_OPTIONS.find((o) => o.value === category)?.label}</SelectValue>
            </SelectTrigger>
            <SelectContent>
              {CATEGORY_OPTIONS.map((o) => (
                <SelectItem key={o.value} value={o.value}>
                  {o.label}
                </SelectItem>
              ))}
            </SelectContent>
          </Select>
        </div>
        {rangeError && <p className="pb-1.5 text-xs text-destructive">{rangeError}</p>}
      </div>

      <MetricStrip
        isLoading={isLoading}
        metrics={[
          {
            label: "Active now",
            value: (k?.active_now ?? 0).toLocaleString(),
            hint: `Members seen in the last ${data?.active_now_minutes ?? 15} min`,
            tone: "signal" as const,
          },
          {
            label: "Active users",
            value: (k?.active_users_period ?? 0).toLocaleString(),
            hint: "Members active in the range",
          },
          { label: "Total actions", value: (k?.total_actions ?? 0).toLocaleString(), hint: "Audit events in the range" },
          {
            label: "Errors",
            value: (k?.errors ?? 0).toLocaleString(),
            hint: `${k?.failed_audit_actions ?? 0} actions · ${k?.failed_scans ?? 0} scans · ${k?.error_logs ?? 0} logs`,
            tone: (k?.errors ?? 0) > 0 ? ("high" as const) : undefined,
          },
          {
            label: "CI/CD scans",
            value: (k?.cicd_scans.total ?? 0).toLocaleString(),
            hint: k ? splitHint(k.cicd_scans) : undefined,
          },
          {
            label: "Cloud scans",
            value: (k?.cloud_scans.total ?? 0).toLocaleString(),
            hint: k ? splitHint(k.cloud_scans) : undefined,
          },
          { label: "Pipelines", value: (k?.pipelines ?? 0).toLocaleString(), hint: "Distinct repo + CI provider" },
          { label: "API key uses", value: (k?.api_key_uses ?? 0).toLocaleString(), hint: "Scanner calls by key" },
        ]}
      />

      <div className="space-y-2">
        <h3 className="font-mono text-xs font-semibold uppercase tracking-wide text-muted-foreground">Users</h3>
        <DataTableCard
          isLoading={isLoading}
          isError={isError}
          errorMessage="Could not load the project audit overview."
          isEmpty={(data?.users.length ?? 0) === 0}
          emptyState={<EmptyState icon={ScrollText} title="No user activity in this range" />}
        >
          <Table>
            <TableHeader>
              <TableRow>
                <TableHead>User</TableHead>
                <TableHead>Role</TableHead>
                <TableHead>Last seen</TableHead>
                <TableHead className="text-right">Actions</TableHead>
                <TableHead className="text-right">Scans started</TableHead>
                <TableHead className="text-right">Errors</TableHead>
              </TableRow>
            </TableHeader>
            <TableBody>
              {data?.users.map((u) => (
                <TableRow key={u.user_id} className="text-xs">
                  <TableCell className="font-mono text-xs font-semibold text-foreground">
                    <span className="inline-flex items-center gap-2">
                      <span
                        title={u.active_now ? "Active now" : "Not active now"}
                        className={cn("size-1.5 rounded-full", u.active_now ? "bg-signal" : "bg-muted-foreground/30")}
                      />
                      {u.email}
                    </span>
                  </TableCell>
                  <TableCell className="text-muted-foreground">{u.role ?? "-"}</TableCell>
                  <TableCell className="text-muted-foreground">
                    {u.last_seen_at ? formatRelativeTime(u.last_seen_at) : "-"}
                  </TableCell>
                  <TableCell className="text-right tabular-nums">{u.actions}</TableCell>
                  <TableCell className="text-right tabular-nums">{u.scans_started}</TableCell>
                  <TableCell className={cn("text-right tabular-nums", u.errors > 0 && "text-severity-high")}>
                    {u.errors}
                  </TableCell>
                </TableRow>
              ))}
            </TableBody>
          </Table>
        </DataTableCard>
      </div>

      <div className="space-y-2">
        <h3 className="font-mono text-xs font-semibold uppercase tracking-wide text-muted-foreground">Timeline</h3>
        <DataTableCard
          isLoading={isLoading}
          isError={isError}
          errorMessage="Could not load the project audit overview."
          isEmpty={(data?.timeline_total ?? 0) === 0}
          emptyState={<EmptyState icon={ScrollText} title="No audit events in this range" />}
        >
          <Table>
            <TableHeader>
              <TableRow>
                <TableHead>Time</TableHead>
                <TableHead>Actor</TableHead>
                <TableHead>Action</TableHead>
                <TableHead>Category</TableHead>
                <TableHead>Result</TableHead>
              </TableRow>
            </TableHeader>
            <TableBody>
              {data?.timeline.map((e, i) => (
                <TableRow key={`${e.at}-${i}`} className="text-xs">
                  <TableCell className="whitespace-nowrap font-mono text-[11px] text-muted-foreground">
                    {new Date(e.at).toLocaleString()}
                  </TableCell>
                  <TableCell className="font-mono text-xs font-semibold text-foreground">
                    {e.actor_email ?? e.actor_type}
                  </TableCell>
                  <TableCell className="font-medium text-foreground">{formatAuditAction(e.action)}</TableCell>
                  <TableCell>
                    <span className={cn("legend rounded-sm border-l-2 px-1.5 py-0.5", CATEGORY_TAG[e.category])}>
                      {e.category}
                    </span>
                  </TableCell>
                  <TableCell className={cn("text-[11px]", e.success ? "text-muted-foreground" : "text-severity-high")}>
                    {e.success ? "ok" : "failed"}
                  </TableCell>
                </TableRow>
              ))}
            </TableBody>
          </Table>
        </DataTableCard>
        {data && data.timeline_total > 0 && (
          <div className="flex flex-wrap items-center justify-between gap-2 text-xs text-muted-foreground">
            <span>
              Showing {data.offset + 1}-{shown} of {data.truncated ? `at least ${data.timeline_total}` : data.timeline_total}
              {data.dropped > 0 && ` · ${data.dropped} more not on this page`}
            </span>
            <span className="flex gap-2">
              <Button size="sm" variant="outline" disabled={page === 0} onClick={() => setPage((p) => p - 1)}>
                Previous
              </Button>
              <Button size="sm" variant="outline" disabled={data.dropped === 0} onClick={() => setPage((p) => p + 1)}>
                Next
              </Button>
            </span>
          </div>
        )}
      </div>
    </div>
  );
}
