"use client";

import { keepPreviousData, useQuery } from "@tanstack/react-query";
import Link from "next/link";
import { Fragment, useMemo, useState } from "react";
import { Area, AreaChart, CartesianGrid, XAxis, YAxis } from "recharts";
import {
  getProjectScanActivity,
  getProjectScanHistory,
  type ProjectScanActivity,
  type ScanHistoryItem,
  type ScanHistoryPageItem,
} from "@/lib/api/projects";
import { queryKeys } from "@/lib/api/query-keys";
import { ChartContainer, ChartTooltip, ChartTooltipContent, type ChartConfig } from "@/components/ui/chart";
import { Badge } from "@/components/ui/badge";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Skeleton } from "@/components/ui/skeleton";
import { EmptyState } from "@/components/common/empty-state";
import { ScanStatusBadge } from "@/components/scans/scan-status-badge";
import { SeverityCountPills } from "@/components/severity/severity-count-pills";
import { shortSha } from "@/lib/api/project-repos";
import { formatRelativeTime, parseApiDate } from "@/lib/utils";

const ALL = "__all__";

const chartConfig: ChartConfig = {
  total: { label: "Findings", color: "var(--primary)" },
};

// One scan flattened out of its repo group, tagged with the repo it belongs to (the timeline is
// chronological across all repos, so each row carries its own repo label).
type FlatScan = ScanHistoryItem & { repoId: string; repoLabel: string };

function flatten(activity: ProjectScanActivity): FlatScan[] {
  return activity.repos
    .flatMap((g) => g.scans.map((s) => ({ ...s, repoId: g.repo_id ?? "", repoLabel: g.repo_label })))
    .sort((a, b) => parseApiDate(b.created_at).getTime() - parseApiDate(a.created_at).getTime());
}

const PAGE_SIZE = 25;

// A date-input value (YYYY-MM-DD) as the ISO instant of local midnight, plus `addDays`.
function localMidnightIso(day: string, addDays = 0) {
  const [y, m, d] = day.split("-").map(Number);
  return new Date(y, m - 1, d + addDays).toISOString();
}

function monthKey(iso: string) {
  const d = parseApiDate(iso);
  return `${d.getFullYear()}-${String(d.getMonth() + 1).padStart(2, "0")}`;
}
function monthLabel(iso: string) {
  return parseApiDate(iso).toLocaleDateString(undefined, { month: "long", year: "numeric" });
}

// Trend series for the selected repo scope (or all repos), oldest -> newest.
function trendData(scans: FlatScan[]) {
  return [...scans]
    .filter((s) => s.status === "completed")
    .sort((a, b) => parseApiDate(a.created_at).getTime() - parseApiDate(b.created_at).getTime())
    .map((s) => ({
      label: parseApiDate(s.created_at).toLocaleDateString(undefined, { month: "short", day: "numeric" }),
      total: s.total_findings,
    }));
}

function ScanRow({ projectId, scan, isLatest }: { projectId: string; scan: FlatScan | (ScanHistoryPageItem & { repoLabel: string }); isLatest: boolean }) {
  return (
    <li className="relative list-none pb-4 pl-10">
      {/* node sitting on the git-graph line (the line is drawn once, behind, by the timeline) */}
      <span className="absolute left-3 top-5 z-10 size-3 -translate-x-1/2 rounded-full border-2 border-primary bg-background" />
      <Link
        href={`/projects/${projectId}/scans/${scan.scan_id}`}
        className="flex flex-col gap-3 rounded-lg border bg-card p-3 transition-colors hover:border-primary/60 hover:bg-accent md:flex-row md:items-center md:justify-between"
      >
        <div className="min-w-0 space-y-1">
          <div className="text-sm">
            <span className="font-semibold">
              {isLatest ? "Latest, " : ""}
              {formatRelativeTime(scan.created_at)}
            </span>
            <span className="text-muted-foreground">, by {scan.scanned_by || "Unknown"}</span>
          </div>
          <div className="flex items-center gap-2">
            <span className="inline-flex items-center rounded-md border bg-background px-2 py-0.5 text-xs font-medium text-foreground">
              {scan.repoLabel}
            </span>
            {scan.triggered_by === "sync" && (
              <Badge variant="secondary" className="font-mono uppercase">
                Sync
              </Badge>
            )}
            {scan.triggered_by === "ci" && (
              <Badge variant="secondary" className="font-mono uppercase">
                CI
              </Badge>
            )}
            {scan.status !== "completed" && <ScanStatusBadge status={scan.status} scanId={scan.scan_id} />}
          </div>
          {scan.git_commit && (
            <div className="font-mono text-xs text-muted-foreground" title={scan.git_commit}>
              {scan.branch ? `${scan.branch}@` : ""}
              {shortSha(scan.git_commit)}
            </div>
          )}
        </div>
        <SeverityCountPills counts={scan.findings_by_severity} scanStatus={scan.status} />
      </Link>
    </li>
  );
}

export function ProjectHistoryTab({ projectId }: { projectId: string }) {
  const { data: activity, isLoading } = useQuery({
    queryKey: queryKeys.projects.scanActivity(projectId),
    queryFn: () => getProjectScanActivity(projectId),
  });
  const [trendScope, setTrendScope] = useState<string>(ALL);
  const [listRepo, setListRepo] = useState<string>(ALL);
  const [fromDay, setFromDay] = useState("");
  const [toDay, setToDay] = useState("");
  const [page, setPage] = useState(1);

  const allScans = useMemo(() => (activity ? flatten(activity) : []), [activity]);

  const trendScans = useMemo(
    () => (trendScope === ALL ? allScans : allScans.filter((s) => s.repoId === trendScope)),
    [allScans, trendScope]
  );
  const chartData = useMemo(() => trendData(trendScans), [trendScans]);

  const historyParams = {
    repoId: listRepo === ALL ? undefined : listRepo === "" ? "unlinked" : listRepo,
    since: fromDay ? localMidnightIso(fromDay) : undefined,
    until: toDay ? localMidnightIso(toDay, 1) : undefined, // exclusive, so include the whole "to" day
    page,
    pageSize: PAGE_SIZE,
  };
  const { data: history, isFetching: historyFetching } = useQuery({
    queryKey: queryKeys.projects.scanHistoryPage(projectId, historyParams),
    queryFn: () => getProjectScanHistory(projectId, historyParams),
    placeholderData: keepPreviousData,
  });
  const listScans = useMemo(
    () => (history?.items ?? []).map((s) => ({ ...s, repoLabel: s.repo_label })),
    [history]
  );
  const total = history?.total ?? 0;
  const pageCount = Math.max(1, Math.ceil(total / PAGE_SIZE));
  const filtered = listRepo !== ALL || !!fromDay || !!toDay;

  if (isLoading) return <Skeleton className="h-64 w-full" />;
  if (!activity || activity.repos.length === 0) {
    return <EmptyState title="No scan history" description="Connect a repo and run a scan to build history." />;
  }

  const repoOptions = activity.repos.map((g) => ({ id: g.repo_id ?? "", label: g.repo_label }));
  const labelFor = (id: string) => repoOptions.find((r) => r.id === id)?.label ?? "Unlinked scans";

  return (
    <div className="space-y-6">
      {/* ---- Trend chart ---- */}
      <Card>
        <CardHeader className="flex flex-row items-center justify-between gap-4 space-y-0">
          <CardTitle className="text-sm font-normal text-muted-foreground">Findings trend (last 50 scans)</CardTitle>
          <Select value={trendScope} onValueChange={(v) => setTrendScope(v ?? ALL)}>
            <SelectTrigger size="sm" className="w-full sm:w-56">
              <SelectValue>{trendScope === ALL ? "All repositories" : labelFor(trendScope)}</SelectValue>
            </SelectTrigger>
            <SelectContent>
              <SelectItem value={ALL}>All repositories</SelectItem>
              {repoOptions.map((r) => (
                <SelectItem key={r.id || "unlinked"} value={r.id}>
                  {r.label}
                </SelectItem>
              ))}
            </SelectContent>
          </Select>
        </CardHeader>
        <CardContent>
          {chartData.length === 0 ? (
            <EmptyState title="Not enough history yet" description="Run more scans to see a trend." />
          ) : (
            <ChartContainer config={chartConfig} className="h-[240px] w-full">
              <AreaChart data={chartData} margin={{ left: -16, right: 8, top: 8 }}>
                <defs>
                  <linearGradient id="fillTotal" x1="0" y1="0" x2="0" y2="1">
                    <stop offset="5%" stopColor="var(--color-total)" stopOpacity={0.6} />
                    <stop offset="95%" stopColor="var(--color-total)" stopOpacity={0.05} />
                  </linearGradient>
                </defs>
                <CartesianGrid vertical={false} strokeDasharray="3 3" />
                <XAxis dataKey="label" tickLine={false} axisLine={false} fontSize={12} />
                <YAxis tickLine={false} axisLine={false} fontSize={12} width={40} allowDecimals={false} />
                <ChartTooltip content={<ChartTooltipContent />} />
                <Area dataKey="total" type="monotone" stroke="var(--color-total)" strokeWidth={2} fill="url(#fillTotal)" />
              </AreaChart>
            </ChartContainer>
          )}
        </CardContent>
      </Card>

      {/* ---- Scan history (git-tree timeline) ---- */}
      <Card>
        <CardHeader className="flex flex-col gap-3 space-y-0 sm:flex-row sm:items-center sm:justify-between">
          <CardTitle className="text-sm font-normal text-muted-foreground">
            Scan history
            <span className="ml-2 font-mono text-foreground" aria-live="polite">
              {history ? `${total} ${total === 1 ? "scan" : "scans"}${filtered ? " match" : ""}` : ""}
            </span>
          </CardTitle>
          <div className="flex flex-wrap items-center gap-2">
            <Select value={listRepo} onValueChange={(v) => { setListRepo(v ?? ALL); setPage(1); }}>
              <SelectTrigger size="sm" className="w-full sm:w-48">
                <SelectValue>{listRepo === ALL ? "All repositories" : labelFor(listRepo)}</SelectValue>
              </SelectTrigger>
              <SelectContent>
                <SelectItem value={ALL}>All repositories</SelectItem>
                {repoOptions.map((r) => (
                  <SelectItem key={r.id || "unlinked"} value={r.id}>
                    {r.label}
                  </SelectItem>
                ))}
              </SelectContent>
            </Select>
            <label className="flex items-center gap-1.5 text-xs text-muted-foreground">
              From
              <Input type="date" className="h-8 w-36" value={fromDay} max={toDay || undefined}
                onChange={(e) => { setFromDay(e.target.value); setPage(1); }} />
            </label>
            <label className="flex items-center gap-1.5 text-xs text-muted-foreground">
              To
              <Input type="date" className="h-8 w-36" value={toDay} min={fromDay || undefined}
                onChange={(e) => { setToDay(e.target.value); setPage(1); }} />
            </label>
            {(fromDay || toDay) && (
              <Button variant="ghost" size="sm" onClick={() => { setFromDay(""); setToDay(""); setPage(1); }}>
                Clear dates
              </Button>
            )}
          </div>
        </CardHeader>
        <CardContent>
          {!history ? (
            <Skeleton className="h-40 w-full" />
          ) : listScans.length === 0 ? (
            <EmptyState title="No scans" description="No scans match the selected filters." />
          ) : (
            <ol className="relative">
              {/* the git-graph line: a single vertical rail behind all dots/markers */}
              <span className="absolute bottom-4 left-3 top-2 w-px bg-border" aria-hidden />
              {listScans.map((scan, i) => {
                // A month tag is emitted whenever the month changes going down the list (only in
                // the "All months" view — a single-month filter needs no dividers).
                const showMonth =
                  i === 0 || monthKey(scan.created_at) !== monthKey(listScans[i - 1].created_at);
                return (
                  <Fragment key={scan.scan_id}>
                    {showMonth && (
                      <li className="relative mb-3 list-none pl-10">
                        <span className="absolute left-3 top-1 z-10 size-2.5 -translate-x-1/2 rounded-full bg-muted-foreground/60 ring-4 ring-background" />
                        <span className="rounded-full bg-muted px-2.5 py-0.5 text-xs font-semibold text-muted-foreground">
                          {monthLabel(scan.created_at)}
                        </span>
                      </li>
                    )}
                    <ScanRow projectId={projectId} scan={scan} isLatest={page === 1 && i === 0 && !filtered} />
                  </Fragment>
                );
              })}
            </ol>
          )}
          {total > PAGE_SIZE && (
            <div className="mt-2 flex items-center justify-between gap-3 text-xs text-muted-foreground">
              <span className="font-mono">
                Page {page} of {pageCount}
              </span>
              <div className="flex gap-2">
                <Button variant="outline" size="sm" disabled={page <= 1 || historyFetching} onClick={() => setPage((p) => p - 1)}>
                  Previous
                </Button>
                <Button variant="outline" size="sm" disabled={page >= pageCount || historyFetching} onClick={() => setPage((p) => p + 1)}>
                  Next
                </Button>
              </div>
            </div>
          )}
        </CardContent>
      </Card>
    </div>
  );
}
