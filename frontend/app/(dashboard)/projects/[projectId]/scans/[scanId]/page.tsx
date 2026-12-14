"use client";

import { keepPreviousData, useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { ChevronRight, Copy, Download, Loader2, RefreshCw, Sparkles, Wand2 } from "lucide-react";
import { useParams, useRouter } from "next/navigation";
import { Fragment, useMemo, useState } from "react";
import { toast } from "sonner";
import { ApiError } from "@/lib/api/client";
import { AiStatusBadge } from "@/components/scans/ai-status-badge";
import { QueueNotice } from "@/components/queue/queue-notice";
import { ScanProgress } from "@/components/scans/scan-progress";
import { ScanStatusBadge } from "@/components/scans/scan-status-badge";
import { ScanTypeBadge } from "@/components/scans/scan-type-badge";
import { SeverityBadge } from "@/components/severity/severity-badge";
import { ScanRegressionSection } from "@/components/vulnerabilities/scan-regression-section";
import { CodeSnippet } from "@/components/findings/code-snippet";
import { Fingerprint } from "@/components/findings/fingerprint";
import { findingToText } from "@/components/findings/finding-text";
import { DeleteScanButton } from "@/components/scans/delete-scan-button";
import { OwaspChart } from "@/components/common/owasp-chart";
import { FilterBar } from "@/components/common/filter-bar";
import { DataTableCard } from "@/components/common/data-table-card";
import { MetricStrip } from "@/components/common/metric-strip";
import { StatCard } from "@/components/common/stat-card";
import { Breadcrumbs } from "@/components/layout/breadcrumbs";
import { Alert, AlertDescription, AlertTitle } from "@/components/ui/alert";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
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
import { EmptyState } from "@/components/common/empty-state";
import { Skeleton } from "@/components/ui/skeleton";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { cn, parseApiDate } from "@/lib/utils";
import { owaspChartData, OWASP_TITLES } from "@/lib/owasp";
import { PRIORITY_TIERS, PRIORITY_LABELS, PRIORITY_CLASS, type PriorityTier } from "@/lib/priority";
import {
  getAiStatus,
  getFindingAnalysis,
  getScanAnalysis,
  triggerFindingAnalysis,
  triggerScanAnalysis,
  type AiAnalysisResult,
  type FindingInsight,
  type ScanInsight,
} from "@/lib/api/ai";
import { triggerFindingAutoFix, triggerScanAutoFix } from "@/lib/api/auto-fix";
import { listFindings, type Finding, type FindingKind, type Severity } from "@/lib/api/findings";
import { refetchWhileStatusActive } from "@/lib/api/polling";
import { getProject } from "@/lib/api/projects";
import { queryKeys } from "@/lib/api/query-keys";
import { downloadReportPdf, getReport } from "@/lib/api/reports";
import { CI_PROVIDER_LABELS, createCloudScan, getScan, SCAN_STAGE_LABELS, type Scan } from "@/lib/api/scans";
import { repoIdentity, safeRepoHref } from "@/lib/repo-identity";

// Client-side verdict derivation -- the backend has no separate `verdict` enum, only
// is_false_positive/false_positive_confidence (see docs/ARCHITECTURE_REVIEW_AND_AI_ROADMAP.md).
function findingVerdict(insight: FindingInsight | null | undefined): {
  label: string;
  variant: "secondary" | "destructive" | "outline";
} | null {
  if (!insight) return null;
  if (insight.is_false_positive === true) return { label: "Possible false positive", variant: "secondary" };
  if (insight.is_false_positive === false) return { label: "Likely valid", variant: "destructive" };
  return { label: "Needs review", variant: "outline" };
}

const SEVERITIES: Severity[] = ["critical", "high", "medium", "low", "info"];
const KINDS: FindingKind[] = ["sast", "secret", "sca", "config", "ioc"];
const KIND_LABELS: Record<FindingKind, string> = {
  sast: "Code (SAST)",
  secret: "Secrets",
  sca: "Dependencies (SCA)",
  config: "Framework misconfig",
  ioc: "IOC",
};
const ALL = "__all__";
// Findings-per-page choices: default 15, selectable up to 30.
const PAGE_SIZE_OPTIONS = [15, 20, 25, 30];

function fileLine(file: string, line: number | null) {
  return line ? `${file}:${line}` : file;
}

function timeAgo(dateStr: string) {
  // parseApiDate for the same reason as stageElapsed below: bare backend timestamps are UTC.
  const diffMs = Date.now() - parseApiDate(dateStr).getTime();
  const mins = Math.round(diffMs / 60000);
  if (mins < 1) return "just now";
  if (mins < 60) return `${mins} minute${mins === 1 ? "" : "s"} ago`;
  const hours = Math.round(mins / 60);
  if (hours < 24) return `${hours} hour${hours === 1 ? "" : "s"} ago`;
  const days = Math.round(hours / 24);
  return `${days} day${days === 1 ? "" : "s"} ago`;
}

// Re-scanning a manual (non-connected) repo needs the token re-entered — the original
// token is transient and cleared once the scan is claimed, never persisted anywhere.
function RescanDialog({
  projectId,
  scan,
  open,
  onClose,
}: {
  projectId: string;
  scan: Scan;
  open: boolean;
  onClose: () => void;
}) {
  const router = useRouter();
  const queryClient = useQueryClient();
  const [token, setToken] = useState("");

  const rescan = useMutation({
    mutationFn: () =>
      createCloudScan(projectId, {
        repo_url: scan.repo_url ?? undefined,
        branch: scan.branch ?? undefined,
        repo_token: token || undefined,
        scan_label: scan.scan_label ?? undefined,
      }),
    onSuccess: (createdScan) => {
      queryClient.invalidateQueries({ queryKey: queryKeys.projects.scans(projectId) });
      toast.success("Re-scan started");
      onClose();
      router.push(`/projects/${projectId}/scans/${createdScan.id}`);
    },
    onError: (err) => toast.error(err instanceof ApiError ? err.message : "Failed to start re-scan"),
  });

  return (
    <Dialog open={open} onOpenChange={(o) => !o && onClose()}>
      <DialogContent size="md">
        <DialogHeader>
          <DialogTitle>Re-scan repository</DialogTitle>
          <DialogDescription>
            Re-clones <code>{scan.repo_url}</code>
            {scan.branch ? ` (${scan.branch})` : ""} and scans it again. Provide an access token if this is a
            private repo — the original token wasn&apos;t saved.
          </DialogDescription>
        </DialogHeader>
        <DialogBody>
          <div className="space-y-2 py-2">
            <Label htmlFor="rescan-token">Access token (private repos only)</Label>
            <Input
              id="rescan-token"
              type="password"
              autoComplete="off"
              value={token}
              onChange={(e) => setToken(e.target.value)}
            />
          </div>
        </DialogBody>
        <DialogFooter>
          <Button variant="outline" onClick={onClose}>
            Cancel
          </Button>
          <Button disabled={rescan.isPending} onClick={() => rescan.mutate()}>
            {rescan.isPending ? "Starting…" : "Start re-scan"}
          </Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  );
}

// Exported (rather than kept file-private) solely so it has a stable import path for its
// own test file -- it still has exactly one real call site, below in ScanDetailPage.
export function FindingItem({
  finding,
  expanded,
  onToggle,
  aiEnabled,
}: {
  finding: Finding;
  expanded: boolean;
  onToggle: () => void;
  /** From the page-level GET /ai/status query -- whether an AI provider is configured at all. */
  aiEnabled: boolean;
}) {
  const snippet = finding.evidence[0]?.snippet;
  const queryClient = useQueryClient();
  const router = useRouter();
  const canAnalyze = aiEnabled && finding.fingerprint != null;
  const copyFinding = () =>
    navigator.clipboard.writeText(findingToText(finding)).then(
      () => toast.success("Finding copied"),
      () => toast.error("Could not copy to the clipboard")
    );

  // Kick off a single-finding fix job, then jump to the project's Auto-Fix tab (deep-linked to
  // this finding) where the diff is reviewed. Nothing is applied here — review happens there.
  const autoFix = useMutation({
    mutationFn: () => triggerFindingAutoFix(finding.id),
    onSuccess: () => {
      toast.success("Generating a fix…");
      router.push(`/projects/${finding.project_id}/auto-fix/${finding.scan_id}?finding=${finding.id}`);
    },
    onError: (err) => toast.error(err instanceof ApiError ? err.message : "Failed to start Auto-Fix"),
  });

  const { data: analysis } = useQuery({
    queryKey: queryKeys.ai.findingInsight(finding.id),
    queryFn: () => getFindingAnalysis(finding.id),
    enabled: expanded && canAnalyze,
    refetchInterval: refetchWhileStatusActive<AiAnalysisResult<FindingInsight>>(),
  });

  const trigger = useMutation({
    mutationFn: (opts: { force?: boolean }) => triggerFindingAnalysis(finding.id, opts),
    onSuccess: (result) => {
      queryClient.setQueryData(queryKeys.ai.findingInsight(finding.id), result);
    },
    onError: (err) => toast.error(err instanceof ApiError ? err.message : "Failed to start AI analysis"),
  });

  const status = analysis?.status ?? "not_requested";
  const isAnalyzing = trigger.isPending || status === "queued" || status === "in_progress";
  // Once there's a terminal result, the top trigger button is replaced by the Re-analyze/
  // Retry button living inside the result subsection below -- but it stays visible (showing
  // a spinner) while a request is in flight, per the loading state in the spec.
  const hideTriggerButton = status === "completed" || status === "failed";
  const showResultSection = isAnalyzing || hideTriggerButton;
  const verdict = findingVerdict(analysis?.insight);
  // Display-only AI severity overlay: only when the AI actually differs from the scanner.
  const adjustedSeverity =
    analysis?.insight?.adjusted_severity && analysis.insight.adjusted_severity !== finding.severity
      ? analysis.insight.adjusted_severity
      : null;
  const hint = !aiEnabled
    ? "Configure an AI provider in Settings → AI Provider to enable this."
    : !canAnalyze
      ? "AI analysis isn't available for this finding."
      : undefined;

  return (
    <div className="overflow-hidden rounded-xl border border-border/70 bg-card/40 transition-colors hover:border-border">
      <button
        type="button"
        onClick={onToggle}
        className="flex w-full items-center gap-3.5 p-3.5 text-left transition-colors hover:bg-accent/40"
      >
        <ChevronRight
          className={cn("size-4 shrink-0 text-muted-foreground transition-transform duration-150", expanded && "rotate-90 text-primary")}
        />
        {finding.severity && <SeverityBadge severity={finding.severity} />}
        {finding.suppressed && (
          <Badge variant="outline" className="text-[10px]">
            {finding.suppressed_reason === "rule_retired"
              ? "Suppressed: rule retired"
              : finding.suppressed_reason === "accepted_risk"
                ? "Suppressed: accepted risk"
                : "Suppressed: false positive"}
          </Badge>
        )}
        {adjustedSeverity && (
          <span
            className="inline-flex items-center gap-1 text-xs text-muted-foreground font-mono"
            title={analysis?.insight?.severity_reasoning || "AI-adjusted severity"}
          >
            <span className="font-semibold text-ai">AI→</span>
            <SeverityBadge severity={adjustedSeverity} />
          </span>
        )}
        <div className="min-w-0 flex-1">
          <p className="truncate text-xs font-semibold text-foreground">{finding.rule_name || finding.rule_id || "Finding"}</p>
          <p className="truncate font-mono text-[11px] text-muted-foreground">
            {fileLine(finding.location.file, finding.location.start_line)}
          </p>
        </div>
        <div className="hidden shrink-0 gap-6 text-right text-xs md:flex">
          <div>
            <p className="text-[10px] uppercase font-mono text-muted-foreground">Category</p>
            <p className="font-medium text-xs text-foreground">{finding.category ?? "—"}</p>
          </div>
          <div>
            <p className="text-[10px] uppercase font-mono text-muted-foreground">Priority</p>
            <p className={cn("font-mono font-bold text-xs", finding.priority_tier && PRIORITY_CLASS[finding.priority_tier])}>
              {finding.priority_score != null ? finding.priority_score.toFixed(1) : "—"}
              {finding.priority_tier ? ` (${PRIORITY_LABELS[finding.priority_tier]})` : ""}
            </p>
          </div>
        </div>
      </button>
      {expanded && (
        <div className={cn("grid grid-cols-1 border-t border-border/70", snippet && "lg:grid-cols-12")}>
          {snippet && (
            <div className="lg:col-span-8">
              <CodeSnippet
                snippet={snippet}
                snippetStartLine={finding.evidence[0]?.start_line ?? null}
                highlightStart={finding.location.start_line}
                highlightEnd={finding.location.end_line ?? finding.location.start_line}
              />
            </div>
          )}
          <div
            className={cn(
              "space-y-4 border-t border-border bg-muted/30 p-4 lg:border-t-0",
              snippet ? "lg:col-span-4 lg:border-l" : ""
            )}
          >
            <div>
              <h6 className="text-xs font-semibold tracking-wide text-muted-foreground uppercase">
                Vulnerability Details
              </h6>
              {finding.cwe.length > 0 && (
                <p className="mt-1 font-mono text-xs text-muted-foreground">{finding.cwe.join(", ")}</p>
              )}
              <p className="mt-1 text-sm">{finding.rationale || finding.message}</p>
              {finding.fingerprint && (
                <div className="mt-2 text-muted-foreground">
                  <Fingerprint value={finding.fingerprint} />
                </div>
              )}
            </div>
            {finding.dependency && <DependencyDetails dep={finding.dependency} />}
            {finding.remediation && (
              <div>
                <h6 className="text-xs font-semibold tracking-wide text-muted-foreground uppercase">
                  Recommendation
                </h6>
                <pre className="mt-1 rounded-lg bg-primary/10 p-2 font-mono text-xs whitespace-pre-wrap text-primary">
                  {finding.remediation}
                </pre>
              </div>
            )}
            {/* One compact row. Status is changed on the Vulnerability page, not here. */}
            <div className="flex flex-wrap gap-1.5 border-t border-border pt-4">
              <Button variant="outline" size="xs" title="Copy this finding as text" onClick={copyFinding}>
                <Copy />
                Copy
              </Button>
              {!hideTriggerButton && (
                <Button
                  variant="outline"
                  size="xs"
                  disabled={!canAnalyze || isAnalyzing}
                  title={hint}
                  onClick={() => trigger.mutate({ force: false })}
                >
                  {isAnalyzing ? <Loader2 className="animate-spin" /> : <Sparkles />}
                  {isAnalyzing ? "Analyzing…" : "Analyze with AI"}
                </Button>
              )}
              <Button
                size="xs"
                disabled={!aiEnabled || autoFix.isPending}
                title={!aiEnabled ? "Configure an AI provider in Settings → AI Provider to enable this." : undefined}
                onClick={() => autoFix.mutate()}
              >
                <Wand2 />
                {autoFix.isPending ? "Starting…" : "Generate Fix"}
              </Button>
            </div>
            {/* Deliberately a separate, visually distinct block from Vulnerability Details/
                Recommendation above -- a security tool's raw scanner output must stay separable
                from AI-generated content. */}
            {showResultSection && (
              <div className="space-y-2 border-t border-border pt-4">
                <div className="flex items-center justify-between gap-2">
                  <h6 className="text-xs font-semibold tracking-wide text-muted-foreground uppercase">
                    AI Analysis
                  </h6>
                  {/* Progress for single-finding analysis: QUEUED → ANALYZING → (self-hides).
                      Mirrors the bulk badge so the user sees it's working, not stuck. */}
                  <AiStatusBadge status={analysis?.status} startedAt={analysis?.started_at} refId={finding.fingerprint} />
                </div>
                {isAnalyzing && (
                  <div className="space-y-2">
                    <Skeleton className="h-4 w-1/3" />
                    <Skeleton className="h-16 w-full" />
                  </div>
                )}
                {status === "completed" && analysis?.insight && (
                  <div className="space-y-2 rounded-lg border border-border bg-background p-3">
                    <div className="flex flex-wrap items-center gap-2">
                      {verdict && <Badge variant={verdict.variant}>{verdict.label}</Badge>}
                      {analysis.insight.analysis_confidence != null && (
                        <span className="text-xs text-muted-foreground">
                          AI confidence: {Math.round(analysis.insight.analysis_confidence * 100)}%
                        </span>
                      )}
                      {/* NOT "duplicate" — every occurrence is a real issue to fix. This flags that
                          the same rule recurs elsewhere so it isn't dismissed as a one-off. */}
                      {analysis.insight.similar_finding_count > 0 && (
                        <Badge variant="outline" title="The same vulnerability rule was found elsewhere in this scan. Each location must be fixed.">
                          Found in {analysis.insight.similar_finding_count} other{" "}
                          {analysis.insight.similar_finding_count === 1 ? "location" : "locations"} — fix each
                        </Badge>
                      )}
                    </div>
                    {analysis.insight.adjusted_severity &&
                      analysis.insight.adjusted_severity !== finding.severity && (
                        <p className="text-sm">
                          <span className="font-medium">AI severity: </span>
                          <span className="uppercase">{finding.severity ?? "—"}</span>
                          {" → "}
                          <span className="font-semibold uppercase">{analysis.insight.adjusted_severity}</span>
                          {analysis.insight.severity_reasoning ? ` — ${analysis.insight.severity_reasoning}` : ""}
                        </p>
                      )}
                    {analysis.insight.explanation && <p className="text-sm">{analysis.insight.explanation}</p>}
                    {analysis.insight.improved_description && (
                      <p className="text-sm text-muted-foreground">{analysis.insight.improved_description}</p>
                    )}
                    <Button
                      variant="outline"
                      size="sm"
                      disabled={trigger.isPending}
                      onClick={() => trigger.mutate({ force: true })}
                    >
                      <RefreshCw />
                      Re-analyze
                    </Button>
                  </div>
                )}
                {status === "failed" && (
                  <>
                    <Alert variant="destructive">
                      <AlertTitle>AI analysis failed</AlertTitle>
                      <AlertDescription>{analysis?.error_message || "Something went wrong."}</AlertDescription>
                    </Alert>
                    <Button
                      variant="outline"
                      size="sm"
                      disabled={trigger.isPending}
                      onClick={() => trigger.mutate({ force: false })}
                    >
                      Retry
                    </Button>
                  </>
                )}
              </div>
            )}
          </div>
        </div>
      )}
    </div>
  );
}

/** What a dependency finding is about: the advisory text alone never names the package or the fix version. */
function DependencyDetails({ dep }: { dep: NonNullable<Finding["dependency"]> }) {
  const rows: [string, React.ReactNode][] = [
    ["Package", dep.ecosystem ? `${dep.package ?? "—"} (${dep.ecosystem})` : (dep.package ?? "—")],
    ["Installed", dep.installed_version ?? "—"],
    [
      "Fixed in",
      dep.fixed_version ? (
        <span className="text-primary">{dep.fixed_version}</span>
      ) : (
        <span className="text-muted-foreground">no fixed version known</span>
      ),
    ],
  ];
  if (dep.vulnerable_range) rows.push(["Affected", dep.vulnerable_range]);
  if (dep.direct != null) rows.push(["Type", dep.direct ? "Direct" : "Transitive"]);
  if (dep.manifest) rows.push(["Manifest", dep.manifest]);
  if (dep.advisory_ids.length) rows.push(["Advisories", dep.advisory_ids.join(", ")]);
  return (
    <div>
      <h6 className="text-xs font-semibold tracking-wide text-muted-foreground uppercase">Dependency</h6>
      <dl className="mt-1 grid grid-cols-[auto_1fr] gap-x-3 gap-y-1 text-sm">
        {rows.map(([label, value]) => (
          <Fragment key={label}>
            <dt className="text-muted-foreground">{label}</dt>
            <dd className="font-mono break-all">{value}</dd>
          </Fragment>
        ))}
      </dl>
    </div>
  );
}

/** One labelled fact in the scan header: the label is quiet, the value is what the eye should land on. */
function ScanFact({
  label,
  mono = false,
  title,
  children,
}: {
  label: string;
  mono?: boolean;
  title?: string;
  children: React.ReactNode;
}) {
  return (
    <div className="flex items-baseline gap-1.5" title={title}>
      <dt className="legend text-muted-foreground">{label}</dt>
      <dd className={mono ? "font-mono text-foreground" : "text-foreground"}>{children}</dd>
    </div>
  );
}

export default function ScanDetailPage() {
  const { projectId, scanId } = useParams<{ projectId: string; scanId: string }>();
  const router = useRouter();
  const queryClient = useQueryClient();
  const [severity, setSeverity] = useState<Severity>();
  const [kind, setKind] = useState<FindingKind>();
  const [owaspFilter, setOwaspFilter] = useState<string>();
  const [priority, setPriority] = useState<PriorityTier>();
  const [showSuppressed, setShowSuppressed] = useState(false);
  const [search, setSearch] = useState("");
  const [page, setPage] = useState(1);
  // Findings per page — user-selectable (default 15, up to 30, see PAGE_SIZE_OPTIONS).
  const [pageSize, setPageSize] = useState(15);
  const [expanded, setExpanded] = useState<Set<string>>(new Set());
  const [downloadingPdf, setDownloadingPdf] = useState(false);
  const [rescanDialogOpen, setRescanDialogOpen] = useState(false);

  function toggleExpanded(id: string) {
    setExpanded((prev) => {
      const next = new Set(prev);
      if (next.has(id)) next.delete(id);
      else next.add(id);
      return next;
    });
  }

  async function handleDownloadPdf() {
    setDownloadingPdf(true);
    try {
      const { blob, filename } = await downloadReportPdf(scanId);
      const url = URL.createObjectURL(blob);
      const a = document.createElement("a");
      a.href = url;
      a.download = filename ?? `scan-${scanId}-report.pdf`;
      a.click();
      URL.revokeObjectURL(url);
    } catch (err) {
      toast.error(err instanceof ApiError ? err.message : "Failed to download PDF report");
    } finally {
      setDownloadingPdf(false);
    }
  }

  const { data: project } = useQuery({
    queryKey: queryKeys.projects.detail(projectId),
    queryFn: () => getProject(projectId),
  });

  const { data: scan, isLoading: scanLoading, error: scanError } = useQuery({
    queryKey: queryKeys.scans.detail(scanId),
    queryFn: () => getScan(scanId),
    refetchInterval: refetchWhileStatusActive<Scan>(),
  });

  // Direct one-click re-scan when the scan came from a connected repo (credential is
  // stored, nothing to re-enter). Manual repo_url scans go through RescanDialog instead,
  // since their token is transient and was never persisted.
  const rescan = useMutation({
    mutationFn: () =>
      // An explicit Re-scan is "Rescan anyway": skip the up-to-date short circuit.
      createCloudScan(projectId, {
        project_repo_id: scan!.project_repo_id!,
        scan_label: scan!.scan_label ?? undefined,
        force: true,
      }),
    onSuccess: (createdScan) => {
      queryClient.invalidateQueries({ queryKey: queryKeys.projects.scans(projectId) });
      if (createdScan.outcome === "already_syncing") toast.info("A scan of this repository is already running");
      else toast.success("Re-scan started");
      router.push(`/projects/${projectId}/scans/${createdScan.id}`);
    },
    onError: (err) => toast.error(err instanceof ApiError ? err.message : "Failed to start re-scan"),
  });

  // Scan-level Auto-Fix: enqueue a fix-generation job for the scan's findings, then jump to the
  // project's Auto-Fix tab (scoped to this scan) to review the proposed diffs.
  const autoFix = useMutation({
    mutationFn: () => triggerScanAutoFix(scanId),
    onSuccess: () => {
      toast.success("Generating fixes…");
      router.push(`/projects/${projectId}/auto-fix/${scanId}`);
    },
    onError: (err) => toast.error(err instanceof ApiError ? err.message : "Failed to start Auto-Fix"),
  });

  const completed = scan?.status === "completed";
  const repo = repoIdentity(scan?.repo_url);
  const repoHref = safeRepoHref(scan?.repo_url);

  const { data: report } = useQuery({
    queryKey: queryKeys.scans.report(scanId),
    queryFn: () => getReport(scanId),
    enabled: completed,
    retry: false,
  });

  const { data: findings, isLoading: findingsLoading } = useQuery({
    queryKey: queryKeys.scans.findings(scanId, {
      severity,
      kind,
      owasp: owaspFilter,
      priority,
      suppressed: showSuppressed,
      page,
      pageSize,
    }),
    queryFn: () =>
      listFindings(scanId, { severity, kind, owasp: owaspFilter, priority, suppressed: showSuppressed, page, pageSize }),
    enabled: completed,
    retry: false,
    // Keep the current page visible while the next page loads. Without this, `findings` goes
    // undefined mid-fetch, `findingsTotalPages` collapses to 1, and the snap-back below would
    // immediately bounce `page` back to 1 — which made Next/Previous appear to do nothing.
    placeholderData: keepPreviousData,
  });

  const findingsTotalPages = findings ? Math.max(1, Math.ceil(findings.total / pageSize)) : 1;
  // Snap `page` back if a filter/page-size change shrank the result set below the current page
  // (adjust-during-render pattern). Guarded on `findings` being present so it never fires during
  // a page refetch — that false trigger was the pagination bug.
  const [prevFindingsTotalPages, setPrevFindingsTotalPages] = useState(findingsTotalPages);
  if (findings && findingsTotalPages !== prevFindingsTotalPages) {
    setPrevFindingsTotalPages(findingsTotalPages);
    if (page > findingsTotalPages) setPage(findingsTotalPages);
  }

  // Filters/page-size re-query server-side, so reset to page 1 whenever any of them changes.
  function resetToFirstPage() {
    setPage(1);
  }

  const { data: aiStatus } = useQuery({
    queryKey: queryKeys.ai.status(projectId),
    queryFn: () => getAiStatus(projectId),
  });
  const aiEnabled = aiStatus?.enabled ?? false;

  const { data: scanAnalysis } = useQuery({
    queryKey: queryKeys.ai.scanInsight(scanId),
    queryFn: () => getScanAnalysis(scanId),
    enabled: completed,
    refetchInterval: refetchWhileStatusActive<AiAnalysisResult<ScanInsight>>(),
    retry: false,
  });

  const triggerScan = useMutation({
    mutationFn: (opts: { force?: boolean }) => triggerScanAnalysis(scanId, opts),
    onSuccess: (result) => {
      queryClient.setQueryData(queryKeys.ai.scanInsight(scanId), result);
    },
    onError: (err) => toast.error(err instanceof ApiError ? err.message : "Failed to start AI analysis"),
  });
  const scanAnalysisStatus = scanAnalysis?.status ?? "not_requested";
  const scanAnalysisLoading =
    triggerScan.isPending || scanAnalysisStatus === "queued" || scanAnalysisStatus === "in_progress";

  const owaspData = useMemo(() => owaspChartData(report?.stats.by_owasp), [report]);

  const visibleFindings = useMemo(() => {
    const items = findings?.items ?? [];
    if (!search) return items;
    const q = search.toLowerCase();
    return items.filter((f) =>
      [f.message, f.rule_id, f.rule_name, f.location.file, f.fingerprint].some((v) => (v ?? "").toLowerCase().includes(q))
    );
  }, [findings, search]);

  if (scanError && !scan) {
    // A link from an alert is opened by people who may not be on the project: say so, don't spin.
    const status = scanError instanceof ApiError ? scanError.status : null;
    return (
      <EmptyState
        title={
          status === 403
            ? "You don't have access to this project"
            : status === 404
              ? "Scan not found"
              : "Couldn't load this scan"
        }
        description={
          status === 403
            ? "Ask a project owner to add you as a member, then open the link again."
            : status === 404
              ? "It may have been deleted, or the link is wrong."
              : scanError.message
        }
      />
    );
  }

  if (scanLoading || !scan) {
    return <Skeleton className="h-40 w-full" />;
  }

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-start justify-between gap-4">
        <div className="space-y-2">
          <Breadcrumbs
            items={[
              { label: "Projects", href: "/projects" },
              { label: project?.name ?? projectId, href: `/projects/${projectId}?tab=scans` },
              { label: "Scan" },
            ]}
          />
          <div className="flex flex-wrap items-center gap-2">
            <h1 className="text-2xl font-semibold tracking-tight" title={scan.repo_url ?? undefined}>
              {repo?.name ?? "Scan"}
            </h1>
            <ScanTypeBadge scanType={scan.scan_type} />
            <ScanStatusBadge status={scan.status} scanId={scan.id} />
            <AiStatusBadge
              refId={scanId}
              status={scanAnalysis?.status}
              startedAt={scanAnalysis?.started_at}
              progressCompleted={scanAnalysis?.progress_completed}
              progressTotal={scanAnalysis?.progress_total}
            />
          </div>
          <dl className="flex flex-wrap items-baseline gap-x-5 gap-y-1 text-sm">
            {repo && (
              <ScanFact label="Repository">
                {repoHref ? (
                  <a href={repoHref} target="_blank" rel="noreferrer noopener" className="underline-offset-2 hover:underline">
                    {repo.owner ? `${repo.owner} / ${repo.name}` : repo.name}
                  </a>
                ) : (
                  repo.owner ? `${repo.owner} / ${repo.name}` : repo.name
                )}
              </ScanFact>
            )}
            {scan.branch && (
              <ScanFact label="Branch" mono>
                {scan.branch}
              </ScanFact>
            )}
            {scan.git_commit && (
              <ScanFact label="Commit" mono title={scan.git_commit}>
                {scan.git_commit.slice(0, 7)}
              </ScanFact>
            )}
            {scan.scan_label && <ScanFact label="Label">{scan.scan_label}</ScanFact>}
            <ScanFact label="Created">{new Date(scan.created_at).toLocaleString()}</ScanFact>
            {scan.triggered_by === "sync" && <ScanFact label="Trigger">Repo sync</ScanFact>}
            {scan.triggered_by === "ci" && (
              <ScanFact label="Trigger">
                CI{scan.ci_provider ? ` (${CI_PROVIDER_LABELS[scan.ci_provider] ?? scan.ci_provider})` : ""}
              </ScanFact>
            )}
            {scan.ci_build_url && /^https?:\/\//.test(scan.ci_build_url) && (
              <ScanFact label="Build">
                <a
                  href={scan.ci_build_url}
                  target="_blank"
                  rel="noopener noreferrer"
                  className="underline underline-offset-2"
                >
                  {scan.ci_build_number || "Build"}
                </a>
              </ScanFact>
            )}
          </dl>
        </div>
        <div className="flex flex-wrap items-center gap-2">
          {scan.scan_type === "cloud" && (scan.project_repo_id || scan.repo_url) && (
            <Button
              variant="outline"
              disabled={rescan.isPending}
              onClick={() => (scan.project_repo_id ? rescan.mutate() : setRescanDialogOpen(true))}
            >
              <RefreshCw />
              {rescan.isPending ? "Starting…" : "Re-scan"}
            </Button>
          )}
          {completed && (
            <>
              <Button variant="outline" disabled={downloadingPdf} onClick={handleDownloadPdf}>
                <Download />
                {downloadingPdf ? "Preparing…" : "Generate Report"}
              </Button>
              <Button
                variant="outline"
                disabled={!aiEnabled || scanAnalysisLoading}
                title={!aiEnabled ? "Configure an AI provider in Settings → AI Provider to enable this." : undefined}
                onClick={() => triggerScan.mutate({ force: scanAnalysisStatus !== "not_requested" })}
              >
                {scanAnalysisLoading ? <Loader2 className="animate-spin" /> : <Sparkles />}
                {scanAnalysisLoading ? "Analyzing…" : "AI Analysis"}
              </Button>
              <Button
                disabled={!aiEnabled || autoFix.isPending}
                title={!aiEnabled ? "Configure an AI provider in Settings → AI Provider to enable this." : undefined}
                onClick={() => autoFix.mutate()}
              >
                <Wand2 />
                {/* Not "Auto-Fix All": one run covers a batch, and the allowance may trim it
                    further. The Auto-Fix workspace this navigates to shows how many findings
                    are still uncovered and lets the user run again. */}
                {autoFix.isPending ? "Starting…" : "Auto-Fix"}
              </Button>
            </>
          )}
          <DeleteScanButton scan={scan} onDeleted={() => router.push(`/projects/${projectId}?tab=scans`)} />
        </div>
      </div>

      {scan.scan_type === "cloud" && scan.repo_url && !scan.project_repo_id && (
        <RescanDialog
          projectId={projectId}
          scan={scan}
          open={rescanDialogOpen}
          onClose={() => setRescanDialogOpen(false)}
        />
      )}

      {scan.status === "failed" && (
        <Alert variant="destructive">
          <AlertTitle>
            Scan failed{scan.stage ? ` while ${SCAN_STAGE_LABELS[scan.stage].toLowerCase()}` : ""}
          </AlertTitle>
          <AlertDescription>{scan.error_message || "Scan failed."}</AlertDescription>
          {/* Only a portal admin is sent this; a member's response carries null, so nothing renders. */}
          {scan.admin_error_detail && (
            <AlertDescription className="mt-2 border-t border-border/50 pt-2">
              <span className="font-mono text-[11px] uppercase tracking-widest">Portal detail</span>
              <span className="mt-1 block whitespace-pre-wrap break-words font-mono text-xs">
                {scan.admin_error_detail}
              </span>
            </AlertDescription>
          )}
        </Alert>
      )}

      {scan.status === "queued" && <QueueNotice kind="cloud_scan" refId={scan.id} />}

      {scan.status === "running" && (
        <ScanProgress stage={scan.stage} stageStartedAt={scan.stage_started_at} startedAt={scan.started_at} />
      )}

      {!completed && scan.status === "pending" && (
        <Alert>
          <AlertTitle>Waiting for the scanner</AlertTitle>
          <AlertDescription>Waiting for the scanner to report…</AlertDescription>
        </Alert>
      )}

      {completed && (
        <>
          {/* The four severities are one comparable set, so they read as a strip rather
              than four cards — and all four are shown, not just critical: a scan with 0
              critical and 40 high used to render as a clean bill of health. */}
          <MetricStrip
            metrics={(["critical", "high", "medium", "low"] as const).map((severity) => ({
              label: severity[0].toUpperCase() + severity.slice(1),
              value: report?.stats.by_severity[severity] ?? 0,
              tone: severity,
            }))}
          />

          <div className="grid grid-cols-2 gap-4 md:grid-cols-3">
            {[
              { label: "Total Findings", value: report?.stats.total_findings ?? findings?.total ?? 0 },
              { label: "Files Scanned", value: report?.stats.files_scanned ?? "—" },
              {
                label: "Duration",
                value: report?.duration_ms != null ? `${(report.duration_ms / 1000).toFixed(1)}s` : "—",
              },
            ].map((stat) => (
              <StatCard key={stat.label} size="sm" {...stat} />
            ))}
          </div>

          {report != null && (
            <div className="flex flex-wrap items-center gap-2 text-sm text-muted-foreground">
              <span>Findings by scanner:</span>
              {KINDS.map((k) => (
                <Badge key={k} variant="outline">
                  {KIND_LABELS[k]}: {report.stats.by_kind[k] ?? 0}
                </Badge>
              ))}
            </div>
          )}

          {report != null && report.frameworks.length > 0 && (
            <div className="flex flex-wrap items-center gap-2 text-sm text-muted-foreground">
              <span>Frameworks detected:</span>
              {report.frameworks.map((fw, i) => (
                <Badge
                  key={`${fw.framework}-${fw.confidence}-${i}`}
                  variant="outline"
                  title={fw.files != null ? `${fw.files} file(s)` : undefined}
                >
                  {fw.framework}
                  {fw.confidence ? ` (${fw.confidence})` : ""}
                </Badge>
              ))}
            </div>
          )}

          <ScanRegressionSection projectId={projectId} scanId={scanId} />

          <Card>
            <CardHeader>
              <CardTitle className="text-sm font-normal text-muted-foreground">OWASP Top 10 Compliance</CardTitle>
            </CardHeader>
            <CardContent>
              <OwaspChart data={owaspData} activeCategory={owaspFilter} onSelectCategory={(code) =>
                setOwaspFilter((prev) => (prev === code ? undefined : code))
              } />
            </CardContent>
          </Card>

          {/* Only rendered once AI analysis has actually been requested for this scan --
              otherwise this page looks exactly as it does today. */}
          {scanAnalysis && scanAnalysisStatus !== "not_requested" && (
            <Card>
              <CardHeader>
                <CardTitle className="text-sm font-normal text-muted-foreground">AI Analysis</CardTitle>
              </CardHeader>
              <CardContent className="space-y-4">
                {scanAnalysisStatus === "queued" ? (
                  <QueueNotice kind="ai_analysis" refId={scanId} />
                ) : (
                  scanAnalysisLoading && (
                    <Alert>
                      <AlertTitle>Analyzing findings…</AlertTitle>
                      <AlertDescription>
                        This runs in the background — this page updates automatically.
                      </AlertDescription>
                    </Alert>
                  )
                )}
                {scanAnalysisStatus === "completed" && scanAnalysis.insight && (
                  <>
                    <Alert>
                      <AlertTitle>Summary</AlertTitle>
                      <AlertDescription>{scanAnalysis.insight.summary || "No summary available."}</AlertDescription>
                    </Alert>
                    <div className="grid grid-cols-2 gap-4 md:grid-cols-3">
                      <StatCard
                        size="sm"
                        label="Findings Analyzed"
                        value={scanAnalysis.insight.total_findings_analyzed ?? "—"}
                      />
                      <StatCard
                        size="sm"
                        label="Possible False Positives"
                        value={scanAnalysis.insight.false_positive_count ?? "—"}
                      />
                    </div>
                    {scanAnalysis.insight.top_recommendations.length > 0 && (
                      <div>
                        <h6 className="text-xs font-semibold tracking-wide text-muted-foreground uppercase">
                          Top Recommendations
                        </h6>
                        <ul className="mt-1 list-disc space-y-1 pl-5 text-sm">
                          {scanAnalysis.insight.top_recommendations.map((rec, i) => (
                            <li key={i}>{rec}</li>
                          ))}
                        </ul>
                      </div>
                    )}
                  </>
                )}
                {scanAnalysisStatus === "failed" && (
                  <>
                    <Alert variant="destructive">
                      <AlertTitle>AI analysis failed</AlertTitle>
                      <AlertDescription>{scanAnalysis.error_message || "Something went wrong."}</AlertDescription>
                    </Alert>
                    <Button
                      variant="outline"
                      size="sm"
                      disabled={triggerScan.isPending}
                      onClick={() => triggerScan.mutate({ force: false })}
                    >
                      Retry
                    </Button>
                  </>
                )}
              </CardContent>
            </Card>
          )}

          {scan.suppressed_count > 0 && (
            <div className="flex flex-wrap items-center justify-between gap-2 rounded-lg border border-border/70 px-3 py-2 text-xs text-muted-foreground">
              <span>
                {scan.suppressed_count} suppressed: admin-accepted false positive or accepted risk, or a retired rule. They are kept for the
                audit trail and are not counted in the totals above.
              </span>
              <Button
                variant="outline"
                size="sm"
                onClick={() => {
                  setShowSuppressed((v) => !v);
                  resetToFirstPage();
                }}
              >
                {showSuppressed ? "Show active findings" : "Show suppressed"}
              </Button>
            </div>
          )}

          <FilterBar
            search={search}
            onSearchChange={setSearch}
            searchPlaceholder="Search rule, file or fingerprint…"
            facets={[
              {
                type: "select",
                value: severity ?? ALL,
                onChange: (v) => {
                  setSeverity(v === ALL ? undefined : (v as Severity));
                  resetToFirstPage();
                },
                placeholder: "Severity",
                options: [{ value: ALL, label: "All severities" }, ...SEVERITIES.map((s) => ({ value: s, label: s }))],
              },
              {
                type: "select",
                value: kind ?? ALL,
                onChange: (v) => {
                  setKind(v === ALL ? undefined : (v as FindingKind));
                  resetToFirstPage();
                },
                placeholder: "Kind",
                options: [{ value: ALL, label: "All kinds" }, ...KINDS.map((k) => ({ value: k, label: k }))],
              },
              {
                type: "select",
                value: owaspFilter ?? ALL,
                onChange: (v) => {
                  setOwaspFilter(v === ALL ? undefined : v);
                  resetToFirstPage();
                },
                placeholder: "OWASP category",
                options: [
                  { value: ALL, label: "All OWASP categories" },
                  ...Object.entries(OWASP_TITLES).map(([code, title]) => ({ value: code, label: `${code} — ${title}` })),
                ],
              },
              {
                type: "select",
                value: priority ?? ALL,
                onChange: (v) => {
                  setPriority(v === ALL ? undefined : (v as PriorityTier));
                  resetToFirstPage();
                },
                placeholder: "Priority",
                options: [
                  { value: ALL, label: "All priorities" },
                  ...PRIORITY_TIERS.map((p) => ({ value: p, label: PRIORITY_LABELS[p] })),
                ],
              },
            ]}
          />

          <DataTableCard
            bare
            isLoading={findingsLoading}
            isError={false}
            isEmpty={!!findings && visibleFindings.length === 0}
            emptyState={
              <EmptyState
                title={`No findings${severity || kind || owaspFilter || priority || search ? " match this filter" : ""}.`}
              />
            }
          >
            <div className="space-y-2">
              {visibleFindings.map((f) => (
                <FindingItem
                  key={f.id}
                  finding={f}
                  expanded={expanded.has(f.id)}
                  onToggle={() => toggleExpanded(f.id)}
                  aiEnabled={aiEnabled}
                />
              ))}
            </div>
          </DataTableCard>
          {findings && findings.total > 0 && (
            <div className="flex flex-wrap items-center justify-between gap-2">
              <div className="flex items-center gap-2 text-xs text-muted-foreground">
                {/* ponytail: search filters only the current page's items, not the whole scan.
                    Server-side text search is out of scope; page + facet filters cover navigation. */}
                <span>
                  Page {page} of {findingsTotalPages} · {findings.total} findings
                </span>
                <span aria-hidden>·</span>
                <span className="flex items-center gap-1">
                  Show
                  <Select
                    value={String(pageSize)}
                    onValueChange={(v) => {
                      setPageSize(Number(v));
                      resetToFirstPage();
                    }}
                  >
                    <SelectTrigger size="sm" className="h-7 w-[4.5rem]">
                      <SelectValue />
                    </SelectTrigger>
                    <SelectContent>
                      {PAGE_SIZE_OPTIONS.map((n) => (
                        <SelectItem key={n} value={String(n)}>
                          {n}
                        </SelectItem>
                      ))}
                    </SelectContent>
                  </Select>
                  per page
                </span>
              </div>
              <div className="flex gap-2">
                <Button
                  variant="outline"
                  size="sm"
                  disabled={page <= 1}
                  onClick={() => setPage((p) => Math.max(1, p - 1))}
                >
                  Previous
                </Button>
                <Button
                  variant="outline"
                  size="sm"
                  disabled={page >= findingsTotalPages}
                  onClick={() => setPage((p) => p + 1)}
                >
                  Next
                </Button>
              </div>
            </div>
          )}
          <footer className="border-t border-border pt-6 text-center text-xs text-muted-foreground">
            thinkShield Security Platform Scan Engine
            {report?.scanner_version || scan.scanner_version ? ` v${(report?.scanner_version ?? scan.scanner_version)!.replace(/^v/i, "")}` : ""}
            {scan.rule_pack_version != null
              ? ` · rule pack v${scan.rule_pack_version}${scan.custom_rules_ran ? " (custom rules ran)" : ""}`
              : ""}
            {" · "}
            Last scan completed {timeAgo(scan.completed_at ?? scan.created_at)}.
          </footer>
        </>
      )}
    </div>
  );
}
