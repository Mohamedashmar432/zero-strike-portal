import { apiFetch } from "./client";
import type { SeverityCounts } from "./dashboard";
import type { CiProvider, ScanStatus, ScanType } from "./scans";
import type { Page } from "./users";

export type ScanStatusCounts = Record<ScanStatus, number>;

export type ProjectStatsItem = {
  project_id: string;
  /** All-time volume: every finding ever ingested, summed across scans. Not current exposure. */
  total_findings: number;
  findings_by_severity: SeverityCounts;
  /** Current exposure: the latest completed scan per repository. What the list renders. */
  current_findings: number;
  current_findings_by_severity: SeverityCounts;
  scan_status_counts: ScanStatusCounts;
  risk_repo_count: number;
  total_repo_count: number;
};

/** Monthly cloud-scan allowance (UTC calendar month). CI/CD scans are never counted. */
export type CloudScanQuota = {
  used: number;
  limit: number;
  remaining: number;
  period_start: string;
  resets_at: string;
  /** True when `limit` is the workspace default rather than this project's own override. */
  is_default: boolean;
};

export type Project = {
  id: string;
  /** Present on detail; may be absent on list rows. */
  cloud_scan_quota?: CloudScanQuota | null;
  name: string;
  description: string | null;
  owner_id: string;
  is_archived: boolean;
  scan_count: number;
  last_scan_at: string | null;
  report_template: "standard" | "executive" | null;
  cicd_fail_on: "none" | "critical" | "high";
  legal_hold?: boolean;
  created_at: string;
  updated_at: string;
  my_role: "owner" | "collaborator" | "viewer" | "admin" | "auditor";
  // Only populated on getProject() — see backend ProjectResponse docstring.
  total_findings: number | null;
  findings_by_severity: SeverityCounts | null;
  scan_status_counts: ScanStatusCounts | null;
  risk_repo_count: number | null;
  total_repo_count: number | null;
};

export type ScanHistoryItem = {
  scan_id: string;
  status: ScanStatus;
  created_at: string;
  completed_at: string | null;
  total_findings: number;
  findings_by_severity: SeverityCounts;
  // Populated by scan-activity: scan kind + who/what started it (member name, CI provider, host).
  scan_type: ScanType | null;
  scanned_by: string | null;
  triggered_by?: string | null;
  branch?: string | null;
  git_commit?: string | null;
  ci_provider?: CiProvider | null;
  ci_build_number?: string | null;
  ci_build_url?: string | null;
};

export type OwaspSummary = {
  project_id: string;
  project_repo_id: string | null;
  by_owasp: Record<string, number>;
};

export type RepoScanGroup = {
  repo_id: string | null; // null = the synthetic "Unlinked scans" group
  repo_label: string;
  provider: string | null;
  scans: ScanHistoryItem[]; // newest -> oldest
};

export type ProjectScanActivity = {
  repos: RepoScanGroup[];
  // Live posture: sum of each repo's most recent completed scan (not the all-time total).
  current_findings: SeverityCounts;
  current_findings_total: number;
};

// True once any repo has a completed scan. Deliberately not `project.last_scan_at`, which
// is set by scans that failed or never finished.
export function hasCompletedScan(a?: ProjectScanActivity): boolean {
  return !!a?.repos.some((g) => g.scans.some((s) => s.status === "completed"));
}

// ponytail: list pages render one page, so default to the backend max; add a pager past 100 projects.
export function listProjects(page = 1, pageSize = 100) {
  return apiFetch<Page<Project>>(`/projects?page=${page}&page_size=${pageSize}`);
}

// Batched — one call for the whole projects list table, avoids N+1 per-row stat fetches.
export function getProjectsStats() {
  return apiFetch<{ items: Record<string, ProjectStatsItem> }>("/projects/stats");
}

export function getProject(id: string) {
  return apiFetch<Project>(`/projects/${id}`);
}

export function getRepoScanHistory(projectId: string, repoId: string, limit = 30) {
  return apiFetch<ScanHistoryItem[]>(`/projects/${projectId}/repos/${repoId}/scan-history?limit=${limit}`);
}

export function getProjectScanActivity(projectId: string) {
  return apiFetch<ProjectScanActivity>(`/projects/${projectId}/scan-activity`);
}

export type ScanHistoryPageItem = ScanHistoryItem & { repo_id: string | null; repo_label: string };

export type ScanHistoryPage = {
  items: ScanHistoryPageItem[];
  total: number;
  page: number;
  page_size: number;
};

export type ScanHistoryParams = {
  repoId?: string; // "unlinked" = scans with no repo
  since?: string; // ISO datetime, inclusive
  until?: string; // ISO datetime, exclusive
  status?: string;
  scanType?: string;
  page?: number;
  pageSize?: number;
};

export function getProjectScanHistory(projectId: string, p: ScanHistoryParams = {}) {
  const q = new URLSearchParams();
  if (p.repoId) q.set("repo_id", p.repoId);
  if (p.since) q.set("since", p.since);
  if (p.until) q.set("until", p.until);
  if (p.status) q.set("status", p.status);
  if (p.scanType) q.set("scan_type", p.scanType);
  q.set("page", String(p.page ?? 1));
  q.set("page_size", String(p.pageSize ?? 25));
  return apiFetch<ScanHistoryPage>(`/projects/${projectId}/scan-history?${q.toString()}`);
}

export function getProjectOwaspSummary(projectId: string, projectRepoId?: string) {
  const params = projectRepoId ? `?project_repo_id=${encodeURIComponent(projectRepoId)}` : "";
  return apiFetch<OwaspSummary>(`/projects/${projectId}/owasp-summary${params}`);
}

export function createProject(input: { name: string; description?: string }) {
  return apiFetch<Project>("/projects", { method: "POST", body: JSON.stringify(input) });
}

export function updateProject(
  id: string,
  patch: {
    name?: string;
    description?: string;
    is_archived?: boolean;
    report_template?: "inherit" | "executive";
    cicd_fail_on?: "none" | "critical" | "high";
  }
) {
  return apiFetch<Project>(`/projects/${id}`, { method: "PATCH", body: JSON.stringify(patch) });
}

export function deleteProject(id: string) {
  return apiFetch<void>(`/projects/${id}`, { method: "DELETE" });
}
