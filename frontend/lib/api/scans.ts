import type { AiAnalysisStatus } from "./ai";
import { apiFetch } from "./client";
import type { SeverityCounts } from "./dashboard";
import type { Page } from "./users";

export type ScanType = "cloud" | "cicd";
export type ScanStatus = "pending" | "queued" | "running" | "completed" | "failed";
export type CiProvider = "github_actions" | "gitlab_ci" | "azure_pipelines";
export const CI_PROVIDER_LABELS: Record<CiProvider, string> = {
  github_actions: "GitHub Actions",
  gitlab_ci: "GitLab CI",
  azure_pipelines: "Azure Pipelines",
};
// Which phase of the cloud-scan pipeline a scan is in (running) or stopped in (failed).
// Diagnostics only -- key behaviour off `status`, never off this.
export type ScanStage = "validating" | "cloning" | "scanning" | "ingesting";

export const SCAN_STAGE_LABELS: Record<ScanStage, string> = {
  validating: "Checking the repository URL",
  cloning: "Cloning the repository",
  scanning: "Running the scanner",
  ingesting: "Saving results",
};

export type Scan = {
  id: string;
  project_id: string;
  scan_type: ScanType;
  triggered_by: "cli" | "ci" | "cloud" | "manual" | "sync";
  status: ScanStatus;
  api_key_id: string | null;
  scanner_version: string | null;
  hostname: string | null;
  git_commit: string | null;
  branch: string | null;
  scan_label: string | null;
  repo_url: string | null;
  project_repo_id: string | null;
  ci_provider: CiProvider | null;
  ci_build_id: string | null;
  ci_build_number: string | null;
  ci_build_url: string | null;
  created_by: string | null;
  started_at: string | null;
  completed_at: string | null;
  error_message: string | null;
  /** Portal-side failure detail (paths, disk, binary). Present only for a portal admin; null for everyone else. */
  admin_error_detail?: string | null;
  stage: ScanStage | null;
  stage_started_at: string | null;
  created_at: string;
  updated_at: string;
  // Latest scan-level AI analysis status (null = never requested); when active, when it started
  // + batch progress (completed/total) for the "AI analyzing · N%" tag.
  ai_analysis_status: AiAnalysisStatus | null;
  ai_analysis_started_at: string | null;
  ai_analysis_progress_completed: number;
  ai_analysis_progress_total: number;
  // Batched per-scan severity breakdown (see project_stats_service.get_severity_by_scan_ids) --
  // avoids a per-row report fetch for the scans list.
  findings_by_severity: SeverityCounts | null;
  // Rule pack the scan ran under; findings stored but not counted; whether portal custom rules ran.
  rule_pack_version: number | null;
  suppressed_count: number;
  custom_rules_ran: boolean;
};

export function listScans(
  projectId: string,
  page = 1,
  pageSize = 20,
  filters: { status?: ScanStatus; scanType?: ScanType } = {},
) {
  const params = new URLSearchParams({ page: String(page), page_size: String(pageSize) });
  if (filters.status) params.set("status", filters.status);
  if (filters.scanType) params.set("scan_type", filters.scanType);
  return apiFetch<Page<Scan>>(`/projects/${projectId}/scans?${params}`);
}

// What POST /projects/{id}/scans did. Only `scan_queued` creates a scan; for the other two the
// returned scan fields describe the existing scan (the completed one that already covers the remote
// head, or the queued/running one), so a caller that only reads `.id` still navigates somewhere sane.
export type ScanCreateOutcome = "scan_queued" | "up_to_date" | "already_syncing";
export type CreatedScan = Scan & { outcome: ScanCreateOutcome; remote_head_sha: string | null };

/** "Already scanned at main@abc1234" for an `up_to_date` create result. */
export function formatAlreadyScanned(scan: Pick<Scan, "branch" | "git_commit">, remoteHead?: string | null): string {
  const sha = (scan.git_commit ?? remoteHead ?? "").slice(0, 7);
  const where = [scan.branch, sha].filter(Boolean).join("@");
  return where ? `Already scanned at ${where}` : "Already scanned";
}

// Only cloud scans are created via the API — local/CI scans are created by the
// scanner itself (POST /api/v1/scans, api-key auth) after the user runs the CLI.
export function createCloudScan(
  projectId: string,
  input: {
    repo_url?: string;
    branch?: string;
    scan_label?: string;
    repo_token?: string;
    connection_id?: string;
    project_repo_id?: string;
    // With project_repo_id: scan even when the remote head is already covered ("Rescan anyway").
    force?: boolean;
  }
) {
  return apiFetch<CreatedScan>(`/projects/${projectId}/scans`, {
    method: "POST",
    body: JSON.stringify({ scan_type: "cloud", ...input }),
  });
}

export function getScan(id: string) {
  return apiFetch<Scan>(`/scans/${id}`);
}

/** Portal admins only. Removes the scan with its findings and report (see backend scan_deletion_service). */
export function deleteScan(id: string) {
  return apiFetch<void>(`/scans/${id}`, { method: "DELETE" });
}
