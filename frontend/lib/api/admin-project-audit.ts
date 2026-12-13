import { apiFetch } from "./client";
import type { ScanCounts } from "./project-insights";

export type AuditCategory = "privilege" | "project" | "admin";

export type ProjectAuditKpis = {
  active_now: number;
  active_users_period: number;
  total_actions: number;
  errors: number;
  failed_audit_actions: number;
  failed_scans: number;
  error_logs: number;
  cicd_scans: ScanCounts;
  cloud_scans: ScanCounts;
  pipelines: number;
  api_key_uses: number;
};

export type ProjectAuditUser = {
  user_id: string;
  email: string;
  role: string | null;
  last_seen_at: string | null;
  active_now: boolean;
  actions: number;
  scans_started: number;
  errors: number;
};

export type ProjectAuditEvent = {
  at: string;
  actor_type: string;
  actor_user_id: string | null;
  actor_email: string | null;
  action: string;
  category: AuditCategory;
  success: boolean;
  target_type: string | null;
  target_id: string | null;
};

export type ProjectAuditOverview = {
  project_id: string;
  name: string;
  since: string;
  until: string;
  active_now_minutes: number;
  kpis: ProjectAuditKpis;
  users: ProjectAuditUser[];
  timeline: ProjectAuditEvent[];
  timeline_total: number;
  limit: number;
  offset: number;
  dropped: number;
  truncated: boolean;
};

export type ProjectAuditFilter = {
  since: string;
  until: string;
  category?: AuditCategory;
  limit?: number;
  offset?: number;
};

export function getProjectAuditOverview(projectId: string, f: ProjectAuditFilter) {
  const p = new URLSearchParams({ since: f.since, until: f.until });
  if (f.category) p.set("category", f.category);
  p.set("limit", String(f.limit ?? 50));
  p.set("offset", String(f.offset ?? 0));
  return apiFetch<ProjectAuditOverview>(`/admin/projects/${projectId}/audit-overview?${p}`);
}
