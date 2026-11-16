import { apiFetch, apiFetchBlob } from "./client";

export type AccessReportMember = {
  member_id: string;
  user_id: string | null;
  email: string;
  name: string | null;
  role: "owner" | "collaborator" | "viewer";
  status: "pending" | "accepted";
  joined_via: "self" | "invited";
  invited_by_email: string | null;
  invited_at: string;
  accepted_at: string | null;
  last_activity_day: string | null;
  api_keys_created: number;
  active_oauth_grants: number;
};

export type AccessReport = {
  project_id: string;
  project_name: string;
  generated_at: string;
  members: AccessReportMember[];
  api_keys: { total: number; active: number; last_used_at: string | null };
};

export function getAccessReport(projectId: string) {
  return apiFetch<AccessReport>(`/projects/${projectId}/access-report`);
}

export function downloadAccessReportCsv(projectId: string) {
  return apiFetchBlob(`/projects/${projectId}/access-report?format=csv`);
}
