import { apiFetch, apiFetchBlob } from "./client";

export type CollectionCount = { name: string; count: number };

export type CategoryStats = {
  key: string;
  label: string;
  description: string;
  destructive: boolean;
  implies: string[];
  total: number;
  collections: CollectionCount[];
};

export type DataStats = {
  project_id: string | null;
  categories: CategoryStats[];
};

export type PurgeResult = {
  categories: string[];
  deleted: Record<string, number>;
  total_deleted: number;
};

export function getDataStats(projectId?: string) {
  const qs = projectId ? `?project_id=${encodeURIComponent(projectId)}` : "";
  return apiFetch<DataStats>(`/admin/data/stats${qs}`);
}

export function purgeData(categories: string[], projectId?: string) {
  return apiFetch<PurgeResult>("/admin/data/purge", {
    method: "POST",
    body: JSON.stringify({ categories, project_id: projectId ?? null, confirm: "DELETE" }),
  });
}

/** Offboarding export: a ZIP of the project's JSON plus a sha256 manifest. Required (within 24h) before purging a project. */
export function exportProjectData(projectId: string) {
  return apiFetchBlob(`/admin/projects/${encodeURIComponent(projectId)}/export`);
}

export function setLegalHold(projectId: string, legalHold: boolean) {
  return apiFetch<{ project_id: string; legal_hold: boolean }>(
    `/admin/projects/${encodeURIComponent(projectId)}/legal-hold`,
    { method: "PUT", body: JSON.stringify({ legal_hold: legalHold }) },
  );
}

export function reapStuckScans() {
  return apiFetch<{ reaped: boolean }>("/admin/data/reap-stuck-scans", { method: "POST" });
}
