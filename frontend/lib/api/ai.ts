import { apiFetch } from "./client";
import type { Severity } from "./findings";

/**
 * Exact list the backend accepts for `provider` on `AiProviderConfig.provider` (the provider
 * config form) and the raw `FindingInsight.provider`/`ScanInsight.provider` fields. Keep in
 * sync with the backend contract -- do not add providers (e.g. azure_openai) speculatively.
 */
export type AiProvider =
  | "anthropic"
  | "openai"
  | "lmstudio"
  | "kimi"
  | "nvidia_nim"
  | "openrouter"
  | "custom"
  | "commandcode"
  | "groq"
  | "gemini"
  | "deepseek";

export type AiStatus = { enabled: boolean; key_vault_enabled: boolean };

export type AiProviderConfig = {
  id: string;
  name: string;
  // null = the portal-wide provider an admin manages; set = this project's own key (BYOK).
  project_id: string | null;
  provider: AiProvider;
  model_name: string | null;
  base_url: string | null;
  temperature: number;
  // USD per 1M tokens; null = priced from litellm's price list.
  input_cost_per_million: number | null;
  output_cost_per_million: number | null;
  is_active: boolean;
  // The workspace's provider allowlist excludes this provider: kept, but never used or activatable.
  blocked_by_policy?: boolean;
  // The raw/encrypted API key is never returned -- this is the only signal any UI gets
  // about whether one is already configured server-side.
  has_api_key: boolean;
  // Read-only: where the key lives. The secret NAME (never the value) is safe to show.
  key_storage: "key_vault" | "encrypted_database" | "none";
  key_vault_secret_name: string | null;
  total_requests: number;
  total_failed_requests: number;
  total_prompt_tokens: number;
  total_completion_tokens: number;
  total_cost_usd: number;
  last_used_at: string | null;
  created_at: string;
  updated_at: string;
  updated_by: string | null;
};

export type CreateAiProviderInput = {
  name: string;
  provider: AiProvider;
  model_name: string;
  base_url?: string;
  // Required on create -- there's no existing key to fall back to.
  api_key: string;
  temperature?: number;
  // USD per 1M tokens. Always sent on update: null means "use the price list".
  input_cost_per_million?: number | null;
  output_cost_per_million?: number | null;
};

export type UpdateAiProviderInput = {
  name: string;
  provider: AiProvider;
  model_name: string;
  base_url?: string;
  // Omitted (not just empty-string) means "keep the existing key".
  api_key?: string;
  clear_api_key?: boolean;
  temperature?: number;
  // USD per 1M tokens. Always sent on update: null means "use the price list".
  input_cost_per_million?: number | null;
  output_cost_per_million?: number | null;
};

export type TestAiProviderInput = {
  // Present for a saved row (reuses its stored key server-side); absent for a draft, in
  // which case api_key must be supplied.
  id?: string;
  provider: AiProvider;
  model_name: string;
  api_key?: string;
  base_url?: string;
  temperature?: number;
};

export type AiAnalysisStatus = "not_requested" | "queued" | "in_progress" | "completed" | "failed";

export type AiAnalysisResult<T> = {
  status: AiAnalysisStatus;
  error_message: string | null;
  // While queued/in_progress: when it started + batch progress (completed/total), for the
  // "AI analyzing · N% · ~Xs left" tag. progress_total is 0 until the batch count is known.
  started_at: string | null;
  progress_completed: number;
  progress_total: number;
  insight: T | null;
};

export type FindingInsight = {
  is_false_positive: boolean | null;
  false_positive_confidence: number | null;
  // The AI's confidence in its own verdict (0-1) — shown as "AI confidence". Distinct from
  // false_positive_confidence (which is ~0 for genuine findings and was being mislabeled as this).
  analysis_confidence: number | null;
  verdict_reasoning: string | null;
  improved_description: string | null;
  // How many other findings share this rule (same vuln recurring across the repo). >0 => show the
  // "found in N other locations" tag.
  similar_finding_count: number;
  // Display-only AI severity overlay (null when the AI left the scanner severity as-is).
  adjusted_severity: Severity | null;
  severity_reasoning: string | null;
  owasp: string[];
  cwe: string[];
  cvss_score: number | null;
  explanation: string | null;
  provider: string;
  model_name: string;
  updated_at: string;
};

export type ScanInsight = {
  summary: string | null;
  // How many findings the job set out to analyze; when > total_findings_analyzed, coverage was
  // partial (the summary spells out "Analyzed X of Y" and a re-run backfills the rest).
  total_findings_intended: number | null;
  total_findings_analyzed: number | null;
  false_positive_count: number | null;
  top_recommendations: string[];
  provider: string;
  model_name: string;
  updated_at: string;
};

export type ProjectAiUsage = {
  enabled: boolean;
  active_provider: string | null;
  active_model: string | null;
  total_requests: number;
  total_prompt_tokens: number;
  total_completion_tokens: number;
  total_cost_usd: number;
};

/** Workspace-wide AI policy. Only the "Project BYOK" switch for now. */
export type AiSettings = {
  project_byok_enabled: boolean;
  // null = every provider allowed ("All providers"). An empty list is rejected by the API.
  allowed_ai_providers: AiProvider[] | null;
};

/**
 * One row per LLM call. Metadata only, deliberately — prompts carry customer source and
 * findings, so they are never stored or returned.
 */
/** Mirrors LLMErrorCode in app/models/ai_usage_event.py — the stored contract, not a display
 *  detail: adding a value there is a schema change here too. */
export type LlmErrorCode =
  | "context_length_exceeded"
  | "rate_limited"
  | "auth_failed"
  | "model_not_found"
  | "permission_denied"
  | "bad_request"
  | "timeout"
  | "connection_error"
  | "provider_unavailable"
  | "malformed_response"
  | "not_configured"
  | "unknown";

/** What each failure means and, where there is one, what to do about it. The point of the whole
 *  error_code field: "LLMPermanentError" tells an admin nothing they can act on. */
export const LLM_ERROR_LABELS: Record<LlmErrorCode, string> = {
  context_length_exceeded: "Prompt too long for the model",
  rate_limited: "Provider rate limit",
  auth_failed: "Invalid API key",
  model_not_found: "Model not found",
  permission_denied: "Key lacks access to this model",
  bad_request: "Provider rejected the request",
  timeout: "Provider timed out",
  connection_error: "Could not reach the provider",
  provider_unavailable: "Provider unavailable",
  malformed_response: "Response was not valid JSON",
  not_configured: "No AI provider configured",
  unknown: "Unclassified failure",
};

export type AiUsageEvent = {
  id: string;
  created_at: string;
  project_id: string | null;
  project_name: string | null;
  scan_id: string | null;
  scope: "project" | "portal";
  feature: string;
  provider: string;
  model_name: string | null;
  status: "success" | "failed";
  error_type: string | null;
  /** WHY the call failed, from a closed vocabulary. error_type reports "bad key", "no such
   *  model" and "prompt too long" all as LLMPermanentError; this is what separates them. */
  error_code: LlmErrorCode | null;
  /** 1-based failover position, and the provider fallen back from past the first attempt —
   *  so a failover chain reads as one chain rather than N unrelated outages. */
  attempt: number;
  failover_from: string | null;
  duration_ms: number;
  prompt_tokens: number;
  completion_tokens: number;
  cost_usd: number;
};

export type AiUsageTotals = {
  requests: number;
  failed: number;
  /** Percent, 0-100. An empty window reads 100 — "no calls" is not "every call failed". */
  success_rate: number;
  prompt_tokens: number;
  completion_tokens: number;
  cost_usd: number;
  avg_duration_ms: number;
  /** Successful calls nothing could price: their cost is missing from cost_usd, not zero. */
  unpriced?: number;
};

/**
 * Same shape at both scopes — `by_project` is simply empty for a single project. That's what
 * lets one dashboard component render the project tab and the admin page.
 */
export type AiUsageFeatureRow = AiUsageTotals & {
  feature: string;
  /** The same feature over the equally-long window immediately before this one, and the change.
   *  Descriptive totals don't explain a bill; a per-feature delta does. */
  prev_cost_usd: number;
  prev_requests: number;
  cost_delta_usd: number;
  requests_delta: number;
};

export type AiAnalytics = {
  days: number;
  totals: AiUsageTotals;
  /** Totals over the preceding window of equal length, for the movement line. */
  previous_totals: AiUsageTotals;
  timeseries: (Omit<AiUsageTotals, "avg_duration_ms"> & { date: string })[];
  by_feature: AiUsageFeatureRow[];
  by_model: (AiUsageTotals & { provider: string; model_name: string | null })[];
  by_project: (AiUsageTotals & { project_id: string | null; project_name: string })[];
  /** Why the failed calls failed, over the same window. Rows predating error_code group under
   *  "unknown", so these always add up to totals.failed. */
  failure_reasons: { error_code: LlmErrorCode; count: number }[];
};

export type AiUsageEventPage = {
  items: AiUsageEvent[];
  total: number;
  page: number;
  page_size: number;
};

export type AiEventFilters = {
  days?: number;
  page?: number;
  page_size?: number;
  feature?: string;
  status?: "success" | "failed";
  project_id?: string;
};

function eventQuery(filters: AiEventFilters) {
  const params = new URLSearchParams();
  for (const [key, value] of Object.entries(filters)) {
    if (value !== undefined && value !== "") params.set(key, String(value));
  }
  const query = params.toString();
  return query ? `?${query}` : "";
}

/**
 * Pass `projectId` from any project-scoped screen. Under Project BYOK the answer differs per
 * project, and asking without one reports AI as unavailable for everybody.
 */
export function getAiStatus(projectId?: string) {
  return apiFetch<AiStatus>(projectId ? `/ai/status?project_id=${projectId}` : "/ai/status");
}

export function getAiSettings() {
  return apiFetch<AiSettings>("/ai/settings");
}

export function updateAiSettings(input: Partial<AiSettings>) {
  return apiFetch<AiSettings>("/ai/settings", { method: "PUT", body: JSON.stringify(input) });
}

// --- per-project provider (BYOK) ---------------------------------------------------------

export function listProjectAiProviders(projectId: string) {
  return apiFetch<AiProviderConfig[]>(`/projects/${projectId}/ai-provider`);
}

export function createProjectAiProvider(projectId: string, input: CreateAiProviderInput) {
  return apiFetch<AiProviderConfig>(`/projects/${projectId}/ai-provider`, {
    method: "POST",
    body: JSON.stringify(input),
  });
}

export function updateProjectAiProvider(
  projectId: string,
  configId: string,
  input: UpdateAiProviderInput,
) {
  return apiFetch<AiProviderConfig>(`/projects/${projectId}/ai-provider/${configId}`, {
    method: "PUT",
    body: JSON.stringify(input),
  });
}

export function deleteProjectAiProvider(projectId: string, configId: string) {
  return apiFetch<void>(`/projects/${projectId}/ai-provider/${configId}`, { method: "DELETE" });
}

export function activateProjectAiProvider(projectId: string, configId: string) {
  return apiFetch<AiProviderConfig[]>(`/projects/${projectId}/ai-provider/${configId}/activate`, {
    method: "POST",
  });
}

export function testProjectAiProvider(projectId: string, configId: string) {
  return apiFetch<void>(`/projects/${projectId}/ai-provider/${configId}/test`, { method: "POST" });
}

// --- usage analytics ----------------------------------------------------------------------

export function getProjectAiAnalytics(projectId: string, days = 30) {
  return apiFetch<AiAnalytics>(`/projects/${projectId}/ai-analytics?days=${days}`);
}

export function listProjectAiEvents(projectId: string, filters: AiEventFilters = {}) {
  return apiFetch<AiUsageEventPage>(`/projects/${projectId}/ai-events${eventQuery(filters)}`);
}

export function getPortalAiAnalytics(days = 30, projectId?: string) {
  const scope = projectId ? `&project_id=${projectId}` : "";
  return apiFetch<AiAnalytics>(`/admin/ai-analytics?days=${days}${scope}`);
}

export function listPortalAiEvents(filters: AiEventFilters = {}) {
  return apiFetch<AiUsageEventPage>(`/admin/ai-analytics/events${eventQuery(filters)}`);
}

export function getProjectAiUsage(projectId: string) {
  return apiFetch<ProjectAiUsage>(`/projects/${projectId}/ai-usage`);
}

export function listAiProviders() {
  return apiFetch<AiProviderConfig[]>("/ai/providers");
}

export function createAiProvider(input: CreateAiProviderInput) {
  return apiFetch<AiProviderConfig>("/ai/providers", {
    method: "POST",
    body: JSON.stringify(input),
  });
}

export function updateAiProvider(id: string, input: UpdateAiProviderInput) {
  return apiFetch<AiProviderConfig>(`/ai/providers/${id}`, {
    method: "PUT",
    body: JSON.stringify(input),
  });
}

export function deleteAiProvider(id: string) {
  return apiFetch<void>(`/ai/providers/${id}`, { method: "DELETE" });
}

export function activateAiProvider(id: string) {
  return apiFetch<AiProviderConfig[]>(`/ai/providers/${id}/activate`, { method: "POST" });
}

export function deactivateAiProvider() {
  return apiFetch<AiProviderConfig[]>("/ai/providers/deactivate", { method: "POST" });
}

export function testAiProviderConnection(input: TestAiProviderInput) {
  if (input.id) {
    return apiFetch<void>(`/ai/providers/${input.id}/test`, { method: "POST" });
  }
  return apiFetch<void>("/ai/providers/test", {
    method: "POST",
    body: JSON.stringify({
      provider: input.provider,
      model_name: input.model_name,
      api_key: input.api_key,
      base_url: input.base_url,
      temperature: input.temperature,
    }),
  });
}

export function getFindingAnalysis(findingId: string) {
  return apiFetch<AiAnalysisResult<FindingInsight>>(`/findings/${findingId}/ai-analysis`);
}

export function triggerFindingAnalysis(findingId: string, opts: { force?: boolean } = {}) {
  return apiFetch<AiAnalysisResult<FindingInsight>>(`/findings/${findingId}/ai-analysis`, {
    method: "POST",
    body: JSON.stringify(opts),
  });
}

export function getScanAnalysis(scanId: string) {
  return apiFetch<AiAnalysisResult<ScanInsight>>(`/scans/${scanId}/ai-analysis`);
}

export function triggerScanAnalysis(scanId: string, opts: { force?: boolean } = {}) {
  return apiFetch<AiAnalysisResult<ScanInsight>>(`/scans/${scanId}/ai-analysis`, {
    method: "POST",
    body: JSON.stringify(opts),
  });
}

// --- AI budgets and pricing (docs/AI_PRICING_AND_BUDGETS.md) ---

export type AiBudgetInput = {
  // null = no limit on that metric. Monthly = UTC calendar month.
  usd_monthly: number | null;
  tokens_monthly: number | null;
  alert_percent: number;
  hard_stop: boolean;
};

export type AiBudget = AiBudgetInput & {
  period_start: string;
  used_usd: number;
  used_tokens: number;
  requests: number;
  unpriced_requests: number;
};

export function getProjectAiBudget(projectId: string) {
  return apiFetch<AiBudget>(`/projects/${projectId}/ai-budget`);
}

export function updateProjectAiBudget(projectId: string, input: AiBudgetInput) {
  return apiFetch<AiBudget>(`/projects/${projectId}/ai-budget`, {
    method: "PUT",
    body: JSON.stringify(input),
  });
}

export type AiPricingStatus = {
  models: number;
  source: "remote" | "local" | null;
  url: string;
  refreshed_at: string | null;
  fallback_reason: string | null;
};

export function getAiPricingStatus() {
  return apiFetch<AiPricingStatus>("/admin/ai-pricing");
}

export function refreshAiPricing() {
  return apiFetch<AiPricingStatus>("/admin/ai-pricing/refresh", { method: "POST" });
}

/** Chat model ids per provider, in the form the provider's own API expects. Providers absent from
 *  the map (custom, commandcode) take a typed id. */
export function getAiModelCatalog() {
  return apiFetch<Record<string, string[]>>("/ai/models");
}

export interface AiQuality {
  days: number;
  proposals: number;
  drafted: number;
  acceptance_rate: number | null;
  dismissal_rate: number | null;
  rescan_cleared_rate: number | null;
  merged: number;
  critic_verdicts: Record<string, number>;
  avg_calls_per_finding: number | null;
  avg_tokens_per_finding: number | null;
  avg_cost_usd_per_finding: number | null;
  cache_hit_rate: number | null;
}

export function getPortalAiQuality(days = 30) {
  return apiFetch<AiQuality>(`/admin/ai-analytics/quality?days=${days}`);
}
