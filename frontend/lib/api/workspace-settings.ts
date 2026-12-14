import { apiFetch } from "./client";

export type ReviewMode = "post_review" | "pre_approval" | "off";

/** Which findings an audit counts as evidence. */
export type ComplianceAuditScope = "latest" | "history";

export type RiskAcceptanceWindows = { critical: number; high: number; medium: number; low: number };

/** Workspace-wide defaults (portal admin writes, any signed-in user reads). */
export interface WorkspaceSettings {
  default_report_template: string;
  project_byok_enabled: boolean;
  /** Admin-only, no project twin. post_review: auto-approve then an admin reviews; pre_approval: admin first; off. */
  false_positive_review_mode: ReviewMode;
  /** Admin-only, independent of the false-positive mode. */
  risk_acceptance_review_mode: ReviewMode;
  /** Admin-only, no project twin: no initial window or extension may end later than this many days from today. 1-365. */
  risk_acceptance_max_days: number;
  /** Remediation due date windows (days) by severity; read by every signed-in user. Info and unknown count as low. */
  risk_acceptance_windows: RiskAcceptanceWindows;
  /** Derived read-only (mode != off); kept by the backend for old clients. */
  finding_review_required: boolean;
  risk_acceptance_review_required: boolean;
  /** Admin-only; a project may only tighten it. True: alert emails carry a portal link, never a PDF/CSV attachment. */
  alert_emails_link_only: boolean;
  /** Admin-only, default off. True: an admin without MFA is sent to enrol (sign-in is not blocked). */
  mfa_required_for_admins: boolean;
  /** Admin-only kill switch for the user MCP (/mcp/user). Off: non-admins get a maintenance message. */
  user_mcp_enabled: boolean;
  scan_enable_secrets: boolean;
  scan_enable_sca: boolean;
  scan_enable_framework_checks: boolean;
  /** Extra directories every cloud scan skips, on top of the built-in defaults. Projects can only add. */
  scan_exclude_dirs: string[];
  /** Admin-only, no project twin. Pattern-based PII redaction of stored snippets; not a guarantee. */
  redact_pii_in_stored_snippets: boolean;
  compliance_frameworks: string[];
  compliance_audit_scope: ComplianceAuditScope;
  /** Spend-bearing, so admin-only: no project can switch the narrative pass on for itself. */
  compliance_audit_ai_narrative: boolean;
  compliance_auto_audit_on_scan: boolean;
  compliance_evidence_retention_days: number | null;
  /** Admin-only. null = keep forever (default). 30–3650 days. Latest scans and the audit log are never swept. */
  retention_scan_days: number | null;
  /** Admin-only. Only the raw report blobs; findings stay. null = keep forever. */
  retention_report_raw_days: number | null;
  signup_requires_approval: boolean;
  /** Admins who get the "new signup request" email. Empty = every active admin. */
  signup_notify_admin_ids: string[];
  /** Effective list; the built-in default until an admin sets one. */
  // null for non-admins: the sign-up allowlist is visible to portal admins only.
  signup_allowed_domains: string[] | null;
  signup_allowed_domains_is_default: boolean | null;
  signup_allowed_emails: string[] | null;
}

/** Only the fields this surface owns — report template and BYOK are written by their own pages. */
export type WorkspaceSettingsUpdate = Partial<
  Pick<
    WorkspaceSettings,
    | "scan_enable_secrets"
    | "scan_enable_sca"
    | "scan_enable_framework_checks"
    | "scan_exclude_dirs"
    | "redact_pii_in_stored_snippets"
    | "compliance_frameworks"
    | "compliance_audit_scope"
    | "compliance_audit_ai_narrative"
    | "compliance_auto_audit_on_scan"
    | "compliance_evidence_retention_days"
    | "retention_scan_days"
    | "retention_report_raw_days"
    | "signup_requires_approval"
    | "false_positive_review_mode"
    | "risk_acceptance_review_mode"
    | "risk_acceptance_max_days"
    | "risk_acceptance_windows"
    | "alert_emails_link_only"
    | "mfa_required_for_admins"
    | "user_mcp_enabled"
    | "signup_notify_admin_ids"
    | "signup_allowed_domains"
    | "signup_allowed_emails"
  >
>;

export interface EmailTemplate {
  key: string;
  label: string;
  description: string;
  placeholders: string[];
  default_subject: string;
  default_body: string;
  /** The admin's override; null while the built-in default is in use. */
  subject: string | null;
  body: string | null;
}

export function listEmailTemplates() {
  return apiFetch<EmailTemplate[]>("/workspace-settings/email-templates");
}

/** Blank subject and body reset the template to its default. */
export function updateEmailTemplate(key: string, payload: { subject: string; body: string }) {
  return apiFetch<EmailTemplate>(`/workspace-settings/email-templates/${key}`, {
    method: "PUT",
    body: JSON.stringify(payload),
  });
}

export function sendTestEmail(key: string) {
  return apiFetch<{ message: string }>(`/workspace-settings/email-templates/${key}/test`, {
    method: "POST",
  });
}

export function getWorkspaceSettings() {
  return apiFetch<WorkspaceSettings>("/workspace-settings");
}

export function updateWorkspaceSettings(payload: WorkspaceSettingsUpdate) {
  return apiFetch<WorkspaceSettings>("/workspace-settings", {
    method: "PUT",
    body: JSON.stringify(payload),
  });
}

/**
 * A project's overrides and what they resolve to. Both halves come from the backend so the
 * inherit/override precedence is decided in exactly one place — never re-derived here.
 */
export interface ProjectPolicy {
  scan_enable_secrets: boolean | null;
  scan_enable_sca: boolean | null;
  scan_enable_framework_checks: boolean | null;
  compliance_frameworks: string[] | null;
  compliance_audit_scope: ComplianceAuditScope | null;
  compliance_auto_audit_on_scan: boolean | null;
  compliance_evidence_retention_days: number | null;
  auto_fix_enabled: boolean | null;
  auto_fix_confidence_threshold: number | null;
  report_template: string | null;
  /** This project's own extra exclusions (add-only). */
  scan_exclude_dirs: string[];
  /** Workspace + project additions in force; the built-in defaults are always on top. */
  effective_scan_exclude_dirs: string[];
  workspace_scan_exclude_dirs: string[];

  effective_scan_enable_secrets: boolean;
  effective_scan_enable_sca: boolean;
  effective_scan_enable_framework_checks: boolean;
  effective_compliance_frameworks: string[];
  effective_compliance_audit_scope: ComplianceAuditScope;
  effective_compliance_audit_ai_narrative: boolean;
  effective_compliance_auto_audit_on_scan: boolean;
  effective_compliance_evidence_retention_days: number | null;
  effective_auto_fix_enabled: boolean;
  effective_auto_fix_confidence_threshold: number;
  effective_report_template: string;

  workspace_auto_fix_enabled: boolean;
  workspace_auto_fix_confidence_threshold: number;

  can_manage: boolean;
}

/**
 * `null` on a field means "clear the override, inherit again" — a real edit, distinct from
 * omitting the field, which leaves it untouched.
 */
export type ProjectPolicyUpdate = Partial<{
  scan_enable_secrets: boolean | null;
  scan_enable_sca: boolean | null;
  scan_enable_framework_checks: boolean | null;
  scan_exclude_dirs: string[] | null;
  compliance_frameworks: string[] | null;
  compliance_audit_scope: ComplianceAuditScope | null;
  compliance_auto_audit_on_scan: boolean | null;
  compliance_evidence_retention_days: number | null;
  auto_fix_enabled: boolean | null;
  auto_fix_confidence_threshold: number | null;
}>;

export function getProjectPolicy(projectId: string) {
  return apiFetch<ProjectPolicy>(`/projects/${projectId}/policy`);
}

export function updateProjectPolicy(projectId: string, payload: ProjectPolicyUpdate) {
  return apiFetch<ProjectPolicy>(`/projects/${projectId}/policy`, {
    method: "PUT",
    body: JSON.stringify(payload),
  });
}
