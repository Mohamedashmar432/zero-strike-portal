import { apiFetch } from "./client";
import type { ScanStatus } from "./scans";
import type { Page } from "./users";
import type { PriorityTier } from "@/lib/priority";

export type Severity = "critical" | "high" | "medium" | "low" | "info";
export type FindingKind = "sast" | "secret" | "sca" | "config" | "ioc";

export type FindingLocation = {
  file: string;
  start_line: number | null;
  end_line: number | null;
  start_col: number | null;
  end_col: number | null;
};

export type Finding = {
  id: string;
  scan_id: string;
  project_id: string;
  project_repo_id: string | null;
  finding_id: string | null;
  fingerprint: string | null;
  /** The cross-scan Vulnerability this finding reconciled to; where its status is changed. */
  vulnerability_id: string | null;
  rule_id: string | null;
  rule_name: string | null;
  category: string | null;
  severity: Severity | null;
  confidence: string | null;
  priority_score: number | null;
  priority_tier: PriorityTier | null;
  message: string;
  location: FindingLocation;
  language: string | null;
  evidence: { snippet: string | null; start_line: number | null; end_line: number | null }[];
  cwe: string[];
  owasp: string[];
  references: string[];
  metadata: Record<string, string>;
  kind: FindingKind | null;
  secret: { detector_id: string | null; entropy: number | null; redacted: string | null } | null;
  dependency: {
    ecosystem: string | null;
    package: string | null;
    installed_version: string | null;
    vulnerable_range: string | null;
    fixed_version: string | null;
    advisory_ids: string[];
    manifest: string | null;
    direct: boolean | null;
  } | null;
  config: { framework: string | null; config_file: string | null; key: string | null } | null;
  rationale: string | null;
  remediation: string | null;
  taint_context: {
    source_var: string | null;
    source_expr: string | null;
    sink: string | null;
    path: FindingLocation[];
  } | null;
  // Stored but not counted: a false-positive verdict or a retired rule (see the Scan Engine).
  suppressed: boolean;
  suppressed_reason: "false_positive" | "accepted_risk" | "rule_retired" | null;
  created_at: string;
};

// Re-export so callers can `import { ScanStatus } from findings` if convenient.
export type { ScanStatus };

export function listFindings(
  scanId: string,
  opts: {
    severity?: Severity;
    kind?: FindingKind;
    owasp?: string;
    priority?: PriorityTier;
    suppressed?: boolean;
    page?: number;
    pageSize?: number;
  } = {}
) {
  const params = new URLSearchParams();
  if (opts.severity) params.set("severity", opts.severity);
  if (opts.kind) params.set("kind", opts.kind);
  if (opts.owasp) params.set("owasp", opts.owasp);
  if (opts.priority) params.set("priority", opts.priority);
  if (opts.suppressed) params.set("suppressed", "true");
  params.set("page", String(opts.page ?? 1));
  params.set("page_size", String(opts.pageSize ?? 50));
  return apiFetch<Page<Finding>>(`/scans/${scanId}/findings?${params.toString()}`);
}
