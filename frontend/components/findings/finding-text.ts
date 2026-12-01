import type { Finding } from "@/lib/api/findings";

/** A finding as plain text for the clipboard: what someone pastes into a ticket, chat or email.
 *  A secret finding carries only the scanner's masked value, never its code snippet. */
export function findingToText(f: Finding): string {
  const loc = f.location.start_line ? `${f.location.file}:${f.location.start_line}` : f.location.file;
  const dep = f.dependency;
  const snippet = f.kind === "secret" ? null : f.evidence[0]?.snippet;
  const lines = [
    `[${(f.severity ?? "unknown").toUpperCase()}] ${f.rule_name || f.rule_id || "Finding"}`,
    `Location: ${loc}`,
    f.rule_id && `Rule: ${f.rule_id}${f.kind ? ` · Kind: ${f.kind}` : ""}${f.category ? ` · Category: ${f.category}` : ""}`,
    f.fingerprint && `Fingerprint: ${f.fingerprint}`,
    f.cwe.length > 0 && `CWE: ${f.cwe.join(", ")}`,
    f.owasp.length > 0 && `OWASP: ${f.owasp.join(", ")}`,
    "",
    f.message,
    f.rationale && f.rationale !== f.message && f.rationale,
    f.secret?.redacted && `Secret: ${f.secret.redacted}`,
    dep?.package &&
      `Dependency: ${dep.package} ${dep.installed_version ?? ""}${dep.fixed_version ? ` (fixed in ${dep.fixed_version})` : ""}` +
        (dep.advisory_ids.length ? ` · ${dep.advisory_ids.join(", ")}` : ""),
    snippet && `\nCode:\n${snippet}`,
    f.remediation && `\nRecommendation:\n${f.remediation}`,
  ];
  return lines.filter((l) => l !== false && l !== null && l !== undefined).join("\n").trim();
}
