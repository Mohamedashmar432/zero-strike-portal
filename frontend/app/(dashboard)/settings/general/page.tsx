"use client";

import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { ClipboardList, Map, ScanSearch, ShieldCheck } from "lucide-react";
import Link from "next/link";
import { useState } from "react";
import { toast } from "sonner";
import { RequireRole } from "@/components/auth/require-role";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { ApiError } from "@/lib/api/client";
import { listFrameworks } from "@/lib/api/compliance";
import { queryKeys } from "@/lib/api/query-keys";
import {
  getWorkspaceSettings,
  updateWorkspaceSettings,
  type ReviewMode,
  type RiskAcceptanceWindows,
  type WorkspaceSettings,
} from "@/lib/api/workspace-settings";

const REVIEW_MODES: ReviewMode[] = ["post_review", "pre_approval", "off"];
// SelectValue renders the raw value, so the visible labels are mapped here.
const REVIEW_MODE_LABELS: Record<ReviewMode, string> = {
  post_review: "Auto-approve, then admin reviews",
  pre_approval: "Admin approves first",
  off: "No admin review",
};
const REVIEW_MODE_HELP: Record<ReviewMode, string> = {
  post_review:
    "The request stops counting in CI at once; a portal admin confirms or rejects it afterwards, and can ask the requester a question first.",
  pre_approval: "The finding keeps blocking CI until a portal admin accepts the request.",
  off: "The request is accepted immediately and no admin is asked.",
};

/**
 * The settings scope map. Every configurable thing in the portal, with who owns it and
 * whether a project can override it — the answer to "is this global or per-project?", which
 * was previously only discoverable by opening each page and guessing.
 *
 * Hand-maintained. It is a documentation table, not derived state: deriving it would need
 * every setting to carry scope metadata for the sake of one read-only table.
 */
const SCOPE_MAP: { setting: string; scope: string; where: string; href?: string }[] = [
  { setting: "Scan analysers (secrets, SCA, framework checks)", scope: "Workspace → project override", where: "This page / Project → Settings" },
  { setting: "Compliance frameworks", scope: "Workspace → project override", where: "This page / Project → Compliance config" },
  { setting: "Audit evidence scope (latest vs all history)", scope: "Workspace → project override", where: "This page / Project → Compliance config" },
  { setting: "AI explanations in audits", scope: "Portal admin only (authorises LLM spend)", where: "This page" },
  { setting: "Automatic audit on scan", scope: "Workspace → project override", where: "This page / Project → Compliance config" },
  { setting: "Audit evidence retention", scope: "Workspace → project override", where: "This page / Project → Compliance config" },
  { setting: "Default report template", scope: "Workspace → project override", where: "Settings → Report Templates", href: "/settings/report-templates" },
  { setting: "AI provider (portal-wide or per-project BYOK)", scope: "Workspace, or per-project when BYOK is on", where: "Settings → AI Provider", href: "/settings/ai-provider" },
  { setting: "Review mode for false positives", scope: "Portal admin only (exemption policy)", where: "This page" },
  { setting: "Risk acceptance review mode, remediation windows by severity, longest risk acceptance", scope: "Portal admin only (exemption policy)", where: "This page" },
  { setting: "Auto-fix on/off, confidence threshold", scope: "Workspace → project may tighten", where: "Settings → Auto-fix", href: "/settings/auto-fix" },
  { setting: "Auto-fix allowance, blocking severities, quota grants", scope: "Portal admin only", where: "Settings → Auto-fix", href: "/settings/auto-fix" },
  { setting: "Notification subscriptions", scope: "Per user", where: "Settings → Notifications", href: "/settings/notifications" },
  { setting: "Repository credentials", scope: "Per user, copied per project connection", where: "Settings → Integrations", href: "/settings/integrations" },
];

const WINDOW_FIELDS: { key: keyof RiskAcceptanceWindows; label: string }[] = [
  { key: "critical", label: "Critical" },
  { key: "high", label: "High" },
  { key: "medium", label: "Medium" },
  { key: "low", label: "Low" },
];
const validDays = (n: unknown) => typeof n === "number" && Number.isInteger(n) && n >= 1 && n <= 365;

function WorkspaceDefaultsCard() {
  const queryClient = useQueryClient();
  const { data, isLoading } = useQuery({
    queryKey: queryKeys.settings.workspace(),
    queryFn: getWorkspaceSettings,
  });
  const { data: catalog } = useQuery({
    queryKey: queryKeys.compliance.frameworks(),
    queryFn: listFrameworks,
  });

  // Local editable copy re-synced when the fetched data changes — same
  // adjust-state-during-render pattern as the Auto-Fix policy card.
  const [form, setForm] = useState<WorkspaceSettings | null>(null);
  const [syncedFrom, setSyncedFrom] = useState<WorkspaceSettings | null>(null);
  const [dirsText, setDirsText] = useState("");
  // The server's 422 text (window above the maximum, windows out of order) is shown next to the editor.
  const [windowsError, setWindowsError] = useState<string | null>(null);
  if (data && data !== syncedFrom) {
    setSyncedFrom(data);
    setForm(data);
    setDirsText(data.scan_exclude_dirs.join("\n"));
  }

  const save = useMutation({
    mutationFn: (body: WorkspaceSettings) =>
      updateWorkspaceSettings({
        scan_enable_secrets: body.scan_enable_secrets,
        scan_enable_sca: body.scan_enable_sca,
        scan_enable_framework_checks: body.scan_enable_framework_checks,
        scan_exclude_dirs: dirsText.split(/[\n,]+/).map((d) => d.trim()).filter(Boolean),
        redact_pii_in_stored_snippets: body.redact_pii_in_stored_snippets,
        compliance_frameworks: body.compliance_frameworks,
        compliance_audit_scope: body.compliance_audit_scope,
        compliance_audit_ai_narrative: body.compliance_audit_ai_narrative,
        compliance_auto_audit_on_scan: body.compliance_auto_audit_on_scan,
        compliance_evidence_retention_days: body.compliance_evidence_retention_days,
        retention_scan_days: body.retention_scan_days,
        retention_report_raw_days: body.retention_report_raw_days,
        false_positive_review_mode: body.false_positive_review_mode,
        risk_acceptance_review_mode: body.risk_acceptance_review_mode,
        risk_acceptance_max_days: body.risk_acceptance_max_days,
        risk_acceptance_windows: body.risk_acceptance_windows,
        alert_emails_link_only: body.alert_emails_link_only,
        mfa_required_for_admins: body.mfa_required_for_admins,
      }),
    onSuccess: (updated) => {
      queryClient.setQueryData(queryKeys.settings.workspace(), updated);
      setWindowsError(null);
      toast.success("Workspace defaults saved");
    },
    onError: (err) => {
      const message = err instanceof ApiError ? err.message : "Failed to save";
      setWindowsError(err instanceof ApiError && err.status === 422 ? message : null);
      toast.error(message);
    },
  });

  const maxDaysValid = !!form && validDays(form.risk_acceptance_max_days);
  const windowsValid = !!form && WINDOW_FIELDS.every((f) => validDays(form.risk_acceptance_windows?.[f.key]));
  const etaCapValid = maxDaysValid && windowsValid;

  if (isLoading || !form) return <p className="text-sm text-muted-foreground">Loading settings…</p>;

  const frameworks = catalog?.items ?? [];
  const toggleFramework = (key: string) =>
    setForm({
      ...form,
      compliance_frameworks: form.compliance_frameworks.includes(key)
        ? form.compliance_frameworks.filter((k) => k !== key)
        : [...form.compliance_frameworks, key],
    });

  return (
    <>
      <Card>
        <CardHeader>
          <CardTitle className="flex items-center gap-2 text-base">
            <ScanSearch className="size-4" /> Scan defaults
          </CardTitle>
        </CardHeader>
        <CardContent className="space-y-4">
          <p className="text-sm text-muted-foreground">
            Which analysers every cloud scan runs. A project can switch any of these off for
            itself on its Settings tab.
          </p>
          {(
            [
              ["scan_enable_secrets", "Secret detection", "Hardcoded credentials, tokens and keys."],
              ["scan_enable_sca", "Dependency scanning (SCA)", "Known-vulnerable packages in manifests and lockfiles."],
              ["scan_enable_framework_checks", "Framework checks", "Framework-specific misconfiguration rules."],
            ] as const
          ).map(([key, label, help]) => (
            <label key={key} className="flex items-start gap-3">
              <input
                type="checkbox"
                className="mt-0.5 size-4"
                checked={form[key]}
                onChange={(e) => setForm({ ...form, [key]: e.target.checked })}
              />
              <span>
                <span className="block text-sm font-medium">{label}</span>
                <span className="block text-xs text-muted-foreground">{help}</span>
              </span>
            </label>
          ))}
          <div className="space-y-2">
            <Label htmlFor="ws-exclude-dirs">Excluded directories</Label>
            <textarea
              id="ws-exclude-dirs"
              rows={3}
              value={dirsText}
              onChange={(e) => setDirsText(e.target.value)}
              placeholder={"tests\nfixtures"}
              className="w-full rounded-md border border-input bg-transparent px-3 py-2 font-mono text-sm"
            />
            <p className="text-xs text-muted-foreground">
              One per line or comma-separated: plain names or relative paths, no wildcards. Added
              to the built-in defaults (node_modules, vendor, dist, build, .git, bin, obj, target)
              for every project; a project can add more but never remove these. Common additions:
              test, tests, fixtures, testdata, __snapshots__.
            </p>
          </div>
          <label className="flex items-start gap-3">
            <input
              type="checkbox"
              className="mt-0.5 size-4"
              checked={form.redact_pii_in_stored_snippets}
              onChange={(e) => setForm({ ...form, redact_pii_in_stored_snippets: e.target.checked })}
            />
            <span>
              <span className="block text-sm font-medium">Redact PII in stored snippets</span>
              <span className="block text-xs text-muted-foreground">
                Masks emails, US SSNs, valid card numbers and formatted phone numbers in stored
                evidence and raw reports of future scans. Pattern-based, not a guarantee.
              </span>
            </span>
          </label>
          <label className="flex items-start gap-3">
            <input
              type="checkbox"
              className="mt-0.5 size-4"
              checked={form.mfa_required_for_admins}
              onChange={(e) => setForm({ ...form, mfa_required_for_admins: e.target.checked })}
            />
            <span>
              <span className="block text-sm font-medium">Ask admins to enable MFA</span>
              <span className="block text-xs text-muted-foreground">
                An admin without MFA is sent to the Security page after signing in. It does not block
                sign-in, and it covers portal sign-in only.
              </span>
            </span>
          </label>
          <Button onClick={() => save.mutate(form)} disabled={save.isPending || !etaCapValid}>
            {save.isPending ? "Saving…" : "Save defaults"}
          </Button>
        </CardContent>
      </Card>

      <Card>
        <CardHeader>
          <CardTitle className="flex items-center gap-2 text-base">
            <ClipboardList className="size-4" /> Finding review
          </CardTitle>
        </CardHeader>
        <CardContent className="space-y-4">
          <div className="space-y-1.5">
            <Label htmlFor="fp-review-mode">False-positive requests</Label>
            <Select
              value={form.false_positive_review_mode}
              onValueChange={(v) => v && setForm({ ...form, false_positive_review_mode: v as ReviewMode })}
            >
              <SelectTrigger id="fp-review-mode" className="w-72">
                <SelectValue>{REVIEW_MODE_LABELS[form.false_positive_review_mode]}</SelectValue>
              </SelectTrigger>
              <SelectContent>
                {REVIEW_MODES.map((m) => (
                  <SelectItem key={m} value={m}>
                    {REVIEW_MODE_LABELS[m]}
                  </SelectItem>
                ))}
              </SelectContent>
            </Select>
            <p className="text-xs text-muted-foreground">
              A member&apos;s false positive on a code finding. {REVIEW_MODE_HELP[form.false_positive_review_mode]}{" "}
              Changing this never touches requests that already exist.
            </p>
          </div>
          <div className="space-y-1.5">
            <Label htmlFor="risk-review-mode">Accepted-risk requests</Label>
            <Select
              value={form.risk_acceptance_review_mode}
              onValueChange={(v) => v && setForm({ ...form, risk_acceptance_review_mode: v as ReviewMode })}
            >
              <SelectTrigger id="risk-review-mode" className="w-72">
                <SelectValue>{REVIEW_MODE_LABELS[form.risk_acceptance_review_mode]}</SelectValue>
              </SelectTrigger>
              <SelectContent>
                {REVIEW_MODES.map((m) => (
                  <SelectItem key={m} value={m}>
                    {REVIEW_MODE_LABELS[m]}
                  </SelectItem>
                ))}
              </SelectContent>
            </Select>
            <p className="text-xs text-muted-foreground">
              Accepted risk can be requested on any finding, code or dependency, with a written justification
              and a remediation due date set by severity. {REVIEW_MODE_HELP[form.risk_acceptance_review_mode]} Independent of the
              false-positive setting. Changing this never touches requests that already exist.
            </p>
          </div>
          <fieldset className="space-y-1.5">
            <legend className="text-sm font-medium">Remediation windows by severity (days)</legend>
            <div className="flex flex-wrap gap-4">
              {WINDOW_FIELDS.map((f) => (
                <div key={f.key} className="space-y-1">
                  <Label htmlFor={`risk-window-${f.key}`} className="text-xs">
                    {f.label}
                  </Label>
                  <Input
                    id={`risk-window-${f.key}`}
                    type="number"
                    min={1}
                    max={365}
                    className="w-24"
                    value={
                      Number.isFinite(form.risk_acceptance_windows?.[f.key]) ? form.risk_acceptance_windows[f.key] : ""
                    }
                    onChange={(e) => {
                      setWindowsError(null);
                      setForm({
                        ...form,
                        risk_acceptance_windows: {
                          ...form.risk_acceptance_windows,
                          [f.key]: e.target.value ? Number(e.target.value) : NaN,
                        },
                      });
                    }}
                    aria-invalid={!validDays(form.risk_acceptance_windows?.[f.key])}
                  />
                </div>
              ))}
            </div>
            <p className="text-xs text-muted-foreground">
              The remediation due date of an accepted risk is its request date plus the window for its severity;
              Info and unknown severities use Low. Each window is 1 to 365 days, no longer than the longest risk
              acceptance, and Critical cannot be longer than High, High than Medium, or Medium than Low. Changing
              these never touches requests that already exist. Defaults are recognised benchmarks, not a current mandate: the former CISA BOD 19-02 (critical 15, high
              30 days, since revoked) and FedRAMP&apos;s legacy POA&amp;M timeframes (moderate 90, low 180 days).
            </p>
            {windowsError && (
              <p role="alert" className="font-mono text-[11px] text-destructive">
                {windowsError}
              </p>
            )}
          </fieldset>
          <div className="space-y-1.5">
            <Label htmlFor="risk-max-days">Longest risk acceptance (days)</Label>
            <Input
              id="risk-max-days"
              type="number"
              min={1}
              max={365}
              className="max-w-32"
              value={Number.isFinite(form.risk_acceptance_max_days) ? form.risk_acceptance_max_days : ""}
              onChange={(e) =>
                setForm({ ...form, risk_acceptance_max_days: e.target.value ? Number(e.target.value) : NaN })
              }
              aria-invalid={!maxDaysValid}
            />
            <p className="text-xs text-muted-foreground">
              No initial window or extension can end later than this many days from today. Lowering it never changes
              existing risk acceptances.
            </p>
            {!maxDaysValid && (
              <p role="alert" className="font-mono text-[11px] text-destructive">
                Enter a whole number of days from 1 to 365.
              </p>
            )}
          </div>
          <label className="flex items-start gap-3">
            <input
              type="checkbox"
              className="mt-0.5 size-4"
              checked={form.alert_emails_link_only}
              onChange={(e) => setForm({ ...form, alert_emails_link_only: e.target.checked })}
            />
            <span>
              <span className="block text-sm font-medium">Link-only alert emails</span>
              <span className="block text-xs text-muted-foreground">
                Alert and risk-acknowledgement emails carry a portal link and never a PDF or CSV
                attachment, so no report content is sent to the mail provider. A project can turn
                this on for itself but cannot turn it off.
              </span>
            </span>
          </label>
          <Button onClick={() => save.mutate(form)} disabled={save.isPending || !etaCapValid}>
            {save.isPending ? "Saving…" : "Save defaults"}
          </Button>
        </CardContent>
      </Card>

      <Card>
        <CardHeader>
          <CardTitle className="flex items-center gap-2 text-base">
            <ShieldCheck className="size-4" /> Compliance defaults
          </CardTitle>
        </CardHeader>
        <CardContent className="space-y-6">
          <div className="space-y-2">
            <Label>Default frameworks</Label>
            <div className="flex flex-wrap gap-4">
              {frameworks.map((f) => (
                <label key={f.key} className="flex items-center gap-2 text-sm">
                  <input
                    type="checkbox"
                    className="size-4"
                    checked={form.compliance_frameworks.includes(f.key)}
                    onChange={() => toggleFramework(f.key)}
                  />
                  {f.title}
                </label>
              ))}
            </div>
            <p className="text-xs text-muted-foreground">
              What Run Audit assesses, and what an automatic audit assesses. Only frameworks
              whose evidence mapping has been reviewed control by control are listed. Leave all
              unchecked to default to every supported framework.
            </p>
          </div>

          <div className="space-y-2">
            <Label>Evidence scope</Label>
            <div className="flex flex-wrap gap-4">
              {(
                [
                  ["latest", "Latest scan per repository"],
                  ["history", "All historical findings"],
                ] as const
              ).map(([value, label]) => (
                <label key={value} className="flex items-center gap-2 text-sm">
                  <input
                    type="radio"
                    name="compliance-audit-scope"
                    className="size-4"
                    checked={form.compliance_audit_scope === value}
                    onChange={() => setForm({ ...form, compliance_audit_scope: value })}
                  />
                  {label}
                </label>
              ))}
            </div>
            <p className="text-xs text-muted-foreground">
              {form.compliance_audit_scope === "latest"
                ? "Current posture: only each repository's most recent completed scan, so a finding you have since fixed stops counting against a control."
                : "Every finding ever ingested, including ones from superseded scans that may already be fixed."}{" "}
              A project can pick the other scope for itself on its Compliance Config tab.
            </p>
          </div>

          <label className="flex items-start gap-3">
            <input
              type="checkbox"
              className="mt-0.5 size-4"
              checked={form.compliance_audit_ai_narrative}
              onChange={(e) =>
                setForm({ ...form, compliance_audit_ai_narrative: e.target.checked })
              }
            />
            <span>
              <span className="block text-sm font-medium">
                Include AI explanations in audits started by hand
              </span>
              <span className="block text-xs text-muted-foreground">
                Pass or fail is always computed from scan evidence — the AI only writes the
                explanation and the suggested fix for controls that already failed. This
                authorises LLM spend, so there is no project-level override: it is on for the
                whole workspace or off. An audit still runs (without prose) if no AI provider
                is configured.
              </span>
            </span>
          </label>

          <label className="flex items-start gap-3">
            <input
              type="checkbox"
              className="mt-0.5 size-4"
              checked={form.compliance_auto_audit_on_scan}
              onChange={(e) =>
                setForm({ ...form, compliance_auto_audit_on_scan: e.target.checked })
              }
            />
            <span>
              <span className="block text-sm font-medium">Run an audit when a scan completes</span>
              <span className="block text-xs text-muted-foreground">
                Deterministic evaluation only — no AI narrative, so this never spends on LLM
                calls. Run an audit by hand when you want the written explanation.
              </span>
            </span>
          </label>

          <div className="space-y-2">
            <Label htmlFor="retention">Audit evidence retention (days)</Label>
            <Input
              id="retention"
              type="number"
              min={1}
              max={3650}
              className="max-w-32"
              placeholder="Forever"
              value={form.compliance_evidence_retention_days ?? ""}
              onChange={(e) =>
                setForm({
                  ...form,
                  compliance_evidence_retention_days: e.target.value
                    ? Number(e.target.value)
                    : null,
                })
              }
            />
            <p className="text-xs text-muted-foreground">
              Completed audits older than this are deleted. Leave blank to keep them
              indefinitely, which is the default.
            </p>
          </div>

          <div className="space-y-2">
            <Label htmlFor="retention-scan">Scan data retention (days)</Label>
            <Input
              id="retention-scan"
              type="number"
              min={30}
              max={3650}
              className="max-w-32"
              placeholder="Forever"
              value={form.retention_scan_days ?? ""}
              onChange={(e) =>
                setForm({ ...form, retention_scan_days: e.target.value ? Number(e.target.value) : null })
              }
            />
            <p className="text-xs text-muted-foreground">
              Completed scans older than this lose their stored report and findings. Blank keeps them
              forever, the default. Each repository&apos;s latest scan, accepted-risk evidence, the audit
              log and projects under legal hold are never swept. Keeping 6-year records means leaving this
              blank or setting 2190 or more.
            </p>
            <Label htmlFor="retention-raw">Raw report retention (days)</Label>
            <Input
              id="retention-raw"
              type="number"
              min={30}
              max={3650}
              className="max-w-32"
              placeholder="Forever"
              value={form.retention_report_raw_days ?? ""}
              onChange={(e) =>
                setForm({ ...form, retention_report_raw_days: e.target.value ? Number(e.target.value) : null })
              }
            />
            <p className="text-xs text-muted-foreground">
              Removes only the large raw report files; findings and vulnerabilities stay. Blank keeps them.
            </p>
          </div>

          <Button onClick={() => save.mutate(form)} disabled={save.isPending || !etaCapValid}>
            {save.isPending ? "Saving…" : "Save defaults"}
          </Button>
        </CardContent>
      </Card>
    </>
  );
}

export default function GeneralSettingsPage() {
  return (
    <div className="max-w-3xl space-y-6">
      <div>
        <h2 className="text-lg font-semibold">General</h2>
        <p className="text-sm text-muted-foreground">
          Workspace-wide defaults. Projects inherit these unless they set their own.
        </p>
      </div>

      <RequireRole role="admin">
        <WorkspaceDefaultsCard />
      </RequireRole>

      <Card>
        <CardHeader>
          <CardTitle className="flex items-center gap-2 text-base">
            <Map className="size-4" /> Where each setting lives
          </CardTitle>
        </CardHeader>
        <CardContent>
          <div className="overflow-x-auto">
            <table className="w-full text-sm">
              <thead>
                <tr className="border-b border-border/60 text-left">
                  <th className="py-2 pr-4 font-medium">Setting</th>
                  <th className="py-2 pr-4 font-medium">Scope</th>
                  <th className="py-2 font-medium">Where</th>
                </tr>
              </thead>
              <tbody>
                {SCOPE_MAP.map((row) => (
                  <tr key={row.setting} className="border-b border-border/30 align-top">
                    <td className="py-2 pr-4">{row.setting}</td>
                    <td className="py-2 pr-4 text-muted-foreground">
                      <Badge variant="outline" className="font-mono text-[10px] whitespace-nowrap">
                        {row.scope}
                      </Badge>
                    </td>
                    <td className="py-2 text-muted-foreground">
                      {row.href ? (
                        <Link href={row.href} className="underline underline-offset-4">
                          {row.where}
                        </Link>
                      ) : (
                        row.where
                      )}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
          <p className="mt-3 flex items-start gap-2 text-xs text-muted-foreground">
            <ClipboardList className="mt-0.5 size-3.5 shrink-0" />
            <span>
              A project override can only ever tighten workspace policy — a project may switch
              auto-fix off or raise its confidence bar, but cannot switch it on against a
              workspace-wide disable or lower the bar.
            </span>
          </p>
        </CardContent>
      </Card>
    </div>
  );
}
