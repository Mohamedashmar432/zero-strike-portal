"""Map a parsed Go scanner report into portal Finding/Report documents.

Consumed by both the scanner upload endpoint and the server-side cloud scan
service — the single place the Go PascalCase report becomes portal data.
"""

import json
from collections import Counter
from datetime import datetime, timezone

import structlog
from beanie import PydanticObjectId

from app.core.timeutils import as_utc
from app.core.owasp import OWASP_CODES_ORDERED
from app.core.priority import compute_priority
from app.models.finding import (
    NOT_SUPPRESSED,
    ConfigEmbedded,
    DependencyEmbedded,
    EvidenceEmbedded,
    Finding,
    LocationEmbedded,
    SecretEmbedded,
    TaintContextEmbedded,
)
from app.models.project import Project
from app.models.report import DiagnosticEmbedded, FrameworkRefEmbedded, Report, ScanStatsEmbedded
from app.models.scan import Scan
from app.services import workspace_settings_service
from app.services.pii_redaction import redact_pii, redact_pii_json
from app.services.secret_redaction import redact
from app.schemas.report import (
    GoDiagnosticIn,
    GoFindingIn,
    GoFrameworkRefIn,
    GoLocationIn,
    GoReportIn,
    GoStatsIn,
)

logger = structlog.get_logger(__name__)

_SEVERITIES = {"critical", "high", "medium", "low", "info"}
_KINDS = {"sast", "secret", "sca", "config", "ioc"}

# Ceiling on the raw report blob stored inline on the Report doc. Mongo refuses any
# document over 16 MB, and a big-repo report can exceed that on its own — which used to
# blow up the Report insert *after* every Finding had already been written, leaving a scan
# marked "failed" that actually had findings and no report to show for them. The findings
# are the durable artefact; the blob is a convenience copy no route reads today, so it is
# the part that gives way. The drop is recorded as a diagnostic rather than silently.
# ponytail: move the blob to GridFS if anything ever needs the full raw report back.
_MAX_RAW_JSON_BYTES = 8_000_000


def normalize_finding_path(file: str, root_path: str | None) -> str:
    """Strip the scan's absolute root/clone-workdir prefix so `file` is repo-relative.

    Cloud scans invoke the scanner with an absolute temp clone dir as its root-path
    argument, and the scanner echoes that same prefix back verbatim in every finding's
    file path (it does no relativizing of its own) — `root_path` here is that identical
    string, taken straight from the report's own RootPath field, so a plain prefix-strip
    is reliable with no cross-OS path-library handling needed. CLI/CI-uploaded reports
    usually pass an already-relative root (e.g. "."), which this leaves untouched.
    """
    if not file or not root_path:
        return file
    norm_file = file.replace("\\", "/")
    norm_root = root_path.replace("\\", "/").rstrip("/")
    if norm_file == norm_root:
        return ""
    if norm_file.startswith(norm_root + "/"):
        return norm_file[len(norm_root) + 1 :]
    return file


def scrub_root_from_text(text: str | None, root_path: str | None) -> str | None:
    """Strip the clone-workdir prefix out of scanner *free text*, not just path fields.

    Some rules interpolate the absolute file path into their human-readable message, e.g.
    "Express app in C:\\...\\zs-clones\\zs-clone-ab12\\server.js calls .listen() ...". Normalizing
    only the structured path fields left those strings intact, so the server's temp directory
    surfaced in the findings list, the generated remediation brief, the PR body, and the LLM prompt.

    Replaces the root prefix in place (keeping the rest of the sentence readable) for both separator
    styles, since the report echoes the exact invocation string back — the same assumption
    normalize_finding_path relies on.
    """
    if not text or not root_path:
        return text
    # Only ever scrub a genuine absolute clone root. A CLI/CI upload passes a relative root such as
    # "." — substring-replacing that would corrupt ordinary text ("app/db.py" -> "app/dbpy").
    norm_root = root_path.replace("\\", "/").rstrip("/")
    is_absolute = norm_root.startswith("/") or (len(norm_root) > 1 and norm_root[1] == ":")
    if not is_absolute:
        return text
    out = text
    for variant in {norm_root, norm_root.replace("/", "\\")}:
        out = out.replace(variant + "/", "").replace(variant + "\\", "").replace(variant, "")
    return out


def _location(loc: GoLocationIn, root_path: str | None = None) -> LocationEmbedded:
    return LocationEmbedded(
        file=normalize_finding_path(loc.file or "", root_path),
        start_line=loc.start_line,
        end_line=loc.end_line,
        start_col=loc.start_col,
        end_col=loc.end_col,
    )


def _map_finding(
    scan_id: str,
    project_id: str,
    f: GoFindingIn,
    project_repo_id: str | None = None,
    root_path: str | None = None,
    redact_pii_snippets: bool = False,
) -> Finding:
    def _snippet(s: str | None) -> str | None:
        if not s:
            return s
        s = redact(s)
        return redact_pii(s) if redact_pii_snippets else s

    severity = f.severity if f.severity in _SEVERITIES else None
    priority_score, priority_tier = compute_priority(severity, f.owasp, f.confidence)
    return Finding(
        scan_id=scan_id,
        project_id=project_id,
        project_repo_id=project_repo_id,
        finding_id=f.finding_id,
        fingerprint=f.fingerprint,
        rule_id=f.rule_id,
        rule_name=f.rule_name,
        category=f.category,
        severity=severity,
        confidence=f.confidence,
        priority_score=priority_score,
        priority_tier=priority_tier,
        # Free text can carry the absolute clone path interpolated by a rule — scrub it like the
        # structured path fields, so the workdir never reaches the UI, a brief, or a prompt.
        message=scrub_root_from_text(f.message, root_path) or f.rule_name or "(no message)",
        location=_location(f.location, root_path),
        language=f.language or None,
        evidence=[
            # SAST rules (e.g. hardcoded credential, CWE-798) echo the flagged source line, which
            # can hold a literal secret; stored findings reach every project member and exports.
            EvidenceEmbedded(snippet=_snippet(e.snippet),
                             start_line=e.start_line, end_line=e.end_line)
            for e in f.evidence
        ],
        cwe=f.cwe,
        owasp=f.owasp,
        references=f.references,
        metadata=f.metadata,
        kind=f.kind if f.kind in _KINDS else None,
        secret=(
            SecretEmbedded(detector_id=f.secret.detector_id, entropy=f.secret.entropy, redacted=f.secret.redacted)
            if f.secret
            else None
        ),
        dependency=(
            DependencyEmbedded(
                ecosystem=f.dependency.ecosystem,
                package=f.dependency.package,
                installed_version=f.dependency.installed_version,
                vulnerable_range=f.dependency.vulnerable_range,
                fixed_version=f.dependency.fixed_version,
                advisory_ids=f.dependency.advisory_ids,
                # Normalized like location.file: the scanner echoes back the absolute clone-workdir
                # prefix here too, and leaving it raw leaked the server's temp path into the API, the
                # UI's dependency picker, and the generated remediation brief — while the SAME file
                # showed as repo-relative under location.file.
                manifest=normalize_finding_path(f.dependency.manifest or "", root_path) or None,
                direct=f.dependency.direct,
            )
            if f.dependency
            else None
        ),
        config=(
            ConfigEmbedded(
                framework=f.config.framework,
                # Same absolute-prefix leak as dependency.manifest above.
                config_file=normalize_finding_path(f.config.config_file or "", root_path) or None,
                key=f.config.key,
            )
            if f.config
            else None
        ),
        rationale=scrub_root_from_text(f.rationale, root_path),
        remediation=scrub_root_from_text(f.remediation, root_path),
        taint_context=(
            TaintContextEmbedded(
                source_var=f.taint_context.source_var,
                source_expr=f.taint_context.source_expr,
                sink=f.taint_context.sink,
                path=[_location(p, root_path) for p in f.taint_context.path],
            )
            if f.taint_context
            else None
        ),
    )


def _stats(s: GoStatsIn, findings: list[Finding] | None = None, n_suppressed: int = 0) -> ScanStatsEmbedded:
    """`findings` are the ones that count (suppressed ones already removed). When the portal suppressed
    some, the scanner's own totals still include them, so every breakdown is recomputed from `findings`."""
    by_owasp = dict.fromkeys(OWASP_CODES_ORDERED, 0)
    for finding in findings or []:
        for code in finding.owasp:
            if code in by_owasp:
                by_owasp[code] += 1
    total, by_severity = s.total_findings, s.by_severity
    by_language, by_category, by_kind = s.by_language, s.by_category, s.by_kind
    if n_suppressed:
        counted = findings or []
        total = len(counted)
        by_severity = dict(Counter(f.severity for f in counted if f.severity in _SEVERITIES))
        by_language = dict(Counter(f.language for f in counted if f.language))
        by_category = dict(Counter(f.category for f in counted if f.category))
        by_kind = dict(Counter(f.kind for f in counted if f.kind))
    return ScanStatsEmbedded(
        files_scanned=s.files_scanned,
        files_skipped=s.files_skipped,
        files_cached=s.files_cached,
        total_findings=total,
        suppressed=(s.suppressed or 0) + n_suppressed,
        by_severity=by_severity,
        by_language=by_language,
        by_category=by_category,
        by_kind=by_kind,
        by_owasp=by_owasp,
    )


def _diagnostic(d: GoDiagnosticIn) -> DiagnosticEmbedded:
    return DiagnosticEmbedded(
        severity=d.severity,
        message=d.message,
        location=d.location.file if d.location else None,
    )


def _framework(f: GoFrameworkRefIn) -> FrameworkRefEmbedded:
    return FrameworkRefEmbedded(framework=f.framework or "", confidence=f.confidence, files=f.files)


async def _scan_finding_counts(scan_id: str) -> tuple[int, dict[str, int]]:
    """(total findings, per-severity counts) for one scan — a single scan_id-indexed $group.
    Only the five real severities land in the dict (null severity counts toward total only),
    matching how project_stats_service reports findings_by_severity."""
    cursor = Finding.get_pymongo_collection().aggregate(
        [
            {"$match": {"scan_id": scan_id, **NOT_SUPPRESSED}},
            {"$group": {"_id": "$severity", "count": {"$sum": 1}}},
        ]
    )
    total = 0
    by_severity: dict[str, int] = {}
    for g in await cursor.to_list(length=None):
        total += g["count"]
        if g["_id"] in _SEVERITIES:
            by_severity[g["_id"]] = g["count"]
    return total, by_severity


async def _apply_finding_delta(
    project_id: str, old_total: int, old_by_sev: dict[str, int], findings: list[Finding]
) -> None:
    """$inc the project's denormalized findings rollup by (new - old) for this scan. Single
    mutation point for the counters — keeps them exact across rescans without a full recompute."""
    new_total = len(findings)
    new_by_sev = Counter(f.severity for f in findings if f.severity in _SEVERITIES)
    inc: dict[str, int] = {}
    if new_total != old_total:
        inc["total_findings"] = new_total - old_total
    for sev in _SEVERITIES:
        delta = new_by_sev.get(sev, 0) - old_by_sev.get(sev, 0)
        if delta:
            inc[f"finding_severity_counts.{sev}"] = delta
    if not inc:
        return
    try:
        oid = PydanticObjectId(project_id)
    except Exception:
        return  # non-ObjectId project_id (e.g. a synthetic test scan) — no Project doc to update
    await Project.get_pymongo_collection().update_one({"_id": oid}, {"$inc": inc})


def _sync_summary(result, commit: str | None) -> str:
    """Completion body for a Repo Sync scan: what changed, not just what is present."""
    at = f" at {commit[:7]}" if commit else ""
    if not result.had_baseline:
        return f"Baseline established{at}. {result.new} finding(s) tracked."
    if result.baseline_branch_mismatch:
        return f"Branch changed since the previous scan, so nothing was marked fixed. {result.new} new{at}."
    return (
        f"{result.fixed} fixed, {result.new} new, {result.reopened} reopened, "
        f"{result.unchanged} still open{at}."
    )


def _completion_summary(findings: list[Finding]) -> str:
    """One line of severity counts for the completion notification, worst-first."""
    counts: dict[str, int] = {}
    for f in findings:
        counts[f.severity] = counts.get(f.severity, 0) + 1
    parts = [f"{counts[s]} {s}" for s in ("critical", "high", "medium", "low", "info") if counts.get(s)]
    return ", ".join(parts) if parts else "No findings."


async def _apply_suppression(scan: Scan, findings: list[Finding]) -> int:
    """Mark findings that must not count, in place; returns how many were marked.

    Two sources, checked in this order: an admin-accepted review (false positive, or accepted risk
    for a dependency) on the same fingerprint *at the same file* in this project and repo scope --
    finding_review_service.accepted_exemptions, the same list the scanner gets for the CI gate, so the
    portal and the pipeline can never disagree -- then a rule retired in the active rule pack.
    Suppressed findings are still stored -- a silently missing finding would be an audit hole.
    Also stamps the scan with the pack version it ran under."""
    from app.services import finding_review_service, project_repo_service, scan_engine_service
    from app.services import project_stats_service as stats_svc

    pack = await scan_engine_service.active_pack()
    scan.rule_pack_version = pack.version if pack else None
    retired = set(pack.retired_rule_ids) if pack else set()

    exempt: dict[tuple[str, str], str] = {}
    if any(f.fingerprint for f in findings):
        resolve = stats_svc.repo_key_resolver(await project_repo_service.list_repos(scan.project_id))
        for e in await finding_review_service.accepted_exemptions(scan.project_id, resolve(scan)):
            exempt[(e["fingerprint"], e["file"])] = e["kind"]

    n = 0
    for f in findings:
        kind = exempt.get((f.fingerprint, finding_review_service.normalize_path(f.location.file))) if f.fingerprint else None
        if kind:
            f.suppressed, f.suppressed_reason = True, kind
        elif f.rule_id and f.rule_id in retired:
            f.suppressed, f.suppressed_reason = True, "rule_retired"
        else:
            continue
        n += 1
    scan.suppressed_count = n
    return n


def _without_inventory(raw_json: str, report: GoReportIn) -> str:
    """The raw report minus its `Dependencies` list. The package list is kept once, as the project's
    DependencyInventory (replaced on every scan); leaving it in each scan's stored report too would add
    ~0.1 MB per scan for nothing, since nothing reads the stored raw JSON back, and a very large list could
    push the report past the inline limit below. Any failure keeps the report as received."""
    if not report.dependencies:
        return raw_json
    try:
        doc = json.loads(raw_json)
        doc.pop("Dependencies", None)
        return json.dumps(doc, indent=2, ensure_ascii=False)
    except (ValueError, AttributeError):
        return raw_json


async def ingest(scan: Scan, report: GoReportIn, raw_json: str) -> int:
    """Write findings + report for `scan` from a parsed Go report, mark the scan completed.

    The raw report JSON is stored on the Report doc in Mongo (no filesystem artifacts).
    Idempotent: any prior Finding/Report docs for this scan are replaced (supports re-upload).
    Returns the number of findings ingested.
    """
    scan_id = str(scan.id)
    project_id = scan.project_id

    # Capture the outgoing scan's counts before deleting so the project rollup moves by delta,
    # not by overwrite (a rescan with fewer findings must decrement).
    old_total, old_by_sev = await _scan_finding_counts(scan_id)

    await Finding.find(Finding.scan_id == scan_id).delete()
    await Report.find(Report.scan_id == scan_id).delete()

    # Workspace privacy flag (admin-only, default off): pattern-redact PII from what we persist.
    pii = (await workspace_settings_service.get_workspace_settings()).redact_pii_in_stored_snippets

    findings = [
        _map_finding(scan_id, project_id, f, scan.project_repo_id, report.root_path, pii)
        for f in [*report.findings, *(e.finding for e in report.accepted_exemptions)]
    ]
    n_suppressed = await _apply_suppression(scan, findings)
    counted = [f for f in findings if not f.suppressed]
    if findings:
        await Finding.insert_many(findings)

    await _apply_finding_delta(project_id, old_total, old_by_sev, counted)

    now = datetime.now(timezone.utc)
    if report.duration_ns:  # None or 0 = the scanner did not time itself; 0 must not read as "0.0s"
        duration_ms: int | None = round(report.duration_ns / 1_000_000)
    elif scan.started_at:
        # Wall time since the scan was claimed - includes clone, but is real, unlike a zero.
        duration_ms = max(0, round((now - as_utc(scan.started_at)).total_seconds() * 1000)) or None
    else:
        duration_ms = None
    diagnostics = [_diagnostic(d) for d in report.diagnostics]
    raw_json = _without_inventory(raw_json, report)
    if pii:
        # None = unparseable, so we cannot promise it was redacted: do not store it.
        raw_json = redact_pii_json(raw_json) or ""
    stored_raw_json: str | None = raw_json or None
    if len(raw_json.encode("utf-8", errors="replace")) > _MAX_RAW_JSON_BYTES:
        stored_raw_json = None
        diagnostics.append(
            DiagnosticEmbedded(
                severity="warning",
                message=(
                    f"Raw report JSON ({len(raw_json) / 1_000_000:.1f} MB) exceeded the "
                    f"{_MAX_RAW_JSON_BYTES / 1_000_000:.0f} MB inline storage limit and was not kept. "
                    f"All {len(findings)} findings were ingested normally."
                ),
                location=None,
            )
        )
    await Report(
        scan_id=scan_id,
        project_id=project_id,
        scanner_scan_id=report.scanner_scan_id,
        scanner_version=report.scanner_version,
        started_at=report.started_at,
        duration_ms=duration_ms,
        root_path=report.root_path,
        git_commit=report.git_commit,
        branch=report.branch,
        hostname=report.hostname,
        stats=_stats(report.stats, counted, n_suppressed),
        diagnostics=diagnostics,
        frameworks=[_framework(f) for f in report.frameworks],
        raw_json=stored_raw_json,
        json_uploaded_at=now,
    ).insert()

    # The dependency inventory is what live advisory alerts match against. Like reconcile below it must
    # never fail the ingest; upsert_from_report swallows and logs its own errors.
    try:
        from app.services import dependency_inventory_service

        await dependency_inventory_service.upsert_from_report(scan, report)
    except Exception:
        logger.warning("dependency inventory hook failed", scan_id=scan_id, exc_info=True)

    # Stamped before reconcile so lifecycle transitions record the commit/branch they were observed
    # in; the report's own commit/branch win, a cloud scan's post-clone rev-parse is the fallback.
    scan.scanner_version = report.scanner_version or scan.scanner_version
    scan.git_commit = report.git_commit or scan.git_commit
    scan.branch = report.branch or scan.branch

    # Reconciliation must never fail the ingest -- a scan that produced a valid report has
    # completed whether or not its findings could be linked to cross-scan Vulnerability rows.
    # insert_many doesn't reliably populate ids on the local Finding objects across Beanie
    # versions, so re-query the ones just written to give reconciliation real ids to stamp.
    reconciled = None
    try:
        from app.services import vulnerability_service

        inserted_findings = await Finding.find(Finding.scan_id == scan_id).to_list()
        unanalyzed = {
            normalize_finding_path(d.location.file, report.root_path)
            for d in report.diagnostics
            if d.severity == "error" and d.location and d.location.file
        }
        reconciled = await vulnerability_service.reconcile_scan(
            scan, inserted_findings, unanalyzed_files=unanalyzed
        )
    except Exception:
        logger.exception("vulnerability reconciliation failed", scan_id=scan_id)

    scan.hostname = report.hostname or scan.hostname
    if scan.started_at is None:
        scan.started_at = report.started_at or now
    scan.status = "completed"
    scan.completed_at = now
    scan.updated_at = now
    # A late upload can complete a scan the CI/CD timeout had already failed; its message no longer applies.
    scan.error_message = None
    # A completed scan has no current phase, and a leftover "ingesting" would read as one.
    # Only the failure paths keep `stage`, where it says where the pipeline stopped.
    scan.stage = None
    await scan.save()

    # Completion frees a cloud-scan concurrency slot — harmless no-op for local/CI scans.
    from app.services import alert_service, compliance_queue_service, notification_service, scan_queue_service

    await scan_queue_service.drain_queue()

    # Both of these are opt-in and both swallow their own failures: a scan that produced a
    # valid report must be recorded as completed even if the follow-on audit or the
    # notification cannot be delivered.
    await compliance_queue_service.enqueue_auto_audit(scan)
    await notification_service.notify(
        "scan.completed",
        project_id=project_id,
        title=f"Scan completed — {len(counted)} finding(s)",
        body=(
            _sync_summary(reconciled, scan.git_commit)
            if reconciled is not None and scan.triggered_by == "sync"
            else _completion_summary(counted)
        ),
        link=f"/projects/{project_id}/scans/{scan_id}",
    )
    await alert_service.on_scan_completed(scan, counted, f"/projects/{project_id}/scans/{scan_id}")

    return len(findings)
