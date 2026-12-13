"""Aggregated findings/scan/repo stats per project — powers the projects list table, a
project's Overview tab, per-repo scan history, and OWASP category summaries. Every query
here is a raw pymongo aggregation via get_pymongo_collection() (not Document.aggregate(),
which isn't awaitable on this Motor client — see dashboard_service._severity_groups for
the same pattern) rather than a new service/infra layer."""

from dataclasses import dataclass
from datetime import datetime

from beanie import PydanticObjectId
from beanie.operators import And, Eq, In, Or
from bson.errors import InvalidId

from app.core.owasp import OWASP_CODES_ORDERED
from app.models.finding import NOT_SUPPRESSED, Finding
from app.models.project import Project
from app.models.project_member import ProjectMember
from app.models.project_repo import ProjectRepo
from app.models.scan import Scan
from app.models.user import User
from app.schemas.dashboard import SeverityCounts
from app.schemas.project import (
    ProjectScanActivityResponse,
    ProjectScanHistoryItem,
    ProjectScanHistoryResponse,
    ProjectStatsItem,
    RepoScanGroup,
    ScanHistoryItem,
    ScanStatusCounts,
)
from app.services import project_repo_service

# Group key used for scans that match no connected repo (legacy/CI/hand-pasted URLs).
_UNLINKED = "__unlinked__"
# Public alias — vulnerability_service groups by this same key and needs it without
# reaching into a private name or duplicating the literal.
UNLINKED_REPO_KEY = _UNLINKED

_RISK_SEVERITIES = ["critical", "high"]
_ALL_SEVERITIES = {"critical", "high", "medium", "low", "info"}
_CI_LABELS = {
    "github_actions": "GitHub Actions",
    "gitlab_ci": "GitLab CI",
    "azure_pipelines": "Azure Pipelines",
}


async def _resolve_scanner_names(scans) -> dict[str, str]:
    """Map created_by user-id -> display name for the scans that carry one (cloud/manual)."""
    oids = []
    for s in scans:
        if s.created_by:
            try:
                oids.append(PydanticObjectId(s.created_by))
            except (InvalidId, TypeError):  # legacy rows may carry a non-ObjectId created_by
                continue
    if not oids:
        return {}
    users = await User.find(In(User.id, oids)).to_list()
    return {str(u.id): (u.name or u.email) for u in users}


def _scanned_by(scan, names: dict[str, str]) -> str:
    """Who/what started the scan: cloud -> the member's name; CI/CD -> the provider."""
    if scan.scan_type == "cicd":
        return _CI_LABELS.get(scan.ci_provider or "", "CI/CD")
    if scan.created_by and scan.created_by in names:
        return names[scan.created_by]
    return "Unknown"


async def _aggregate(model, pipeline: list[dict]) -> list[dict]:
    cursor = model.get_pymongo_collection().aggregate(pipeline)
    return await cursor.to_list(length=None)


def repo_key_resolver(repos):
    """Build scan -> repo-group-key resolution for a project's connected repos.

    Exact project_repo_id first, else a clone_url match for scans predating that field
    (Scan.project_repo_id is None on legacy rows). Without the fallback, older projects
    silently under-report per-repo. Returns _UNLINKED for scans matching no connected repo
    so nothing is dropped."""
    by_id = {str(r.id): r for r in repos}
    by_clone_url = {project_repo_service.normalize_repo_url(r.clone_url): r for r in repos}

    def resolve(scan) -> str:
        if scan.project_repo_id and scan.project_repo_id in by_id:
            return scan.project_repo_id
        if scan.project_repo_id is None and scan.repo_url:
            match = by_clone_url.get(project_repo_service.normalize_repo_url(scan.repo_url))
            if match is not None:
                return str(match.id)
        return _UNLINKED

    return resolve


@dataclass(frozen=True)
class ScopeCoverage:
    """What a compliance scope actually resolved to — and what it missed.

    An audit is only as complete as the scans behind it, so the two repo counts travel with
    the scan ids rather than being re-derived (and re-guessed) by every caller.
    `repos_in_scope` is 0 for a project with no connected repos, where the scans are all in
    the unlinked bucket and there is no repo list to be incomplete against."""

    scan_ids: list[str]
    repos_in_scope: int
    repos_with_scans: int
    newest_scan_at: datetime | None = None


async def resolve_scope_coverage(
    project_id: str, scope: str, project_repo_ids: list[str] | None = None
) -> ScopeCoverage:
    """The completed scans a compliance audit should draw evidence from, plus repo coverage.

    scope="latest": the most recent completed scan per repo (plus the unlinked bucket) —
    the same "current posture" semantics as get_project_scan_activity's current_findings, so
    a fixed finding stops counting against a control.
    scope="history": every completed scan in the project.

    project_repo_ids narrows to specific repos; empty/None means all of them. Under "latest"
    an explicit repo filter also excludes the unlinked bucket, since those scans belong to no
    selected repo."""
    scans = (
        await Scan.find(Scan.project_id == project_id, Scan.status == "completed")
        .sort(-Scan.created_at)
        .to_list()
    )
    repos = await project_repo_service.list_repos(project_id)
    selected = set(project_repo_ids or [])
    repos_in_scope = len(selected) if selected else len(repos)
    if not scans:
        return ScopeCoverage([], repos_in_scope, 0)

    resolve = repo_key_resolver(repos)
    newest = scans[0].created_at  # sorted newest-first

    if scope == "history":
        kept = scans if not selected else [s for s in scans if resolve(s) in selected]
        covered = {resolve(s) for s in kept} - {_UNLINKED}
        return ScopeCoverage([str(s.id) for s in kept], repos_in_scope, len(covered), newest)

    latest_per_key: dict[str, str] = {}
    for scan in scans:  # already newest-first, so the first hit per key wins
        key = resolve(scan)
        if selected and key not in selected:
            continue
        latest_per_key.setdefault(key, str(scan.id))
    covered = set(latest_per_key) - {_UNLINKED}
    return ScopeCoverage(list(latest_per_key.values()), repos_in_scope, len(covered), newest)


@dataclass(frozen=True)
class PostureCoverage:
    """Current-posture scan selection for a set of projects, plus what it could not cover.

    The coverage counts travel with the scan ids for the same reason ScopeCoverage's do: a
    posture number is only as complete as the scans behind it, and a dashboard that reports
    exposure without saying how many repos it actually saw is the more misleading of the two.
    """

    scan_ids_by_project: dict[str, list[str]]
    repos_scanned: int
    repos_without_completed_scan: int
    has_unlinked_scans: bool

    @property
    def all_scan_ids(self) -> list[str]:
        return [sid for ids in self.scan_ids_by_project.values() for sid in ids]


async def current_posture_scan_ids(project_ids: list[str] | None) -> PostureCoverage:
    """The scans that make up *current* exposure: the newest completed scan per repo scope.

    Same semantics as resolve_scope_coverage(scope="latest"), but resolved for many projects in
    two queries instead of two per project. The workspace dashboard needs this across every
    project a user can see, where the per-project function is an N+1.

    project_ids=None means every project (the admin dashboard). Failed/running/queued scans are
    ignored — they say nothing about current exposure — and the unlinked bucket is kept as its
    own scope rather than dropped, so hand-pasted and CI scans still count.
    """
    scan_query = (
        Scan.find(Scan.status == "completed")
        if project_ids is None
        else Scan.find(In(Scan.project_id, project_ids), Scan.status == "completed")
    )
    scans = await scan_query.sort(-Scan.created_at).to_list()

    repo_query = (
        ProjectRepo.find_all() if project_ids is None else ProjectRepo.find(In(ProjectRepo.project_id, project_ids))
    )
    repos = await repo_query.to_list()

    repos_by_project: dict[str, list[ProjectRepo]] = {}
    for repo in repos:
        repos_by_project.setdefault(repo.project_id, []).append(repo)

    resolvers = {pid: repo_key_resolver(rs) for pid, rs in repos_by_project.items()}
    empty_resolver = repo_key_resolver([])

    # (project_id, scope_key) -> newest completed scan id. Scans are already newest-first, so
    # the first hit per key wins.
    latest: dict[str, dict[str, str]] = {}
    covered_repo_keys: set[tuple[str, str]] = set()
    has_unlinked = False
    for scan in scans:
        resolve = resolvers.get(scan.project_id, empty_resolver)
        key = resolve(scan)
        per_project = latest.setdefault(scan.project_id, {})
        if key not in per_project:
            per_project[key] = str(scan.id)
            if key == _UNLINKED:
                has_unlinked = True
            else:
                covered_repo_keys.add((scan.project_id, key))

    total_repos = len(repos)
    return PostureCoverage(
        scan_ids_by_project={pid: list(keys.values()) for pid, keys in latest.items()},
        repos_scanned=len(covered_repo_keys),
        repos_without_completed_scan=max(total_repos - len(covered_repo_keys), 0),
        has_unlinked_scans=has_unlinked,
    )


async def resolve_scope_scan_ids(
    project_id: str, scope: str, project_repo_ids: list[str] | None = None
) -> list[str]:
    return (await resolve_scope_coverage(project_id, scope, project_repo_ids)).scan_ids


def _severity_counts_from_groups(groups: list[dict], key: str) -> dict[str, SeverityCounts]:
    by_key: dict[str, SeverityCounts] = {}
    for g in groups:
        k = g["_id"][key]
        severity = g["_id"].get("severity")
        counts = by_key.setdefault(k, SeverityCounts())
        if severity is not None and hasattr(counts, severity):
            setattr(counts, severity, g.get("count", 0))
    return by_key


async def get_severity_by_scan_ids(scan_ids: list[str]) -> dict[str, SeverityCounts]:
    """Batched per-scan severity breakdown for a page of scans -- avoids the scans list
    endpoint needing a per-row report fetch (see frontend ScansTab)."""
    if not scan_ids:
        return {}
    groups = await _aggregate(
        Finding,
        [
            {"$match": {"scan_id": {"$in": scan_ids}, **NOT_SUPPRESSED}},
            {"$group": {"_id": {"scan_id": "$scan_id", "severity": "$severity"}, "count": {"$sum": 1}}},
        ],
    )
    return _severity_counts_from_groups(groups, "scan_id")


async def reconcile_project_finding_counts() -> int:
    """Recompute the denormalized per-project findings rollup from the findings collection and
    write it onto each Project whose stored counters are stale. Run once at startup: backfills
    projects created before denormalization existed and self-heals any drift. Idempotent — after
    the first boot it writes nothing (no changes to make). Returns the number of projects updated."""
    groups = await _aggregate(
        Finding,
        [{"$match": NOT_SUPPRESSED}, {"$group": {"_id": {"project_id": "$project_id", "severity": "$severity"}, "count": {"$sum": 1}}}],
    )
    totals: dict[str, int] = {}
    by_sev: dict[str, dict[str, int]] = {}
    for g in groups:
        pid = g["_id"]["project_id"]
        sev = g["_id"].get("severity")
        totals[pid] = totals.get(pid, 0) + g["count"]
        if sev in _ALL_SEVERITIES:
            by_sev.setdefault(pid, {})[sev] = g["count"]

    updated = 0
    async for p in Project.find_all():
        pid = str(p.id)
        new_total = totals.get(pid, 0)
        new_counts = by_sev.get(pid, {})
        if p.total_findings != new_total or (p.finding_severity_counts or {}) != new_counts:
            p.total_findings = new_total
            p.finding_severity_counts = new_counts
            await p.save()
            updated += 1
    return updated


async def _resolve_project_ids(user: User, project_ids: list[str] | None) -> list[str]:
    if user.role == "admin":
        if project_ids is not None:
            return project_ids
        return [str(p.id) for p in await Project.find_all().to_list()]

    memberships = await ProjectMember.find(ProjectMember.user_id == str(user.id)).to_list()
    member_ids = {m.project_id for m in memberships}
    if project_ids is not None:
        return [pid for pid in project_ids if pid in member_ids]
    return list(member_ids)


async def get_projects_stats(user: User, project_ids: list[str] | None = None) -> dict[str, ProjectStatsItem]:
    ids = await _resolve_project_ids(user, project_ids)
    if not ids:
        return {}

    # total_findings + findings_by_severity come from the denormalized rollup on the Project doc
    # (maintained by report_ingestion_service.ingest), not a per-request aggregation over the whole
    # findings collection. One indexed doc read instead of two full-collection $groups.
    oids = []
    for i in ids:
        try:
            oids.append(PydanticObjectId(i))
        except Exception:
            pass  # skip non-ObjectId ids (synthetic test data) — they have no Project doc
    projects = await Project.find(In(Project.id, oids)).to_list()
    total_by_project: dict[str, int] = {}
    severity_by_project: dict[str, SeverityCounts] = {}
    for p in projects:
        pid = str(p.id)
        total_by_project[pid] = p.total_findings
        counts = SeverityCounts()
        for sev, n in (p.finding_severity_counts or {}).items():
            if hasattr(counts, sev):
                setattr(counts, sev, n)
        severity_by_project[pid] = counts

    risk_groups = await _aggregate(
        Finding,
        [
            {
                "$match": {
                    "project_id": {"$in": ids},
                    "severity": {"$in": _RISK_SEVERITIES},
                    "project_repo_id": {"$ne": None},
                    **NOT_SUPPRESSED,
                }
            },
            {"$group": {"_id": "$project_id", "repos": {"$addToSet": "$project_repo_id"}}},
        ],
    )
    risk_repo_by_project = {g["_id"]: len(g["repos"]) for g in risk_groups}

    scan_status_groups = await _aggregate(
        Scan,
        [
            {"$match": {"project_id": {"$in": ids}}},
            {"$group": {"_id": {"project_id": "$project_id", "status": "$status"}, "count": {"$sum": 1}}},
        ],
    )
    scan_status_by_project: dict[str, ScanStatusCounts] = {}
    for g in scan_status_groups:
        pid = g["_id"]["project_id"]
        s = g["_id"].get("status")
        counts = scan_status_by_project.setdefault(pid, ScanStatusCounts())
        if s is not None and hasattr(counts, s):
            setattr(counts, s, g.get("count", 0))

    repo_count_groups = await _aggregate(
        ProjectRepo,
        [
            {"$match": {"project_id": {"$in": ids}}},
            {"$group": {"_id": "$project_id", "count": {"$sum": 1}}},
        ],
    )
    repo_count_by_project = {g["_id"]: g["count"] for g in repo_count_groups}

    # Current exposure, alongside the all-time rollup above. The rollup accumulates across scans
    # (a rescanned repo counts twice), so it answers "how much have we ever found", not "how much
    # is outstanding" — the projects list needs the latter.
    posture = await current_posture_scan_ids(ids)
    current_total_by_project: dict[str, int] = {}
    current_severity_by_project: dict[str, SeverityCounts] = {}
    posture_scan_ids = posture.all_scan_ids
    if posture_scan_ids:
        current_groups = await _aggregate(
            Finding,
            [
                {"$match": {"scan_id": {"$in": posture_scan_ids}, **NOT_SUPPRESSED}},
                {
                    "$group": {
                        "_id": {"project_id": "$project_id", "severity": "$severity"},
                        "count": {"$sum": 1},
                    }
                },
            ],
        )
        for g in current_groups:
            pid = g["_id"]["project_id"]
            sev = g["_id"].get("severity")
            n = g.get("count", 0)
            current_total_by_project[pid] = current_total_by_project.get(pid, 0) + n
            counts = current_severity_by_project.setdefault(pid, SeverityCounts())
            if sev is not None and hasattr(counts, sev):
                setattr(counts, sev, n)

    return {
        pid: ProjectStatsItem(
            project_id=pid,
            total_findings=total_by_project.get(pid, 0),
            findings_by_severity=severity_by_project.get(pid, SeverityCounts()),
            current_findings=current_total_by_project.get(pid, 0),
            current_findings_by_severity=current_severity_by_project.get(pid, SeverityCounts()),
            scan_status_counts=scan_status_by_project.get(pid, ScanStatusCounts()),
            risk_repo_count=risk_repo_by_project.get(pid, 0),
            total_repo_count=repo_count_by_project.get(pid, 0),
        )
        for pid in ids
    }


async def get_repo_scan_history(project_id: str, repo_id: str, limit: int = 30) -> list[ScanHistoryItem]:
    repo = await project_repo_service.get_project_repo_or_404(project_id, repo_id)

    # Best-effort fallback for scans ingested before project_repo_id existed: match by the
    # repo's clone_url when project_repo_id wasn't stamped on the scan.
    scans = (
        await Scan.find(
            Scan.project_id == project_id,
            Or(
                Eq(Scan.project_repo_id, repo_id),
                And(Eq(Scan.project_repo_id, None), {"repo_url": project_repo_service.repo_url_regex(repo.clone_url)}),
            ),
        )
        .sort(-Scan.created_at)
        .limit(limit)
        .to_list()
    )
    scans.reverse()  # oldest -> newest, for charting left-to-right
    if not scans:
        return []

    scan_ids = [str(s.id) for s in scans]
    groups = await _aggregate(
        Finding,
        [
            {"$match": {"scan_id": {"$in": scan_ids}, **NOT_SUPPRESSED}},
            {"$group": {"_id": {"scan_id": "$scan_id", "severity": "$severity"}, "count": {"$sum": 1}}},
        ],
    )
    counts_by_scan = _severity_counts_from_groups(groups, "scan_id")

    return [
        ScanHistoryItem(
            scan_id=str(s.id),
            status=s.status,
            created_at=s.created_at,
            completed_at=s.completed_at,
            total_findings=sum(counts_by_scan.get(str(s.id), SeverityCounts()).model_dump().values()),
            findings_by_severity=counts_by_scan.get(str(s.id), SeverityCounts()),
        )
        for s in scans
    ]


def _add_severity(acc: SeverityCounts, other: SeverityCounts) -> None:
    for field in SeverityCounts.model_fields:
        setattr(acc, field, getattr(acc, field) + getattr(other, field))


async def get_project_scan_activity(project_id: str, limit_per_repo: int = 50) -> ProjectScanActivityResponse:
    """Every scan in the project, grouped by connected repo, each row carrying its per-scan
    severity breakdown -- powers the History tab (trend chart + Snyk-style list). Also computes
    current_findings: the sum of each group's most recent COMPLETED scan (the live posture across
    all repos), not the all-time total. Scans matching no connected repo land in an "Unlinked
    scans" group so nothing is silently dropped."""
    repos = await project_repo_service.list_repos(project_id)
    # Heuristic cap, not a strict per-repo guarantee: bounds a pathological all-time scan count
    # while comfortably covering the realistic case (repos in one project scan at similar
    # cadence). Revisit only if a real project shows an imbalanced-repo gap in this view.
    scans = (
        await Scan.find(Scan.project_id == project_id)
        .sort(-Scan.created_at)
        .limit(limit_per_repo * (len(repos) + 1) * 3)  # +1 = unlinked bucket; x3 = safety margin
        .to_list()
    )

    _resolve_repo_key = repo_key_resolver(repos)

    counts_by_scan: dict[str, SeverityCounts] = {}
    if scans:
        groups = await _aggregate(
            Finding,
            [
                {"$match": {"scan_id": {"$in": [str(s.id) for s in scans]}, **NOT_SUPPRESSED}},
                {"$group": {"_id": {"scan_id": "$scan_id", "severity": "$severity"}, "count": {"$sum": 1}}},
            ],
        )
        counts_by_scan = _severity_counts_from_groups(groups, "scan_id")

    names = await _resolve_scanner_names(scans)

    def _to_item(scan) -> ScanHistoryItem:
        counts = counts_by_scan.get(str(scan.id), SeverityCounts())
        return ScanHistoryItem(
            scan_id=str(scan.id),
            status=scan.status,
            created_at=scan.created_at,
            completed_at=scan.completed_at,
            total_findings=sum(counts.model_dump().values()),
            findings_by_severity=counts,
            scan_type=scan.scan_type,
            scanned_by=_scanned_by(scan, names),
            triggered_by=scan.triggered_by,
            branch=scan.branch,
            git_commit=scan.git_commit,
            ci_provider=scan.ci_provider,
            ci_build_number=scan.ci_build_number,
            ci_build_url=scan.ci_build_url,
        )

    # Bucket scans (already newest-first) per repo key.
    buckets: dict[str, list[ScanHistoryItem]] = {}
    for scan in scans:
        buckets.setdefault(_resolve_repo_key(scan), []).append(_to_item(scan))

    result_groups: list[RepoScanGroup] = []
    current = SeverityCounts()
    # Connected repos first (even those with no scans yet), then the unlinked bucket if present.
    for repo in repos:
        rid = str(repo.id)
        repo_scans = buckets.get(rid, [])[:limit_per_repo]
        result_groups.append(
            RepoScanGroup(
                repo_id=rid,
                repo_label=repo.label or repo.repo_full_name,
                provider=repo.provider,
                scans=repo_scans,
            )
        )
        latest_completed = next((s for s in repo_scans if s.status == "completed"), None)
        if latest_completed:
            _add_severity(current, latest_completed.findings_by_severity)

    if buckets.get(_UNLINKED):
        unlinked = buckets[_UNLINKED][:limit_per_repo]
        result_groups.append(
            RepoScanGroup(repo_id=None, repo_label="Unlinked scans", provider=None, scans=unlinked)
        )
        latest_completed = next((s for s in unlinked if s.status == "completed"), None)
        if latest_completed:
            _add_severity(current, latest_completed.findings_by_severity)

    return ProjectScanActivityResponse(
        repos=result_groups,
        current_findings=current,
        current_findings_total=sum(current.model_dump().values()),
    )


def _repo_scan_criteria(repos, repo_id: str) -> dict | None:
    """Mongo criteria equivalent to `repo_key_resolver` landing a scan in `repo_id` ("unlinked" =
    the scans it resolves to no connected repo). None when repo_id names no repo of the project."""
    ids = [str(r.id) for r in repos]
    legacy = [
        {"project_repo_id": None, "repo_url": project_repo_service.repo_url_regex(r.clone_url)}
        for r in repos
        if r.clone_url
    ]
    if repo_id == "unlinked":
        return {"$nor": [{"project_repo_id": {"$in": ids}}, *legacy]}
    repo = next((r for r in repos if str(r.id) == repo_id), None)
    if repo is None:
        return None
    ors: list[dict] = [{"project_repo_id": repo_id}]
    if repo.clone_url:
        ors.append({"project_repo_id": None, "repo_url": project_repo_service.repo_url_regex(repo.clone_url)})
    return {"$or": ors}


async def get_project_scan_history(
    project_id: str,
    *,
    repo_id: str | None = None,
    since: datetime | None = None,
    until: datetime | None = None,
    status: str | None = None,
    scan_type: str | None = None,
    page: int = 1,
    page_size: int = 25,
) -> ProjectScanHistoryResponse:
    """Server-filtered, paginated scan history, newest first, with no cap on how far back it reaches
    (unlike get_project_scan_activity, which keeps only the newest scans per repo). `since` is
    inclusive, `until` exclusive, both on created_at."""
    repos = await project_repo_service.list_repos(project_id)
    criteria: list = [{"project_id": project_id}]
    if repo_id:
        repo_criteria = _repo_scan_criteria(repos, repo_id)
        if repo_criteria is None:
            return ProjectScanHistoryResponse(items=[], total=0, page=page, page_size=page_size)
        criteria.append(repo_criteria)
    if since or until:
        window: dict = {}
        if since:
            window["$gte"] = since
        if until:
            window["$lt"] = until
        criteria.append({"created_at": window})
    if status:
        criteria.append({"status": status})
    if scan_type:
        criteria.append({"scan_type": scan_type})
    query = Scan.find({"$and": criteria})
    total = await query.count()
    scans = await query.sort(-Scan.created_at).skip((page - 1) * page_size).limit(page_size).to_list()

    counts_by_scan = await get_severity_by_scan_ids([str(s.id) for s in scans])
    names = await _resolve_scanner_names(scans)
    resolve = repo_key_resolver(repos)
    by_id = {str(r.id): r for r in repos}

    items = []
    for scan in scans:
        counts = counts_by_scan.get(str(scan.id), SeverityCounts())
        key = resolve(scan)
        repo = by_id.get(key)
        items.append(
            ProjectScanHistoryItem(
                scan_id=str(scan.id),
                status=scan.status,
                created_at=scan.created_at,
                completed_at=scan.completed_at,
                total_findings=sum(counts.model_dump().values()),
                findings_by_severity=counts,
                scan_type=scan.scan_type,
                scanned_by=_scanned_by(scan, names),
                triggered_by=scan.triggered_by,
                branch=scan.branch,
                git_commit=scan.git_commit,
                ci_provider=scan.ci_provider,
                ci_build_number=scan.ci_build_number,
                ci_build_url=scan.ci_build_url,
                repo_id=key if repo else None,
                repo_label=(repo.label or repo.repo_full_name) if repo else "Unlinked scans",
                repo_url=scan.repo_url,
            )
        )
    return ProjectScanHistoryResponse(items=items, total=total, page=page, page_size=page_size)


async def get_owasp_summary(project_id: str, project_repo_id: str | None = None) -> dict[str, int]:
    match: dict = {"project_id": project_id, **NOT_SUPPRESSED}
    if project_repo_id:
        match["project_repo_id"] = project_repo_id
    groups = await _aggregate(
        Finding,
        [
            {"$match": match},
            {"$unwind": "$owasp"},
            {"$group": {"_id": "$owasp", "count": {"$sum": 1}}},
        ],
    )
    by_owasp = dict.fromkeys(OWASP_CODES_ORDERED, 0)
    for g in groups:
        code = g["_id"]
        if code in by_owasp:
            by_owasp[code] = g["count"]
    return by_owasp
