import asyncio
from pathlib import Path

from tests.test_auth_flow import register_and_login

_FIXTURE = Path(__file__).parent / "fixtures" / "go_report_sample.json"
_EMPTY_REPORT = b'{"ScanID": "empty-1", "ScannerVersion": "v0.22.0", "Findings": [], "Stats": {}, "Diagnostics": []}'


def _headers(tokens):
    return {"Authorization": f"Bearer {tokens['access_token']}"}


def _create_project(client, headers, name="Demo"):
    r = client.post("/api/v1/projects", json={"name": name}, headers=headers)
    assert r.status_code == 201
    return r.json()


def _create_scan(client, owner_headers, project_id, report_bytes=None):
    """Create a local scan via the api-key scanner endpoint, optionally uploading a report."""
    raw_token = client.post(
        "/api/v1/apikeys",
        json={"project_id": project_id, "label": "scanner", "expires_in_days": 30},
        headers=owner_headers,
    ).json()["raw_token"]
    sh = {"Authorization": f"Bearer {raw_token}"}
    scan_id = client.post(
        "/api/v1/scans", json={"project_id": project_id, "scanner_version": "v0.22.0"}, headers=sh
    ).json()["scan_id"]
    if report_bytes is not None:
        client.post(
            f"/api/v1/scans/{scan_id}/upload/json",
            content=report_bytes,
            headers={**sh, "Content-Type": "application/json"},
        )
    return scan_id


def test_scan_report_pdf_returns_pdf_for_completed_scan(client):
    owner = register_and_login(client, email="pdfowner1@zerostrike.dev")
    project = _create_project(client, _headers(owner), name="Demo Project")
    scan_id = _create_scan(client, _headers(owner), project["id"], report_bytes=_FIXTURE.read_bytes())

    r = client.get(f"/api/v1/scans/{scan_id}/report/pdf", headers=_headers(owner))
    assert r.status_code == 200
    assert r.headers["content-type"] == "application/pdf"
    assert len(r.content) > 1000
    # "{project}-{repo}-{date}.pdf" — see pdf_report_service.build_report_filename.
    disposition = r.headers["content-disposition"]
    assert disposition.startswith('attachment; filename="demo-project-')
    assert disposition.endswith('.pdf"')


def test_scan_report_pdf_handles_zero_findings(client):
    owner = register_and_login(client, email="pdfowner2@zerostrike.dev")
    project = _create_project(client, _headers(owner))
    scan_id = _create_scan(client, _headers(owner), project["id"], report_bytes=_EMPTY_REPORT)

    r = client.get(f"/api/v1/scans/{scan_id}/report/pdf", headers=_headers(owner))
    assert r.status_code == 200
    assert r.headers["content-type"] == "application/pdf"


def test_scan_report_pdf_404_when_no_report_yet(client):
    owner = register_and_login(client, email="pdfowner3@zerostrike.dev")
    project = _create_project(client, _headers(owner))
    scan_id = _create_scan(client, _headers(owner), project["id"])

    r = client.get(f"/api/v1/scans/{scan_id}/report/pdf", headers=_headers(owner))
    assert r.status_code == 404


def test_scan_report_pdf_forbidden_for_non_member(client):
    owner = register_and_login(client, email="pdfowner4@zerostrike.dev")
    outsider = register_and_login(client, email="pdfoutsider4@zerostrike.dev")
    project = _create_project(client, _headers(owner))
    scan_id = _create_scan(client, _headers(owner), project["id"], report_bytes=_FIXTURE.read_bytes())

    r = client.get(f"/api/v1/scans/{scan_id}/report/pdf", headers=_headers(outsider))
    assert r.status_code == 403


def test_render_scan_report_html_standard_is_unaffected_by_the_new_param(client):
    async def run():
        from app.models.finding import Finding
        from app.models.report import Report
        from app.models.scan import Scan
        from app.services import pdf_report_service

        owner_tokens = register_and_login(client, email="pdfowner5@zerostrike.dev")
        project = _create_project(client, _headers(owner_tokens))
        scan_id = _create_scan(
            client, _headers(owner_tokens), project["id"], report_bytes=_FIXTURE.read_bytes()
        )
        scan = await Scan.get(scan_id)
        report = await Report.find_one(Report.scan_id == scan_id)
        findings = await Finding.find(Finding.scan_id == scan_id).to_list()

        html = pdf_report_service.render_scan_report_html(scan, report, findings, "standard")
        assert "thinkShield Scan Report" in html

    asyncio.run(run())


def test_render_scan_report_html_executive_includes_overall_risk_and_canonical_owasp_titles(client):
    async def run():
        from app.models.finding import Finding
        from app.models.report import Report
        from app.models.scan import Scan
        from app.services import pdf_report_service

        owner_tokens = register_and_login(client, email="pdfowner6@zerostrike.dev")
        project = _create_project(client, _headers(owner_tokens))
        scan_id = _create_scan(
            client, _headers(owner_tokens), project["id"], report_bytes=_FIXTURE.read_bytes()
        )
        scan = await Scan.get(scan_id)
        report = await Report.find_one(Report.scan_id == scan_id)
        findings = await Finding.find(Finding.scan_id == scan_id).to_list()

        html = pdf_report_service.render_scan_report_html(
            scan, report, findings, "executive", project_name="Demo"
        )
        assert "Overall Risk: CRITICAL" in html
        assert "Broken Access Control" in html
        assert "10.0/10" in html

    asyncio.run(run())


def test_scan_report_pdf_uses_executive_template_when_project_overrides(client):
    owner = register_and_login(client, email="pdfowner7@zerostrike.dev")
    project = _create_project(client, _headers(owner))
    client.patch(
        f"/api/v1/projects/{project['id']}", json={"report_template": "executive"}, headers=_headers(owner)
    )
    scan_id = _create_scan(client, _headers(owner), project["id"], report_bytes=_FIXTURE.read_bytes())

    r = client.get(f"/api/v1/scans/{scan_id}/report/pdf", headers=_headers(owner))
    assert r.status_code == 200
    assert r.headers["content-type"] == "application/pdf"


def test_executive_template_remediation_plan_handles_findings_with_no_priority_score():
    # Findings ingested before priority_score/priority_tier existed have both fields as
    # None (see Finding model) — the remediation-plan section must not crash when
    # ranking a mix of scored and unscored findings.
    from datetime import datetime, timezone

    from app.models.finding import Finding, LocationEmbedded
    from app.models.report import Report, ScanStatsEmbedded
    from app.models.scan import Scan
    from app.services import pdf_report_service

    now = datetime.now(timezone.utc)
    scan = Scan(project_id="p1", scan_type="cloud", created_at=now, updated_at=now)
    report = Report(
        scan_id="s1",
        project_id="p1",
        stats=ScanStatsEmbedded(by_severity={"high": 1, "medium": 1}, by_kind={"sast": 2}),
        json_uploaded_at=now,
    )
    findings = [
        Finding(
            scan_id="s1",
            project_id="p1",
            rule_id="LEGACY-1",
            severity="high",
            message="Pre-existing finding from before priority scoring shipped",
            location=LocationEmbedded(file="a.py"),
            priority_score=None,
            priority_tier=None,
        ),
        Finding(
            scan_id="s1",
            project_id="p1",
            rule_id="NEW-1",
            severity="medium",
            message="Freshly ingested finding",
            location=LocationEmbedded(file="b.py"),
            priority_score=6.0,
            priority_tier="high",
        ),
    ]

    html = pdf_report_service.render_scan_report_html(scan, report, findings, "executive")
    assert "LEGACY-1" in html
    assert "NEW-1" in html


def test_executive_template_names_the_vulnerable_package_and_its_fix_version():
    # The advisory title alone ("Pillow: Heap buffer overflow ...") never said which version is
    # installed or what to upgrade to.
    from datetime import datetime, timezone

    from app.models.finding import DependencyEmbedded, Finding, LocationEmbedded
    from app.models.report import Report, ScanStatsEmbedded
    from app.models.scan import Scan
    from app.services import pdf_report_service

    now = datetime.now(timezone.utc)
    scan = Scan(project_id="p1", scan_type="cloud", created_at=now, updated_at=now)
    report = Report(
        scan_id="s1",
        project_id="p1",
        stats=ScanStatsEmbedded(by_severity={"critical": 1}, by_kind={"sca": 1}),
        json_uploaded_at=now,
    )
    finding = Finding(
        scan_id="s1",
        project_id="p1",
        rule_id="SCA-VULN",
        rule_name="Vulnerable Dependency",
        severity="critical",
        kind="sca",
        message="Pillow: Heap buffer overflow in ImagingJpegDecode",
        location=LocationEmbedded(file="requirements.txt"),
        dependency=DependencyEmbedded(
            ecosystem="PyPI",
            package="pillow",
            installed_version="9.0.0",
            fixed_version="10.0.1",
            advisory_ids=["GHSA-0000-0000-0000"],
            direct=True,
        ),
    )

    html = pdf_report_service.render_scan_report_html(scan, report, [finding], "executive")
    # Both the finding card and the Dependency Risks table name the package and both versions.
    assert html.count("<b>pillow</b> (PyPI)") == 2
    assert html.count(">9.0.0<") == 2
    assert html.count('<b class="fix">10.0.1</b>') == 2
    assert html.count("GHSA-0000-0000-0000") == 2

    # The standard layout drew "9.0.0 → fix in" with an arrow Helvetica can't render (blank box +
    # an xhtml2pdf warning per finding in prod logs).
    standard = pdf_report_service.render_scan_report_html(scan, report, [finding], "standard")
    assert "fix in 10.0.1" in standard
    assert "→" not in standard and "&rarr;" not in standard


def test_build_report_filename_uses_project_repo_and_scan_date():
    from datetime import datetime, timezone

    from app.models.report import Report, ScanStatsEmbedded
    from app.models.scan import Scan
    from app.services.pdf_report_service import build_report_filename

    now = datetime.now(timezone.utc)
    scan = Scan(
        project_id="p1",
        scan_type="cloud",
        repo_url="https://github.com/acme/Some-Repo.git",
        started_at=datetime(2026, 3, 5, tzinfo=timezone.utc),
        created_at=now,
        updated_at=now,
    )
    report = Report(scan_id="s1", project_id="p1", stats=ScanStatsEmbedded(), json_uploaded_at=now)

    assert build_report_filename(scan, report, "Acme Corp") == "acme-corp-some-repo-2026-03-05.pdf"


def test_build_report_filename_falls_back_to_root_path_for_local_scans():
    from datetime import datetime, timezone

    from app.models.report import Report, ScanStatsEmbedded
    from app.models.scan import Scan
    from app.services.pdf_report_service import build_report_filename

    now = datetime.now(timezone.utc)
    scan = Scan(project_id="p1", scan_type="cicd", started_at=now, created_at=now, updated_at=now)
    report = Report(
        scan_id="s1", project_id="p1", root_path="/home/dev/my_app", stats=ScanStatsEmbedded(), json_uploaded_at=now
    )

    filename = build_report_filename(scan, report, "Demo")
    assert filename.startswith("demo-my-app-")
    assert filename.endswith(".pdf")


import pytest  # noqa: E402


@pytest.mark.parametrize("template", ["standard", "executive"])
@pytest.mark.parametrize(
    "snippet",
    [
        pytest.param("\n".join(f"line {i}" for i in range(400)), id="tall-400-lines"),
        pytest.param("x" * 5000, id="one-5000-char-line"),
        pytest.param("\n".join("y" * 120 for _ in range(60)), id="60-lines-x-120-cols"),
        pytest.param("﻿" + "label = '\U0001F4D6 ▶ → ✓ ⚠ ₱' # <b>&", id="unicode-symbols"),
    ],
)
def test_pdf_renders_oversized_or_unencodable_snippets(template, snippet):
    # Regression: a code block that wraps and must split across pages made xhtml2pdf raise
    # "TypeError: sequence item 0: expected str instance, list found" (reportlab's layout error
    # masked by xhtml2pdf's buggy getPlainText) — a 500 on the PDF download. Snippets are capped.
    from datetime import datetime, timezone

    from app.models.finding import EvidenceEmbedded, Finding, LocationEmbedded
    from app.models.report import Report, ScanStatsEmbedded
    from app.models.scan import Scan
    from app.services import pdf_report_service

    now = datetime.now(timezone.utc)
    scan = Scan(project_id="p1", scan_type="cicd", created_at=now, updated_at=now)
    report = Report(scan_id="s1", project_id="p1", stats=ScanStatsEmbedded(by_severity={"high": 1}), json_uploaded_at=now)
    findings = [
        Finding(scan_id="s1", project_id="p1", rule_id=f"R-{i}", severity="high", message="m",
                location=LocationEmbedded(file="a.py"), evidence=[EvidenceEmbedded(snippet=snippet)])
        for i in range(8)
    ]

    html = pdf_report_service.render_scan_report_html(scan, report, findings, template)
    assert "\U0001F4D6" not in html and "﻿" not in html
    assert pdf_report_service._html_to_pdf_sync(html).startswith(b"%PDF")


def test_snippet_filter_caps_lines_and_columns():
    from app.services.pdf_report_service import _SNIPPET_MAX_COLS, _SNIPPET_MAX_LINES, _snippet

    out = _snippet("\n".join("z" * 500 for _ in range(_SNIPPET_MAX_LINES + 5))).splitlines()
    assert len(out) == _SNIPPET_MAX_LINES + 1
    assert all(len(ln) <= _SNIPPET_MAX_COLS for ln in out[:-1])
    assert out[-1].startswith("... (5 more lines")


def test_long_paths_wrap_via_css_not_zero_width_spaces():
    # xhtml2pdf's built-in Helvetica has no U+200B glyph — it rendered as a black box in
    # every path/URL — and doesn't break on it either. Long tokens must wrap via the
    # `.wrap` class (-pdf-word-wrap: CJK) instead.
    from datetime import datetime, timezone

    from app.models.finding import Finding, LocationEmbedded
    from app.models.report import Report, ScanStatsEmbedded
    from app.models.scan import Scan
    from app.services import pdf_report_service

    now = datetime.now(timezone.utc)
    long_path = "/tmp/zs-clones/zs-clone-abc/Some.Very.Long/Namespace/Path/To/AVeryLongFileName.cs"
    scan = Scan(project_id="p1", scan_type="cloud", created_at=now, updated_at=now, repo_url="https://example.com/org/repo.git")
    report = Report(scan_id="s1", project_id="p1", stats=ScanStatsEmbedded(by_severity={"high": 1}), json_uploaded_at=now)
    findings = [
        Finding(scan_id="s1", project_id="p1", rule_id="R-1", severity="high", message="m",
                location=LocationEmbedded(file=long_path))
    ]
    for template in ("standard", "executive"):
        html = pdf_report_service.render_scan_report_html(scan, report, findings, template)
        assert "​" not in html
        assert long_path in html
        assert "-pdf-word-wrap: CJK" in html


@pytest.mark.parametrize(
    "source, expected",
    [
        ("https://dev.azure.com/thinkbridge-dev/thinkbridge-DevOps/_git/Visitor%20management",
         ("Visitor management", "thinkbridge-dev / thinkbridge-DevOps")),
        ("https://github.com/octocat/hello-world.git", ("hello-world", "octocat")),
        ("https://github.com/octocat/hello-world/", ("hello-world", "octocat")),
        ("https://gitlab.com/group/sub/proj", ("proj", "group / sub")),
        ("https://user:tok@github.com/o/r.git?x=1#frag", ("r", "o")),
        ("git@github.com:org/repo.git", ("repo", "org")),
        ("/home/dev/my_app", ("my_app", "home / dev")),
        ("C:\work\my-app", ("my-app", "C: / work")),
        ("", ("-", None)),
        (None, ("-", None)),
    ],
)
def test_repo_identity_names_a_repo_instead_of_echoing_its_url(source, expected):
    from app.services.pdf_report_service import repo_identity

    assert repo_identity(source) == expected


@pytest.mark.parametrize("template", ["standard", "executive"])
def test_report_names_the_repo_and_shows_the_label_only_when_one_was_set(template):
    from datetime import datetime, timezone

    from app.models.report import Report, ScanStatsEmbedded
    from app.models.scan import Scan
    from app.services import pdf_report_service

    now = datetime.now(timezone.utc)
    url = "https://dev.azure.com/acme/Platform/_git/Visitor%20management"
    report = Report(scan_id="s1", project_id="p1", stats=ScanStatsEmbedded(), json_uploaded_at=now)

    def render(label):
        scan = Scan(project_id="p1", scan_type="cicd", created_at=now, updated_at=now, repo_url=url, scan_label=label)
        return pdf_report_service.render_scan_report_html(scan, report, [], template, "Proj")

    labelled, plain = render("nightly build"), render(None)
    assert "Visitor management" in labelled and "acme / Platform" in labelled
    assert "dev.azure.com" not in labelled and "%20" not in labelled  # no URL-form repo any more
    assert "nightly build" in labelled
    assert "nightly" not in plain and "Untitled scan" not in plain
    assert pdf_report_service._html_to_pdf_sync(labelled).startswith(b"%PDF")


def test_report_filename_decodes_an_azure_devops_repo_name_instead_of_leaking_percent_20():
    from datetime import datetime, timezone

    from app.models.report import Report, ScanStatsEmbedded
    from app.models.scan import Scan
    from app.services.pdf_report_service import build_report_filename

    now = datetime.now(timezone.utc)
    scan = Scan(
        project_id="p1",
        scan_type="cicd",
        repo_url="https://dev.azure.com/acme/Platform/_git/Visitor%20management",
        started_at=datetime(2026, 10, 21, tzinfo=timezone.utc),
        created_at=now,
        updated_at=now,
    )
    report = Report(scan_id="s1", project_id="p1", stats=ScanStatsEmbedded(), json_uploaded_at=now)
    assert build_report_filename(scan, report, "Visitor Thinkbridge") == "visitor-thinkbridge-visitor-management-2026-10-21.pdf"


@pytest.mark.parametrize("template", ["standard", "executive"])
def test_scan_report_prints_each_findings_fingerprint(template):
    """The fingerprint is what a reader pastes into the Vulnerabilities search to triage the finding."""
    from datetime import datetime, timezone

    from app.models.finding import Finding, LocationEmbedded
    from app.models.report import Report, ScanStatsEmbedded
    from app.models.scan import Scan
    from app.services import pdf_report_service

    now = datetime.now(timezone.utc)
    scan = Scan(project_id="p1", scan_type="cloud", created_at=now, updated_at=now)
    report = Report(
        scan_id="s1", project_id="p1", stats=ScanStatsEmbedded(by_severity={"high": 1}), json_uploaded_at=now
    )
    finding = Finding(
        scan_id="s1", project_id="p1", rule_id="R1", severity="high", kind="sast", message="m",
        location=LocationEmbedded(file="a.py", start_line=3), fingerprint="fp0123456789abcdef",
    )
    html = pdf_report_service.render_scan_report_html(scan, report, [finding], template)
    assert "Fingerprint: fp0123456789abcdef" in html
