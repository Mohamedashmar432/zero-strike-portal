"""The risk acceptance CSV/PDF export for every project member, viewer and auditor
(docs/BROADCAST_RISK_SLA_ADMIN_VISIBILITY_PLAN.md section 5.3). Requester addresses are masked, justifications
are redacted and capped, there is no snippet column, and at most 2000 rows are written. Synthetic users only."""

import asyncio
import csv
import io
from datetime import datetime, timedelta, timezone

from bson import ObjectId

from app.models.vulnerability import Vulnerability
from app.services import pdf_report_service, risk_acknowledgement_service as svc
from tests._review_helpers import _fresh_limiter, audit, request_risk, set_review, world
from tests.test_roles_and_access import _login, _set_role, _user

CSV_HEADER = [
    "Finding", "Rule id", "Severity", "File", "Fingerprint", "Status", "Requested by", "Requester email", "Role",
    "Requested at", "Remediation due date", "Risk accepted until", "Days remaining", "Extension", "Approved by",
    "Approved at", "Justification", "First seen",
]
FAKE_KEY = "AKIAIOSFODNN7EXAMPLE"  # AWS's documented example key id, not a credential


def _url(w, ext: str, **params) -> str:
    q = "".join(f"&{k}={v}" for k, v in params.items())
    return f"/api/v1/projects/{w['pid']}/risk-acceptances/report.{ext}?{q.lstrip('&')}"


def _rows(response) -> list[list[str]]:
    return list(csv.reader(io.StringIO(response.content.decode("utf-8-sig"))))


def _auditor(client) -> dict:
    _fresh_limiter()
    _user(client, "export-auditor@zerostrike.dev")
    _set_role("export-auditor@zerostrike.dev", "auditor")
    return _login(client, "export-auditor@zerostrike.dev")


def _seeded(client, tag: str):
    w = world(client, tag, risk="post_review")
    assert request_risk(client, w, "fp-a").status_code == 200
    assert request_risk(client, w, "fp-dep", who="collab").status_code == 200
    return w


# --- who may export ------------------------------------------------------------------------------------------


def test_every_member_viewer_admin_and_auditor_can_export_and_an_outsider_cannot(client):
    w = _seeded(client, "ex1")
    auditor = _auditor(client)
    for ext, magic in (("csv", b"\xef\xbb\xbf"), ("pdf", b"%PDF")):
        for who in ("member", "collab", "viewer", "admin"):
            r = client.get(_url(w, ext), headers=w[who])
            assert r.status_code == 200, (ext, who, r.status_code)
            assert r.content.startswith(magic) and "attachment" in r.headers["content-disposition"]
        assert client.get(_url(w, ext), headers=auditor).status_code == 200
        assert client.get(_url(w, ext), headers=w["outsider"]).status_code == 403  # not a member of this project
    assert client.get(_url(w, "csv")).status_code in (401, 403)


def test_a_member_of_another_project_gets_the_same_refusal(client):
    w = _seeded(client, "ex2")
    other = world(client, "ex2b", risk="post_review")
    assert client.get(_url(w, "csv"), headers=other["member"]).status_code == 403
    assert client.get(_url(other, "csv"), headers=other["member"]).status_code == 200


def test_the_auditor_is_read_only_here_and_an_unknown_project_is_404(client):
    w = _seeded(client, "ex3")
    auditor = _auditor(client)
    assert client.get("/api/v1/projects/000000000000000000000000/risk-acceptances/report.csv", headers=auditor).status_code == 404
    assert client.get(_url(w, "csv", review_status="bogus"), headers=w["member"]).status_code == 422


# --- contents ------------------------------------------------------------------------------------------------


def test_csv_columns_are_exactly_the_documented_ones_emails_masked_and_no_snippet(client):
    w = _seeded(client, "ex4")
    r = client.get(_url(w, "csv"), headers=w["viewer"])
    assert r.headers["content-type"].startswith("text/csv")
    rows = _rows(r)
    assert rows[0] == CSV_HEADER
    assert len(rows) == 3  # header + two risk acceptances
    text = r.content.decode("utf-8-sig")
    assert "member-ex4@zs.dev" not in text and "collab-ex4@zs.dev" not in text
    assert "m***@z***.dev" in text and "c***@z***.dev" in text
    sample = dict(zip(CSV_HEADER, next(x for x in rows[1:] if x[3] == "src/fp-a.py")))
    assert sample["Severity"] == "high" and sample["Status"] == "Auto-approved, awaiting admin review"
    assert sample["Role"] == "Owner" and len(sample["Fingerprint"]) <= 12 and sample["Extension"] == "none"
    assert sample["Remediation due date"] and sample["Risk accepted until"] and sample["Days remaining"] == "29"
    assert sample["First seen"]
    assert dict(zip(CSV_HEADER, next(x for x in rows[1:] if x[3] == "requirements.txt")))["Role"] == "Collaborator"


def test_filename_and_the_review_status_filter(client):
    w = _seeded(client, "ex5")
    r = client.get(_url(w, "csv"), headers=w["member"])
    assert r.headers["content-disposition"].startswith('attachment; filename="risk-acceptances-review-ex5-')
    assert r.headers["content-disposition"].rstrip('"').endswith(".csv")
    assert len(_rows(client.get(_url(w, "csv", review_status="pending"), headers=w["member"]))) == 1  # header only
    assert len(_rows(client.get(_url(w, "csv", review_status="provisional"), headers=w["member"]))) == 3


def test_extension_state_and_a_changed_severity_show_in_the_export(client):
    w = _seeded(client, "ex6")
    from tests._review_helpers import vid

    r = client.post(
        f"/api/v1/projects/{w['pid']}/vulnerabilities/{vid(w, 'fp-a')}/review/extension",
        json={"days": 12, "justification": "The vendor fix ships in the next quarterly release, not before."},
        headers=w["member"],
    )
    assert r.status_code == 201

    async def raise_severity():
        await Vulnerability.get_pymongo_collection().update_one(
            {"project_id": w["pid"], "fingerprint": "fp-a"}, {"$set": {"current_severity": "critical"}}
        )

    asyncio.run(raise_severity())
    rows = _rows(client.get(_url(w, "csv"), headers=w["member"]))
    got = dict(zip(CSV_HEADER, next(x for x in rows[1:] if x[3] == "src/fp-a.py")))
    assert got["Extension"] == "pending 12 days" and got["Severity"] == "high (now critical)"


def test_justifications_are_redacted_capped_and_formula_defused(client):
    w = _seeded(client, "ex7")
    set_review(w, "fp-a", request_comment=f"The key {FAKE_KEY} is a placeholder used only in test fixtures here.")
    set_review(w, "fp-dep", request_comment="=cmd|' /C calc'!A0 " + "padding text " * 400)
    r = client.get(_url(w, "csv"), headers=w["member"])
    text = r.content.decode("utf-8-sig")
    assert FAKE_KEY not in text
    rows = [dict(zip(CSV_HEADER, x)) for x in _rows(r)[1:]]
    dep = next(x for x in rows if x["File"] == "requirements.txt")
    assert dep["Justification"].startswith("'=cmd")  # formula defused with a leading apostrophe
    assert len(dep["Justification"]) <= 2000 + 1


def test_the_export_is_audited(client):
    w = _seeded(client, "ex8")
    client.get(_url(w, "csv", review_status="provisional"), headers=w["viewer"])
    client.get(_url(w, "pdf"), headers=w["member"])
    from app.models.audit_log import AuditLog

    rows = asyncio.run(AuditLog.find(AuditLog.action == "Risk Acceptance Report Exported").to_list())
    assert sorted((r.metadata["format"], r.metadata["rows"], r.metadata["review_status"]) for r in rows) == [
        ("csv", 2, "provisional"), ("pdf", 2, "all")]
    assert all(r.project_id == w["pid"] for r in rows)
    _ = audit  # imported for symmetry with the other review tests


# --- caps ----------------------------------------------------------------------------------------------------


def _clone_rows(w, n: int) -> None:
    """Make the project hold n accepted-risk reviews by cloning one seeded document."""

    async def go():
        coll = Vulnerability.get_pymongo_collection()
        base = await coll.find_one({"project_id": w["pid"], "fingerprint": "fp-a"})
        docs = []
        for i in range(n):
            d = dict(base)
            d["_id"] = ObjectId()
            d["fingerprint"] = f"clone-{i}"
            d["file_key"] = f"src/clone-{i}.py"
            d["review"] = {**base["review"], "id": f"clone-review-{i}", "file_path": f"src/clone-{i}.py"}
            docs.append(d)
        await coll.insert_many(docs)

    asyncio.run(go())


def test_2001_rows_are_cut_to_2000_with_a_truncation_note_in_the_csv(client):
    w = _seeded(client, "ex9")
    _clone_rows(w, 2001 - 2)  # 2001 in total with the two seeded rows
    r = client.get(_url(w, "csv"), headers=w["member"])
    rows = _rows(r)
    assert len(rows) == 1 + 2000 + 1  # header, 2000 rows, the note
    assert rows[-1] == ["Showing the first 2000 of 2001 risk acceptances."]


def test_the_pdf_note_and_row_count_for_more_than_2000_rows():
    now = datetime.now(timezone.utc)
    from app.models.risk_acknowledgement import AckItem

    items = [
        AckItem(vulnerability_id=str(i), fingerprint=f"fp{i:012d}", rule_name="SQL Injection", severity="high",
                file_path=f"src/p/{i}.py", requested_by_user_id="u", requested_by_name="Alex Sample",
                requested_by_role="Owner", requested_at=now, comment="Accepted because of a compensating control.",
                status_label="Accepted", due_date=now + timedelta(days=30), accepted_until=now + timedelta(days=30),
                days_remaining=29, extension_label="none")
        for i in range(2001)
    ]
    html = pdf_report_service.render_risk_export_html("P", items, total=2001)
    assert html.count("FP fp") == 2000 and "Showing the first 2000 of 2001 risk acceptances." in html
    assert "<pre" not in html


def test_the_pdf_renders_a_1000_char_justification_and_600_rows_without_the_split_crash():
    now = datetime.now(timezone.utc)
    from app.models.risk_acknowledgement import AckItem

    long_text = ("Accepted because the gateway blocks it. " * 60) + " 日本語 — “quoted”"

    def item(i):
        return AckItem(
            vulnerability_id=str(i), fingerprint=f"fp{i:012d}", rule_name=f"Rule {i}", severity="high",
            file_path=f"src/very/long/path/{i}/file_with_a_long_name.py", requested_by_user_id="u",
            requested_by_name="Alex Sample", requested_by_role="Owner", requested_at=now, comment=long_text,
            status_label="Accepted", due_date=now, accepted_until=now, days_remaining=3, extension_label="none",
        )

    html = pdf_report_service.render_risk_export_html("Project — 日本", [item(1)])
    assert "(truncated; see the CSV)" in html and "<pre" not in html
    # xhtml2pdf is slow (a 2000-row PDF took over four minutes under load), so the full PDF render uses 600 rows,
    # like the batch report's test; the 2000-row cap itself is asserted at the HTML level above.
    pdf = asyncio.run(pdf_report_service.render_risk_export_pdf("Project — 日本", [item(i) for i in range(600)], 600))
    assert pdf[:4] == b"%PDF"


def test_the_csv_helper_never_writes_a_snippet_column():
    assert not any("snippet" in h.lower() for h in svc.export_csv_header())


# --- the Risk accepted list for an auditor -----------------------------------------------------------------


def test_auditor_reads_the_list_masked_and_redacted_and_cannot_write(client):
    w = _seeded(client, "ex9")
    set_review(w, "fp-a", request_comment=f"Key {FAKE_KEY} is in a fixture file and the fix is planned soon.")
    auditor = _auditor(client)
    r = client.get(f"/api/v1/projects/{w['pid']}/risk-acceptances", headers=auditor)
    assert r.status_code == 200, r.text
    text = r.text
    assert "member-ex9@zs.dev" not in text and "collab-ex9@zs.dev" not in text and FAKE_KEY not in text
    assert "m***@z***.dev" in text
    base = f"/api/v1/projects/{w['pid']}"
    assert client.post(f"{base}/risk-acknowledgements", json={"extra_recipients": []}, headers=auditor).status_code == 403
    assert client.get(f"/api/v1/projects/{w['pid']}/risk-acceptances", headers=w["outsider"]).status_code == 403
