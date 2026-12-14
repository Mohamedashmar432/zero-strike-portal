"""Shared setup for the review state-machine, ETA and thread tests (docs/RISK_ETA_REVIEW_THREAD_NOTIFICATIONS_PLAN.md).

Synthetic users only (`@zs.dev`); nothing here is real data.
"""

import asyncio

from app.models.audit_log import AuditLog
from app.models.vulnerability import Vulnerability
from app.services import workspace_settings_service
from tests.test_auth_flow import register_and_login
from tests.test_scanner_endpoints import _raw_key, _scanner
from tests.test_users import _promote_to_admin
from tests.test_vulnerabilities_api import (
    VULN_URL,
    _create_project,
    _headers,
    _invite,
    _seed_and_reconcile,
    _vuln_id,
)

REVIEWS = "/api/v1/admin/finding-reviews"
RISK_COMMENT = "The vulnerable code path is not reachable from any of our entry points."
FPS = ("fp-a", "fp-b", "fp-c", "fp-d", "fp-e")


def set_modes(fp: str = "post_review", risk: str = "pre_approval", cap: int | None = None) -> None:
    changes = {"false_positive_review_mode": fp, "risk_acceptance_review_mode": risk}
    if cap is not None:
        changes["risk_acceptance_max_days"] = cap
    asyncio.run(workspace_settings_service.update_workspace_settings(**changes))


def world(client, tag: str, fp: str = "post_review", risk: str = "pre_approval", cap: int | None = None):
    """A project owned by a member, one portal admin, a collaborator and a viewer, with five SAST findings
    (fp-a..fp-e) and two dependency findings (fp-dep, fp-dep2). Returns a dict of auth headers and ids."""
    set_modes(fp, risk, cap)
    _fresh_limiter()
    member = register_and_login(client, email=f"member-{tag}@zs.dev")
    project = _create_project(client, _headers(member), name=f"Review {tag}")
    pid = project["id"]
    register_and_login(client, email=f"admin-{tag}@zs.dev")
    _promote_to_admin(f"admin-{tag}@zs.dev")
    admin = client.post("/api/v1/auth/login", json={"email": f"admin-{tag}@zs.dev", "password": "hunter2pass"}).json()
    _fresh_limiter()
    register_and_login(client, email=f"collab-{tag}@zs.dev")
    register_and_login(client, email=f"viewer-{tag}@zs.dev")
    outsider = register_and_login(client, email=f"outsider-{tag}@zs.dev")
    _invite(client, _headers(member), pid, f"collab-{tag}@zs.dev", role="collaborator")
    _invite(client, _headers(member), pid, f"viewer-{tag}@zs.dev", role="viewer")
    specs = [
        {"fingerprint": fp_, "severity": "high", "file": f"src/{fp_}.py", "rule_id": "rule-a", "rule_name": "SQL Injection"}
        for fp_ in FPS
    ] + [
        {"fingerprint": n, "severity": "high", "kind": "sca", "file": "requirements.txt",
         "rule_id": "ZS-SCA-001", "rule_name": "Vulnerable Dependency"}
        for n in ("fp-dep", "fp-dep2")
    ]
    _seed_and_reconcile(pid, specs)
    return {
        "member": _headers(member),
        "admin": _headers(admin),
        "collab": _headers(_login(client, f"collab-{tag}@zs.dev")),
        "viewer": _headers(_login(client, f"viewer-{tag}@zs.dev")),
        "outsider": _headers(outsider),
        "pid": pid,
        "tag": tag,
    }


def _login(client, email: str) -> dict:
    return client.post("/api/v1/auth/login", json={"email": email, "password": "hunter2pass"}).json()


def _fresh_limiter() -> None:
    """A world registers five users from one IP, which is the register rate limit; reset it between batches."""
    import app.core.rate_limit as rl

    rl.limiter = rl.RateLimiter()


def add_admin(client, tag: str) -> dict:
    _fresh_limiter()
    register_and_login(client, email=f"admin2-{tag}@zs.dev")
    _promote_to_admin(f"admin2-{tag}@zs.dev")
    return _headers(_login(client, f"admin2-{tag}@zs.dev"))


def vid(w, fp: str) -> str:
    return _vuln_id(w["pid"], fp)


def status_url(w, fp: str) -> str:
    return f"{VULN_URL.format(project_id=w['pid'])}/{vid(w, fp)}/status"


def request_fp(client, w, fp: str, who: str = "member", comment: str = "query is a constant"):
    return client.patch(
        status_url(w, fp),
        json={"status": "resolved", "resolution_reason": "false_positive", "resolution_comment": comment},
        headers=w[who],
    )


def request_risk(client, w, fp: str, who: str = "member", **extra):
    """Request an accepted risk. The due date is set by the finding's severity (the seeded findings are `high`,
    so 30 days); `extra` carries `extension_days` / `extension_justification` when a test asks for more time."""
    body = {"status": "accepted_risk", "resolution_comment": RISK_COMMENT, **extra}
    return client.patch(status_url(w, fp), json=body, headers=w[who])


def exemptions(client, w) -> list[dict]:
    token = _raw_key(client, w["member"], w["pid"])
    r = client.post("/api/v1/scans", json={}, headers=_scanner(token))
    assert r.status_code == 201
    return r.json()["accepted_exemptions"]


def exempt_fps(client, w) -> set[str]:
    return {e["fingerprint"] for e in exemptions(client, w)}


def decide(client, w, fp: str, decision: str = "accept", who: str = "admin", **body):
    return client.post(f"{REVIEWS}/{vid(w, fp)}/decide", json={"decision": decision, **body}, headers=w[who])


def post_message(client, w, fp: str, body: str, who: str = "admin"):
    return client.post(
        f"{VULN_URL.format(project_id=w['pid'])}/{vid(w, fp)}/review/messages", json={"body": body}, headers=w[who]
    )


def get_thread(client, w, fp: str, who: str = "member"):
    return client.get(f"{VULN_URL.format(project_id=w['pid'])}/{vid(w, fp)}/review/thread", headers=w[who])


def get_vuln(w, fp: str) -> Vulnerability:
    return asyncio.run(
        Vulnerability.find_one(Vulnerability.project_id == w["pid"], Vulnerability.fingerprint == fp)
    )


def set_review(w, fp: str, **fields) -> None:
    """Time travel / fixtures: write `review.<field>` straight into Mongo."""

    async def go():
        coll = Vulnerability.get_pymongo_collection()
        await coll.update_one(
            {"project_id": w["pid"], "fingerprint": fp}, {"$set": {f"review.{k}": v for k, v in fields.items()}}
        )

    asyncio.run(go())


def audit(action: str, vulnerability_id: str):
    async def go():
        return await AuditLog.find(AuditLog.action == action, AuditLog.target_id == vulnerability_id).to_list()

    return asyncio.run(go())


def notes(client, headers) -> list[tuple[str, str]]:
    items = client.get("/api/v1/notifications?limit=100", headers=headers).json()["items"]
    return [(n["event"], n["title"]) for n in items]
