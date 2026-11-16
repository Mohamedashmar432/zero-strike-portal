"""Offboarding export: one project's data as a ZIP of JSON files plus a manifest (docs/RETENTION_AND_OFFBOARDING.md).

Built in memory with a size cap (a bigger project needs a different path, and says so with a 413).
Credential-shaped keys are stripped by name at every depth, so a newly added secret field is excluded
by default rather than by someone remembering to list it.
"""

import hashlib
import io
import json
import re
import zipfile
from datetime import datetime, timedelta, timezone

from app.models.audit_log import AuditLog
from app.models.compliance_audit import ComplianceAudit
from app.models.finding import Finding
from app.models.project import Project
from app.models.scan import Scan
from app.models.vulnerability import Vulnerability

EXPORT_MAX_BYTES = 200 * 1024 * 1024
EXPORT_ACTION = "Project Data Exported"
EXPORT_VALID_FOR = timedelta(hours=24)

# Key names that carry credentials or one-way credential material. `api_key_id` is an identifier, not a key.
_SECRET_KEY = re.compile(r"(token|secret|password|passwd|hash|_enc$|^enc_|api_key(?!_id)|credential)", re.I)


class ExportTooLarge(Exception):
    pass


def strip_secrets(value):
    if isinstance(value, dict):
        out = {}
        for key, item in value.items():
            # A finding's embedded `secret` block holds only the detector id and the masked value.
            if _SECRET_KEY.search(key) and not (key == "secret" and isinstance(item, dict)):
                continue
            out[key] = strip_secrets(item)
        return out
    if isinstance(value, list):
        return [strip_secrets(v) for v in value]
    return value


def _dump(doc) -> dict:
    data = doc.model_dump(mode="json")
    data["id"] = str(doc.id)
    data.pop("revision_id", None)
    return strip_secrets(data)


async def export_zip(project: Project) -> tuple[bytes, dict]:
    """Returns (zip bytes, manifest). Raises ExportTooLarge above EXPORT_MAX_BYTES (uncompressed)."""
    pid = str(project.id)
    files: dict[str, bytes] = {}
    counts: dict[str, int] = {}
    total = 0

    def add(name: str, rows: list[dict]) -> None:
        nonlocal total
        payload = json.dumps(rows, indent=2, default=str).encode()
        total += len(payload)
        if total > EXPORT_MAX_BYTES:
            raise ExportTooLarge()
        files[name] = payload
        counts[name] = len(rows)

    add("project.json", [_dump(project)])
    add("scans.json", [_dump(d) async for d in Scan.find({"project_id": pid})])
    add("findings.json", [_dump(d) async for d in Finding.find({"project_id": pid})])
    vulns = await Vulnerability.find({"project_id": pid}).to_list()
    add("vulnerabilities.json", [_dump(v) for v in vulns])
    add(
        "reviews.json",
        [
            {
                "vulnerability_id": str(v.id),
                "fingerprint": v.fingerprint,
                "review": strip_secrets(v.review.model_dump(mode="json")),
            }
            for v in vulns
            if v.review is not None
        ],
    )
    add("compliance_audits.json", [_dump(d) async for d in ComplianceAudit.find({"project_id": pid})])

    manifest = {
        "project_id": pid,
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "files": {n: {"records": counts[n], "sha256": hashlib.sha256(b).hexdigest()} for n, b in files.items()},
    }
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        for name, payload in files.items():
            zf.writestr(name, payload)
        zf.writestr("manifest.json", json.dumps(manifest, indent=2))
    return buf.getvalue(), manifest


async def has_recent_export(project_id: str) -> bool:
    since = datetime.now(timezone.utc) - EXPORT_VALID_FOR
    return await AuditLog.find({"action": EXPORT_ACTION, "project_id": project_id, "created_at": {"$gte": since}}).count() > 0
