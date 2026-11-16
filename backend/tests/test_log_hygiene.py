"""Code snippets and secret values from a report must never reach application logs (ticket #41).

Logs are persisted (core/log_sink -> system_logs, 90 days) and shipped to Log Analytics, so a snippet
in a log line is a second, longer-lived, wider-readable copy of customer source. This runs a full
ingest of a report whose snippets carry a unique marker and fails if any log record mentions it.
Coverage is the paths this test exercises (ingest, reconcile, counters); extend it when a new
service starts logging finding content.
"""
import asyncio
import json
import logging
from datetime import datetime, timezone
from pathlib import Path

from app.models.scan import Scan
from app.schemas.report import GoReportIn
from app.services import report_ingestion_service as ingest_svc

_FIXTURE = Path(__file__).parent / "fixtures" / "go_report_sample.json"
_MARKER = "LOGHYGIENE_SNIPPET_MARKER_7f3a91"


def test_ingest_never_logs_snippet_content(client, caplog):
    raw = _FIXTURE.read_text().replace("cursor.execute", _MARKER)
    assert _MARKER in raw
    report = GoReportIn.model_validate(json.loads(raw))

    async def run():
        now = datetime.now(timezone.utc)
        scan = Scan(project_id="proj-loghygiene", scan_type="cicd", created_at=now, updated_at=now)
        await scan.insert()
        await ingest_svc.ingest(scan, report, raw_json=raw)

    with caplog.at_level(logging.DEBUG):
        asyncio.run(run())

    assert caplog.records, "capture is not wired: ingest should log at least one record"
    leaked = [r.getMessage() for r in caplog.records if _MARKER in r.getMessage() or _MARKER in str(r.__dict__)]
    assert leaked == []
