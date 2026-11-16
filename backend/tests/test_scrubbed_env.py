"""Scanner and git children must not inherit the backend's secrets (ticket #27)."""
import sys

from app.services import cloud_scan_service as css


def test_child_sees_allowlisted_names_only(monkeypatch):
    monkeypatch.setenv("MONGODB_URI", "mongodb://secret-host/db")
    monkeypatch.setenv("JWT_SECRET", "sentinel-jwt")
    monkeypatch.setenv("HTTPS_PROXY", "http://proxy.invalid:3128")
    code = "import os,sys;sys.stdout.write(repr(sorted(k for k in os.environ if k in ('MONGODB_URI','JWT_SECRET','HTTPS_PROXY'))))"
    rc, out, _ = css._run_sync([sys.executable, "-c", code], 30)
    assert rc == 0
    assert out.decode() == "['HTTPS_PROXY']"


def test_explicit_env_is_respected(monkeypatch):
    monkeypatch.setenv("JWT_SECRET", "sentinel-jwt")
    rc, out, _ = css._run_sync(
        [sys.executable, "-c", "import os,sys;sys.stdout.write(os.environ.get('X',''))"], 30, env={"X": "1", **css.scrubbed_env()}
    )
    assert out == b"1"
