import asyncio

import pyotp
import pytest

from app.core import security
from app.models.user import User
from app.models.workspace_settings import WorkspaceSettings
from app.services import mfa_service
from tests.test_auth_flow import register_and_login
from tests.test_users import _admin_headers

PASSWORD = "hunter2pass"


def _h(tokens):
    return {"Authorization": f"Bearer {tokens['access_token']}"}


def _user_doc(client, email):
    async def _get():
        return await User.find_one(User.email == email)

    return asyncio.run(_get())


def _enrol(client, email):
    """Register, log in and enable MFA. Returns (headers, secret, recovery_codes)."""
    headers = _h(register_and_login(client, email=email))
    secret = client.post("/api/v1/auth/mfa/enroll", headers=headers).json()["secret"]
    code = pyotp.TOTP(secret).now()
    r = client.post("/api/v1/auth/mfa/activate", json={"code": code}, headers=headers)
    assert r.status_code == 200, r.text
    return headers, secret, r.json()["recovery_codes"]


def _next_code(secret, after_code):
    """A valid code for the next step (accepted by valid_window=1), different from `after_code`."""
    import time

    totp = pyotp.TOTP(secret)
    return totp.at(int(time.time()) + 30)


def _login(client, email):
    return client.post("/api/v1/auth/login", json={"email": email, "password": PASSWORD})


def test_login_without_mfa_is_unchanged(client):
    tokens = register_and_login(client, email="nomfa@zerostrike.dev")
    assert "access_token" in tokens and "refresh_token" in tokens
    assert "mfa_required" not in tokens
    assert tokens["mfa_enrollment_required"] is False
    me = client.get("/api/v1/auth/me", headers=_h(tokens)).json()
    assert me["mfa_enabled"] is False


def test_enrol_activate_flow_and_secret_encrypted_at_rest(client):
    email = "enrol@zerostrike.dev"
    headers = _h(register_and_login(client, email=email))
    r = client.post("/api/v1/auth/mfa/enroll", headers=headers)
    assert r.status_code == 200
    secret = r.json()["secret"]
    assert r.json()["otpauth_uri"].startswith("otpauth://totp/")
    assert secret in r.json()["otpauth_uri"]

    # Pending: not enabled yet, login still plain.
    assert client.get("/api/v1/auth/mfa/status", headers=headers).json()["pending_enrolment"] is True
    assert "access_token" in _login(client, email).json()

    stored = _user_doc(client, email)
    assert stored.mfa_secret_enc and stored.mfa_secret_enc != secret
    assert secret not in stored.mfa_secret_enc
    assert security.decrypt_secret(stored.mfa_secret_enc) == secret

    bad = client.post("/api/v1/auth/mfa/activate", json={"code": "000000"}, headers=headers)
    assert bad.status_code == 401

    ok = client.post("/api/v1/auth/mfa/activate", json={"code": pyotp.TOTP(secret).now()}, headers=headers)
    assert ok.status_code == 200
    codes = ok.json()["recovery_codes"]
    assert len(codes) == 10 and len(set(codes)) == 10

    stored = _user_doc(client, email)
    assert stored.mfa_enabled is True
    assert len(stored.mfa_recovery_hashes) == 10
    assert all(c not in stored.mfa_recovery_hashes for c in codes)  # hashes, not codes
    assert client.post("/api/v1/auth/mfa/enroll", headers=headers).status_code == 409


def test_login_with_mfa_returns_step_up_and_no_tokens(client):
    email = "stepup@zerostrike.dev"
    _, secret, _ = _enrol(client, email)
    r = _login(client, email)
    assert r.status_code == 200
    body = r.json()
    assert body["mfa_required"] is True and body["mfa_token"]
    assert "access_token" not in body and "refresh_token" not in body

    # The step-up token is not a bearer credential anywhere.
    bearer = {"Authorization": f"Bearer {body['mfa_token']}"}
    assert client.get("/api/v1/auth/me", headers=bearer).status_code == 401
    assert client.get("/api/v1/users/me", headers=bearer).status_code == 401
    assert client.post("/api/v1/auth/refresh", json={"refresh_token": body["mfa_token"]}).status_code == 401
    # ...and an access token is not a step-up token.
    access = security.create_access_token("x", "user")
    r = client.post("/api/v1/auth/mfa/verify", json={"mfa_token": access, "code": "123456"})
    assert r.status_code == 401


def test_verify_completes_login_and_replay_is_rejected(client):
    email = "verify@zerostrike.dev"
    _, secret, _ = _enrol(client, email)
    # Enrolment consumed the current step; use the next one for sign-in.
    code = _next_code(secret, None)
    mfa_token = _login(client, email).json()["mfa_token"]
    r = client.post("/api/v1/auth/mfa/verify", json={"mfa_token": mfa_token, "code": code})
    assert r.status_code == 200, r.text
    tokens = r.json()
    assert client.get("/api/v1/auth/me", headers=_h(tokens)).json()["mfa_enabled"] is True

    # Same code again (even with a fresh mfa_token) is a replay.
    mfa_token2 = _login(client, email).json()["mfa_token"]
    replay = client.post("/api/v1/auth/mfa/verify", json={"mfa_token": mfa_token2, "code": code})
    assert replay.status_code == 401
    # Refresh flow works after a full login.
    assert client.post("/api/v1/auth/refresh", json={"refresh_token": tokens["refresh_token"]}).status_code == 200


def test_activation_code_cannot_be_replayed_at_login(client):
    email = "replay-activate@zerostrike.dev"
    headers = _h(register_and_login(client, email=email))
    secret = client.post("/api/v1/auth/mfa/enroll", headers=headers).json()["secret"]
    code = pyotp.TOTP(secret).now()
    client.post("/api/v1/auth/mfa/activate", json={"code": code}, headers=headers)
    mfa_token = _login(client, email).json()["mfa_token"]
    r = client.post("/api/v1/auth/mfa/verify", json={"mfa_token": mfa_token, "code": code})
    assert r.status_code == 401


def test_wrong_code_401_then_rate_limited_429(client):
    from app.core.config import settings

    email = "ratelimit@zerostrike.dev"
    _enrol(client, email)
    mfa_token = _login(client, email).json()["mfa_token"]
    for _ in range(settings.rate_limit_mfa_user_max_failures):
        r = client.post("/api/v1/auth/mfa/verify", json={"mfa_token": mfa_token, "code": "000000"})
        assert r.status_code == 401
        assert r.json()["detail"] == "Invalid verification code"
    r = client.post("/api/v1/auth/mfa/verify", json={"mfa_token": mfa_token, "code": "000000"})
    assert r.status_code == 429


def test_verify_rate_limited_per_ip(client):
    from app.core.config import settings

    for _ in range(settings.rate_limit_mfa_ip_max_attempts):
        r = client.post("/api/v1/auth/mfa/verify", json={"mfa_token": "junk", "code": "000000"})
        assert r.status_code == 401
    r = client.post("/api/v1/auth/mfa/verify", json={"mfa_token": "junk", "code": "000000"})
    assert r.status_code == 429


def test_garbage_and_unknown_user_tokens_look_the_same(client):
    ghost = security.create_mfa_token("64b7f0f0f0f0f0f0f0f0f0f0")
    a = client.post("/api/v1/auth/mfa/verify", json={"mfa_token": ghost, "code": "123456"})
    b = client.post("/api/v1/auth/mfa/verify", json={"mfa_token": "not-a-jwt", "code": "123456"})
    assert a.status_code == b.status_code == 401
    assert a.json() == b.json()


def test_recovery_code_works_once(client):
    email = "recovery@zerostrike.dev"
    _, _, codes = _enrol(client, email)
    mfa_token = _login(client, email).json()["mfa_token"]
    r = client.post("/api/v1/auth/mfa/verify", json={"mfa_token": mfa_token, "recovery_code": codes[0]})
    assert r.status_code == 200, r.text
    assert len(_user_doc(client, email).mfa_recovery_hashes) == 9

    mfa_token = _login(client, email).json()["mfa_token"]
    again = client.post("/api/v1/auth/mfa/verify", json={"mfa_token": mfa_token, "recovery_code": codes[0]})
    assert again.status_code == 401
    # Formatting tolerance: upper-case, no dashes.
    other = codes[1].replace("-", "").upper()
    ok = client.post("/api/v1/auth/mfa/verify", json={"mfa_token": mfa_token, "recovery_code": other})
    assert ok.status_code == 200


def test_verify_requires_exactly_one_factor(client):
    r = client.post("/api/v1/auth/mfa/verify", json={"mfa_token": "x"})
    assert r.status_code == 422
    r = client.post("/api/v1/auth/mfa/verify", json={"mfa_token": "x", "code": "1", "recovery_code": "2"})
    assert r.status_code == 422


def test_disable_requires_password_and_code(client):
    email = "disable@zerostrike.dev"
    headers, secret, _ = _enrol(client, email)
    code = _next_code(secret, None)

    r = client.post("/api/v1/auth/mfa/disable", json={"password": "wrong-password", "code": code}, headers=headers)
    assert r.status_code == 401
    r = client.post("/api/v1/auth/mfa/disable", json={"password": PASSWORD, "code": "000000"}, headers=headers)
    assert r.status_code == 401
    assert client.post("/api/v1/auth/mfa/disable", json={"password": PASSWORD}, headers=headers).status_code == 422
    assert _user_doc(client, email).mfa_enabled is True

    r = client.post("/api/v1/auth/mfa/disable", json={"password": PASSWORD, "code": code}, headers=headers)
    assert r.status_code == 200, r.text
    stored = _user_doc(client, email)
    assert stored.mfa_enabled is False and stored.mfa_secret_enc is None and stored.mfa_recovery_hashes == []
    assert "access_token" in _login(client, email).json()


def test_regenerate_recovery_codes_invalidates_old_set(client):
    email = "regen@zerostrike.dev"
    headers, secret, old = _enrol(client, email)
    assert client.post("/api/v1/auth/mfa/recovery-codes/regenerate", json={"code": "000000"}, headers=headers).status_code == 401
    r = client.post(
        "/api/v1/auth/mfa/recovery-codes/regenerate", json={"code": _next_code(secret, None)}, headers=headers
    )
    assert r.status_code == 200
    new = r.json()["recovery_codes"]
    assert len(new) == 10 and not set(new) & set(old)
    mfa_token = _login(client, email).json()["mfa_token"]
    bad = client.post("/api/v1/auth/mfa/verify", json={"mfa_token": mfa_token, "recovery_code": old[0]})
    assert bad.status_code == 401
    good = client.post("/api/v1/auth/mfa/verify", json={"mfa_token": mfa_token, "recovery_code": new[0]})
    assert good.status_code == 200


def test_admin_reset_audited_and_not_self(client):
    admin = _admin_headers(client, email="mfa-admin@zerostrike.dev")
    admin_id = client.get("/api/v1/users/me", headers=admin).json()["id"]
    email = "lostdevice@zerostrike.dev"
    _enrol(client, email)
    user_id = _user_doc(client, email).id

    assert client.post(f"/api/v1/admin/users/{admin_id}/mfa/reset", headers=admin).status_code == 400
    assert client.post("/api/v1/admin/users/64b7f0f0f0f0f0f0f0f0f0f0/mfa/reset", headers=admin).status_code == 404
    # A non-admin cannot.
    other = _h(register_and_login(client, email="notadmin-mfa@zerostrike.dev"))
    assert client.post(f"/api/v1/admin/users/{user_id}/mfa/reset", headers=other).status_code == 403

    r = client.post(f"/api/v1/admin/users/{user_id}/mfa/reset", headers=admin)
    assert r.status_code == 200
    stored = _user_doc(client, email)
    assert stored.mfa_enabled is False and stored.mfa_secret_enc is None
    assert "access_token" in _login(client, email).json()

    logs = client.get("/api/v1/audit-logs?days=1&page_size=100", headers=admin).json()
    rows = logs["items"] if isinstance(logs, dict) and "items" in logs else logs
    actions = {row["action"] for row in rows}
    assert {"MFA Enrolled", "MFA Activated", "MFA Reset By Admin"} <= actions
    reset_row = next(r_ for r_ in rows if r_["action"] == "MFA Reset By Admin")
    assert reset_row["target_id"] == str(user_id)


def test_mfa_actions_classify_as_privilege():
    from app.services import audit_service

    for action in (
        "MFA Enrolled",
        "MFA Activated",
        "MFA Disabled",
        "MFA Recovery Code Used",
        "MFA Recovery Codes Regenerated",
        "MFA Reset By Admin",
        "MFA Verify Failed",
    ):
        assert audit_service.classify(action, None) == "privilege"
        assert audit_service.classify(action, "proj1") == "privilege"


def test_workspace_flag_flags_admin_enrolment_without_blocking(client):
    admin = _admin_headers(client, email="mfa-policy-admin@zerostrike.dev")
    ws = client.get("/api/v1/workspace-settings", headers=admin).json()
    assert ws["mfa_required_for_admins"] is False  # default off

    member = _h(register_and_login(client, email="mfa-policy-member@zerostrike.dev"))
    # Admin-only to set.
    assert client.put("/api/v1/workspace-settings", json={"mfa_required_for_admins": True}, headers=member).status_code == 403
    assert client.put("/api/v1/workspace-settings", json={"mfa_required_for_admins": None}, headers=admin).status_code == 422
    assert client.put("/api/v1/workspace-settings", json={"mfa_required_for_admins": True}, headers=admin).status_code == 200

    r = _login(client, "mfa-policy-admin@zerostrike.dev").json()
    assert r["mfa_enrollment_required"] is True and "access_token" in r  # flagged, not locked
    me = client.get("/api/v1/auth/me", headers={"Authorization": f"Bearer {r['access_token']}"}).json()
    assert me["mfa_enrollment_required"] is True
    # Non-admins are never flagged.
    assert _login(client, "mfa-policy-member@zerostrike.dev").json()["mfa_enrollment_required"] is False

    # Once enrolled the flag clears.
    headers = {"Authorization": f"Bearer {r['access_token']}"}
    secret = client.post("/api/v1/auth/mfa/enroll", headers=headers).json()["secret"]
    client.post("/api/v1/auth/mfa/activate", json={"code": pyotp.TOTP(secret).now()}, headers=headers)
    assert client.get("/api/v1/auth/mfa/status", headers=headers).json()["enrollment_required"] is False


def test_workspace_flag_defaults_false():
    assert WorkspaceSettings.model_fields["mfa_required_for_admins"].default is False
    assert mfa_service.RECOVERY_CODE_COUNT == 10


@pytest.mark.parametrize("path", ["/api/v1/auth/mfa/enroll", "/api/v1/auth/mfa/status"])
def test_mfa_routes_require_auth(client, path):
    assert client.request("GET" if path.endswith("status") else "POST", path).status_code in (401, 403)
