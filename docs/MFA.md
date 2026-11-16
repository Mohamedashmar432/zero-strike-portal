# TOTP MFA for portal users

Native time-based one-time-password MFA with single-use recovery codes. Code: `backend/app/services/mfa_service.py`,
`backend/app/routers/mfa.py`, `backend/app/schemas/mfa.py`; UI: `/settings/security` and the login code step.

## Design

- **Secret**: base32, created by `POST /auth/mfa/enroll`, stored Fernet-encrypted in `User.mfa_secret_enc`
  (`security.encrypt_secret`, the key used for webhook URLs and OAuth tokens). It exists while enrolment is
  pending; `User.mfa_enabled` is the only thing that means the account is protected.
- **Activation**: `POST /auth/mfa/activate {code}` verifies a code (window of one 30 s step either side),
  enables MFA and returns 10 recovery codes once. Codes are 64-bit, stored as unsalted sha256 hashes
  (`security.hash_token`), removed on use.
- **Login step-up**: with MFA on, `POST /auth/login` returns `{mfa_required, mfa_token}` and no session. The
  `mfa_token` is a 5-minute JWT with `type: "mfa"`; `get_current_user` (needs `access`) and the refresh flow
  (needs `refresh`) refuse it. `POST /auth/mfa/verify` completes sign-in and issues the normal pair. Refresh
  tokens are only ever issued after a full login.
- **Replay**: each accepted TOTP step is recorded (`mfa_last_used_step`) with a conditional update, so a code
  (including the one used to activate) cannot be used twice, even by concurrent requests.
- **Rate limits** (`core/rate_limit.py`, in-memory, per process): verify is limited per IP (20 attempts / 5 min)
  and per user (5 failures / 5 min, shared by verify, activate, disable and regenerate). Comparisons are
  constant time. Wrong code, bad token and unknown user all return the same 401.
- **Disable** needs the password plus a code or recovery code. **Regenerate** needs a current TOTP code and
  invalidates the old set.
- **Admin reset**: `POST /admin/users/{id}/mfa/reset` (admin only, not on yourself: that returns 400) clears MFA for a user who
  lost their device. It does not end that user's existing sessions.
- **Workspace policy**: `WorkspaceSettings.mfa_required_for_admins` (default off, admin-only). When on, an admin
  without MFA gets `mfa_enrollment_required: true` on login and `/auth/me`; the UI redirects to the Security
  page. Tokens are still issued, so nobody is locked out.
- **Audit** (all classified `privilege` via the `mfa` marker): MFA Enrolled, MFA Activated, MFA Disabled, MFA
  Recovery Code Used, MFA Recovery Codes Regenerated, MFA Reset By Admin, MFA Verify Failed. Codes are never logged.

## Threat notes

- A stolen password alone no longer signs in. A stolen password plus a live `mfa_token` is bounded by the
  rate limit and the 5-minute expiry.
- Database exposure does not reveal TOTP secrets without `OAUTH_ENCRYPTION_KEY`. Recovery-code hashes are
  unsalted, hence the 64-bit code length.
- Limiter state is per process and resets on restart (same ceiling as the login limiter, single replica).
- Enrolment is not itself step-up protected: a hijacked session could enrol an attacker's device. Disabling
  requires the password, so that path is covered.

## Not covered

- SSO / external identity providers (none exist yet).
- WebAuthn / passkeys.
- MCP and OAuth consent: the consent step and `tsmcp_` / `tsoa_` tokens do not require a second factor.
- API-key (scanner) authentication.
- Forced enrolment is advisory (UI redirect), not a server-side block.
