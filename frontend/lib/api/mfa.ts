import { apiFetch } from "./client";
import type { TokenPair } from "./auth";

export type MfaStatus = {
  enabled: boolean;
  pending_enrolment: boolean;
  enrolled_at: string | null;
  recovery_codes_remaining: number;
  enrollment_required: boolean;
};

export type MfaEnrollment = { secret: string; otpauth_uri: string };

export function getMfaStatus() {
  return apiFetch<MfaStatus>("/auth/mfa/status");
}

export function enrollMfa() {
  return apiFetch<MfaEnrollment>("/auth/mfa/enroll", { method: "POST" });
}

/** Returns the recovery codes. They are shown once and never retrievable again. */
export function activateMfa(code: string) {
  return apiFetch<{ recovery_codes: string[] }>("/auth/mfa/activate", {
    method: "POST",
    body: JSON.stringify({ code }),
  });
}

export function disableMfa(password: string, factor: { code?: string; recoveryCode?: string }) {
  return apiFetch<{ message: string }>("/auth/mfa/disable", {
    method: "POST",
    body: JSON.stringify({ password, code: factor.code, recovery_code: factor.recoveryCode }),
  });
}

export function regenerateRecoveryCodes(code: string) {
  return apiFetch<{ recovery_codes: string[] }>("/auth/mfa/recovery-codes/regenerate", {
    method: "POST",
    body: JSON.stringify({ code }),
  });
}

/** Second half of sign-in. Authorised by the 5-minute mfa token, not a bearer token. */
export function verifyMfa(mfaToken: string, factor: { code?: string; recoveryCode?: string }) {
  return apiFetch<TokenPair>("/auth/mfa/verify", {
    method: "POST",
    body: JSON.stringify({ mfa_token: mfaToken, code: factor.code, recovery_code: factor.recoveryCode }),
  });
}

/** Admin: return a user who lost their device to not-enrolled. */
export function resetUserMfa(userId: string) {
  return apiFetch<{ message: string }>(`/admin/users/${userId}/mfa/reset`, { method: "POST" });
}
