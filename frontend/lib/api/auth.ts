import { apiFetch } from "./client";

export type User = {
  id: string;
  email: string;
  name: string;
  role: "admin" | "user" | "auditor";
  is_active: boolean;
  approval_status: "approved" | "pending" | "rejected";
  rejection_reason?: string | null;
  mfa_enabled?: boolean;
  /** Admin without MFA while the workspace requires it. Informational: sign-in is never blocked. */
  mfa_enrollment_required?: boolean;
};

export type TokenPair = {
  access_token: string;
  refresh_token: string;
  token_type: string;
  expires_in: number;
  mfa_enrollment_required?: boolean;
};

/** The password was right but a second factor is needed; no session exists yet. */
export type MfaChallenge = { mfa_required: true; mfa_token: string };

export function isMfaChallenge(r: TokenPair | MfaChallenge): r is MfaChallenge {
  return (r as MfaChallenge).mfa_required === true;
}

export function login(email: string, password: string, rememberMe = false) {
  return apiFetch<TokenPair | MfaChallenge>("/auth/login", {
    method: "POST",
    body: JSON.stringify({ email, password, remember_me: rememberMe }),
  });
}

export function register(email: string, password: string, name: string, inviteToken?: string | null) {
  return apiFetch<User>("/auth/register", {
    method: "POST",
    body: JSON.stringify({ email, password, name, invite_token: inviteToken || undefined }),
  });
}

export function logout(refreshToken: string) {
  return apiFetch<void>("/auth/logout", {
    method: "POST",
    body: JSON.stringify({ refresh_token: refreshToken }),
  });
}

export function getMe() {
  return apiFetch<User>("/auth/me");
}

export function forgotPassword(email: string) {
  return apiFetch<{ message: string }>("/auth/forgot-password", {
    method: "POST",
    body: JSON.stringify({ email }),
  });
}

export function resetPassword(token: string, newPassword: string) {
  return apiFetch<{ message: string }>("/auth/reset-password", {
    method: "POST",
    body: JSON.stringify({ token, new_password: newPassword }),
  });
}
