import { clearTokens, getTokens, setTokens } from "./token-store";

const API_BASE_URL = process.env.NEXT_PUBLIC_API_BASE_URL ?? "/api/v1";

// FastAPI puts the reason under `detail`: a plain string for our HTTPExceptions, but an
// array of {loc, msg, ...} objects for 422 validation errors. String()-ing the latter gives
// "[object Object]", so pull out the msg(s) instead.
export function formatDetail(detail: unknown, status: number): string {
  if (typeof detail === "string") return detail;
  if (Array.isArray(detail)) {
    const msgs = detail.map((e) => {
      if (!(e && typeof e === "object" && "msg" in e)) return String(e);
      const { msg, loc } = e as { msg: unknown; loc?: unknown };
      // pydantic prefixes validator errors with "Value error, "; the field name is more useful.
      const text = String(msg).replace(/^Value error, /, "");
      const field = Array.isArray(loc) ? loc[loc.length - 1] : undefined;
      return typeof field === "string" && field !== "body" ? `${field}: ${text}` : text;
    });
    if (msgs.length) return msgs.join("; ");
  }
  return `Request failed (${status})`;
}

export class ApiError extends Error {
  status: number;
  body: unknown;

  constructor(status: number, body: unknown) {
    super(formatDetail(body && typeof body === "object" && "detail" in body ? (body as { detail: unknown }).detail : undefined, status));
    this.status = status;
    this.body = body;
  }
}

/** Query `retry` that gives up at once on 403/404 — an answer retrying cannot change — else once. */
export function retryUnlessForbiddenOrMissing(failureCount: number, err: unknown): boolean {
  if (err instanceof ApiError && (err.status === 403 || err.status === 404)) return false;
  return failureCount < 1;
}

/**
 * The API host could not be reached at all — wrong port, backend down, DNS,
 * offline. Distinct from ApiError, which means the server answered.
 *
 * Worth its own type because the two are indistinguishable to a user otherwise:
 * a dead backend and a wrong password both used to surface as "Login failed",
 * which sends people hunting for a credential problem that isn't there.
 */
export class NetworkError extends Error {
  readonly url: string;

  constructor(url: string, cause?: unknown) {
    super(`Cannot reach the API at ${url}. Check that the backend is running and that NEXT_PUBLIC_API_BASE_URL points at it.`);
    this.name = "NetworkError";
    this.url = url;
    this.cause = cause;
  }
}

/** fetch() rejects (rather than resolving non-2xx) only when the request never completed. */
async function fetchOrThrow(url: string, init: RequestInit): Promise<Response> {
  try {
    return await fetch(url, init);
  } catch (cause) {
    throw new NetworkError(API_BASE_URL, cause);
  }
}

let refreshInFlight: Promise<boolean> | null = null;

async function rotate(): Promise<boolean> {
  // Read inside the lock: another tab may have rotated the shared token while we waited.
  const { refreshToken } = getTokens();
  if (!refreshToken) return false;
  try {
    const res = await fetch(`${API_BASE_URL}/auth/refresh`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ refresh_token: refreshToken }),
    });
    if (!res.ok) return false;
    const data = await res.json();
    setTokens({ accessToken: data.access_token, refreshToken: data.refresh_token });
    return true;
  } catch {
    return false;
  }
}

export async function tryRefresh(): Promise<boolean> {
  if (!getTokens().refreshToken) return false;

  // Every tab shares one refresh token, and the backend treats a second use of a rotated token as
  // theft (revoking every session). A cross-tab lock makes the rotations strictly one at a time;
  // it is held until the callback's promise settles, i.e. until rotate() has stored the new token.
  const locked = () =>
    new Promise<boolean>((resolve) => {
      void navigator.locks.request("zerostrike-refresh", () => rotate().then(resolve));
    });
  refreshInFlight ??= (navigator.locks ? locked() : rotate()).finally(() => {
    refreshInFlight = null;
  });
  return refreshInFlight;
}

/** On /auth/mfa/* a 401 means a wrong code or password, not an expired access token. Refreshing
 * and retrying would submit the bad code a second time, and the server counts each attempt toward
 * the lockout, so one click cost two failures. */
export function isRefreshable(path: string): boolean {
  return !path.startsWith("/auth/mfa/");
}

/** A 401 from the API outside the /auth/* routes means the session is over (the refresh above
 * already failed): a wrong password on /auth/login is also a 401 and must stay on the form. */
export function isSessionExpiry(path: string): boolean {
  return !path.startsWith("/auth/");
}

let redirecting = false;

/** Session gone: send the user to sign in again and back here afterwards, instead of every query on
 * the page rendering "Failed to load". A full navigation, not a router push, so no cached query or
 * stale in-memory user survives into the next session. */
function redirectToLogin() {
  if (redirecting || typeof window === "undefined" || window.location.pathname === "/login") return;
  redirecting = true;
  const here = window.location.pathname + window.location.search;
  window.location.assign(`/login?expired=1&next=${encodeURIComponent(here)}`);
}

export async function apiFetch<T>(path: string, options: RequestInit = {}, _retried = false): Promise<T> {
  const { accessToken } = getTokens();
  const headers = new Headers(options.headers);
  if (accessToken) headers.set("Authorization", `Bearer ${accessToken}`);
  if (options.body && !headers.has("Content-Type") && typeof options.body === "string") {
    headers.set("Content-Type", "application/json");
  }

  const res = await fetchOrThrow(`${API_BASE_URL}${path}`, { ...options, headers });

  if (res.status === 401 && !_retried && accessToken && isRefreshable(path)) {
    const refreshed = await tryRefresh();
    if (refreshed) return apiFetch<T>(path, options, true);
    clearTokens();
  }
  if (res.status === 401 && isSessionExpiry(path)) redirectToLogin();

  if (!res.ok) {
    const body = await res.json().catch(() => null);
    throw new ApiError(res.status, body);
  }

  if (res.status === 204) return undefined as T;
  return res.json() as Promise<T>;
}

function filenameFromContentDisposition(value: string | null): string | null {
  // Matches filename="..." (quoted, as the backend always sends it) — not the filename*=
  // RFC 5987 form, which this app's endpoints don't emit.
  const match = value?.match(/filename="([^"]+)"/);
  return match ? match[1] : null;
}

export async function apiFetchBlob(
  path: string,
  options: RequestInit = {},
  _retried = false
): Promise<{ blob: Blob; filename: string | null }> {
  const { accessToken } = getTokens();
  const headers = new Headers(options.headers);
  if (accessToken) headers.set("Authorization", `Bearer ${accessToken}`);

  const res = await fetchOrThrow(`${API_BASE_URL}${path}`, { ...options, headers });

  if (res.status === 401 && !_retried && accessToken) {
    const refreshed = await tryRefresh();
    if (refreshed) return apiFetchBlob(path, options, true);
    clearTokens();
  }

  if (!res.ok) {
    const body = await res.json().catch(() => null);
    throw new ApiError(res.status, body);
  }

  return { blob: await res.blob(), filename: filenameFromContentDisposition(res.headers.get("Content-Disposition")) };
}
