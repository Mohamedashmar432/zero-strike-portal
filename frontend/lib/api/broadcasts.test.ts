import { afterEach, describe, expect, test, vi } from "vitest";
import {
  DEFAULT_AUDIENCE,
  approveBroadcast,
  approvePayload,
  audienceSummary,
  isConfirmed,
  isDevGuardRefusal,
  needsTypedConfirmation,
  previewFromConflict,
  recipientTotal,
} from "./broadcasts";
import { ApiError } from "./client";

afterEach(() => vi.restoreAllMocks());

const preview = {
  in_app: 12,
  email: 9,
  email_configured: false,
  opted_out_email: 3,
  by_role: { admin: 1, user: 10, auditor: 1 },
  rule: "Active, approved accounts (all roles)",
  live_allowed: true,
};

describe("safe defaults", () => {
  test("a new broadcast defaults to a test audience of only the acting admin", () => {
    expect(DEFAULT_AUDIENCE).toEqual({ type: "test", project_ids: [], test_user_ids: [] });
    expect(audienceSummary(DEFAULT_AUDIENCE)).toBe("Test: only me");
  });
});

describe("approve payload", () => {
  test("carries the revision and exactly the counts the admin was shown", () => {
    expect(approvePayload(4, preview)).toEqual({ revision: 4, confirm_in_app_count: 12, confirm_email_count: 9 });
  });

  test("posts it to the approve route", async () => {
    const fetchMock = vi.fn().mockResolvedValue(new Response(JSON.stringify({ id: "b1" }), { status: 202 }));
    vi.stubGlobal("fetch", fetchMock);
    await approveBroadcast("b1", approvePayload(2, preview));
    const [url, init] = fetchMock.mock.calls[0];
    expect(String(url)).toContain("/admin/broadcasts/b1/approve");
    expect(init.method).toBe("POST");
    expect(JSON.parse(init.body)).toEqual({ revision: 2, confirm_in_app_count: 12, confirm_email_count: 9 });
    vi.unstubAllGlobals();
  });
});

describe("count confirmation", () => {
  test("up to 10 people a checkbox suffices, above that the number must be typed", () => {
    expect(needsTypedConfirmation(10)).toBe(false);
    expect(needsTypedConfirmation(11)).toBe(true);
    expect(isConfirmed(5, "", true)).toBe(true);
    expect(isConfirmed(5, "", false)).toBe(false);
    expect(isConfirmed(12, "", true)).toBe(false);
    expect(isConfirmed(12, "11", false)).toBe(false);
    expect(isConfirmed(12, " 12 ", false)).toBe(true);
  });

  test("the headcount is the larger channel", () => {
    expect(recipientTotal(preview)).toBe(12);
  });
});

describe("409 handling", () => {
  test("a changed-audience conflict yields the fresh preview", () => {
    const err = new ApiError(409, { detail: "The audience changed. Review the new counts and confirm again.", preview });
    expect(previewFromConflict(err)).toEqual(preview);
  });

  test("other errors carry no preview", () => {
    expect(previewFromConflict(new ApiError(409, { detail: "Only a draft can be approved." }))).toBeNull();
    expect(previewFromConflict(new ApiError(403, { detail: "no", preview }))).toBeNull();
    expect(previewFromConflict(new Error("x"))).toBeNull();
  });

  test("recognises the development guard", () => {
    const err = new ApiError(409, { detail: "Live broadcasts are off in development. Use a test audience." });
    expect(isDevGuardRefusal(err)).toBe(true);
    expect(isDevGuardRefusal(new ApiError(409, { detail: "other" }))).toBe(false);
  });
});

describe("audience summary", () => {
  test("describes each audience without naming anyone", () => {
    expect(audienceSummary({ type: "test", project_ids: [], test_user_ids: ["a", "b"] })).toBe(
      "Test: me and 2 chosen accounts"
    );
    expect(audienceSummary({ type: "projects", project_ids: ["p"], test_user_ids: [] })).toBe("Members of 1 project");
    expect(audienceSummary({ type: "admins", project_ids: [], test_user_ids: [] })).toBe("Portal admins");
  });
});
