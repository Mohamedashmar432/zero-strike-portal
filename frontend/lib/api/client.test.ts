import { describe, expect, test } from "vitest";
import { ApiError, formatDetail, isRefreshable, isSessionExpiry, retryUnlessForbiddenOrMissing } from "./client";

describe("isRefreshable", () => {
  test("a wrong MFA code must not be refreshed and resubmitted", () => {
    expect(isRefreshable("/auth/mfa/activate")).toBe(false);
    expect(isRefreshable("/auth/mfa/verify")).toBe(false);
    expect(isRefreshable("/projects")).toBe(true);
  });
});

describe("formatDetail", () => {
  test("string details are untouched", () => {
    expect(formatDetail("Value error, keep", 400)).toBe("Value error, keep");
  });

  test("validation lists drop the pydantic prefix and name the field", () => {
    const detail = [
      { loc: ["body", "expires_in_days"], msg: "Input should be less than or equal to 365" },
      { loc: ["body", "path"], msg: "Value error, '..' is not allowed" },
    ];
    expect(formatDetail(detail, 422)).toBe(
      "expires_in_days: Input should be less than or equal to 365; path: '..' is not allowed",
    );
  });

  test("no loc leaves just the message", () => {
    expect(formatDetail([{ msg: "Value error, bad" }], 422)).toBe("bad");
  });
});

describe("retryUnlessForbiddenOrMissing", () => {
  test.each([403, 404])("never retries a %s", (status) => {
    expect(retryUnlessForbiddenOrMissing(0, new ApiError(status, { detail: "x" }))).toBe(false);
  });

  test("retries other failures once", () => {
    expect(retryUnlessForbiddenOrMissing(0, new ApiError(500, {}))).toBe(true);
    expect(retryUnlessForbiddenOrMissing(1, new ApiError(500, {}))).toBe(false);
    expect(retryUnlessForbiddenOrMissing(0, new Error("network"))).toBe(true);
  });
});

describe("isSessionExpiry", () => {
  test("a 401 on an app route means the session is over", () => {
    expect(isSessionExpiry("/projects")).toBe(true);
    expect(isSessionExpiry("/admin/scan-engine/rules")).toBe(true);
  });

  test("a 401 from the auth routes (wrong password, dead refresh) stays where it is", () => {
    expect(isSessionExpiry("/auth/login")).toBe(false);
    expect(isSessionExpiry("/auth/refresh")).toBe(false);
  });
});
