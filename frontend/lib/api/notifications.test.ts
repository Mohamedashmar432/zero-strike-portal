import { afterEach, describe, expect, test, vi } from "vitest";
import { parseCategory, unreadFor } from "./notifications";

afterEach(() => vi.restoreAllMocks());

describe("notification tabs", () => {
  test("parseCategory falls back to project", () => {
    expect(parseCategory("scanner")).toBe("scanner");
    expect(parseCategory("portal")).toBe("portal");
    expect(parseCategory("bogus")).toBe("project");
    expect(parseCategory(null)).toBe("project");
  });

  test("unreadFor treats a missing key as zero", () => {
    const counts = { unread_count: 3, unread_by_category: { project: 3 } };
    expect(unreadFor(counts, "project")).toBe(3);
    expect(unreadFor(counts, "scanner")).toBe(0);
    expect(unreadFor(undefined, "portal")).toBe(0);
  });
});
