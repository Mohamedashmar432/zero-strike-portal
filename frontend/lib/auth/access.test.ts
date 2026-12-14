import { describe, expect, test } from "vitest";
import { adminLinks, mainLinks, settingsLinks } from "@/components/layout/nav-links";
import { ADMIN_SETTINGS_PATHS, canOpenPath, canSee, filterLinks } from "./access";

const user = { role: "user" as const };
const admin = { role: "admin" as const };
const auditor = { role: "auditor" as const };

describe("canSee", () => {
  test("nothing admin-flavoured while the role is unknown (no flash)", () => {
    expect(canSee("admin", null)).toBe(false);
    expect(canSee("admin_or_auditor", undefined)).toBe(false);
    expect(canSee("all", null)).toBe(true);
  });

  test("admin, auditor and member", () => {
    expect(canSee("admin", admin)).toBe(true);
    expect(canSee("admin", auditor)).toBe(false);
    expect(canSee("admin", user)).toBe(false);
    expect(canSee("admin_or_auditor", auditor)).toBe(true);
    expect(canSee("admin_or_auditor", user)).toBe(false);
  });
});

describe("filterLinks", () => {
  // Snapshot of exactly what a plain member sees: a new link nobody flagged "admin" shows up here and fails.
  test("a member sees the main links and the non-admin settings only", () => {
    expect(filterLinks(mainLinks, user).map((l) => l.label)).toEqual(["Dashboard", "Projects", "Notifications"]);
    expect(filterLinks(adminLinks, user)).toEqual([]);
    expect(filterLinks(settingsLinks, user).map((l) => l.label)).toEqual([
      "Profile",
      "Security",
      "Integrations",
      "Notification settings",
    ]);
  });

  test("an auditor keeps only the audit log", () => {
    expect(filterLinks(adminLinks, auditor).map((l) => l.href)).toEqual(["/admin/audit-log"]);
    expect(filterLinks(settingsLinks, auditor)).toEqual(filterLinks(settingsLinks, user));
  });

  test("an admin sees everything", () => {
    expect(filterLinks(adminLinks, admin)).toHaveLength(adminLinks.length);
    expect(filterLinks(settingsLinks, admin)).toHaveLength(settingsLinks.length);
  });

  test("ADMIN_SETTINGS_PATHS is exactly the settings links flagged admin", () => {
    const flagged = settingsLinks.filter((l) => l.access === "admin").map((l) => l.href);
    expect([...ADMIN_SETTINGS_PATHS].sort()).toEqual(flagged.sort());
  });
});

describe("canOpenPath", () => {
  test("admin routes 404 for members, auditors keep only the audit log", () => {
    expect(canOpenPath("/admin/users", user)).toBe(false);
    expect(canOpenPath("/admin/audit-log", user)).toBe(false);
    expect(canOpenPath("/admin/users", auditor)).toBe(false);
    expect(canOpenPath("/admin/audit-log", auditor)).toBe(true);
    expect(canOpenPath("/admin/users", admin)).toBe(true);
  });

  test("admin-only settings pages 404 for non-admins, others stay open", () => {
    for (const p of ADMIN_SETTINGS_PATHS) {
      expect(canOpenPath(p, user)).toBe(false);
      expect(canOpenPath(p, auditor)).toBe(false);
      expect(canOpenPath(p, admin)).toBe(true);
    }
    expect(canOpenPath("/settings/profile", user)).toBe(true);
    expect(canOpenPath("/settings/notifications", user)).toBe(true);
    expect(canOpenPath("/projects", user)).toBe(true);
  });

  test("a lookalike prefix is not an admin route", () => {
    expect(canOpenPath("/administrators", user)).toBe(true);
    expect(canOpenPath("/settings/general-extra", user)).toBe(true);
  });
});
