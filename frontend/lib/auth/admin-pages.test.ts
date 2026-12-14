import { readdirSync, readFileSync, statSync } from "node:fs";
import { join, relative, sep } from "node:path";
import { describe, expect, test } from "vitest";
import { ADMIN_SETTINGS_PATHS } from "./access";

// Source-text guards: they read the app tree, so a new admin surface that skips the shared pattern fails here.
const ROOT = process.cwd();
const DASH = join(ROOT, "app", "(dashboard)");

function walk(dir: string, out: string[] = []): string[] {
  for (const name of readdirSync(dir)) {
    const full = join(dir, name);
    if (statSync(full).isDirectory()) walk(full, out);
    else out.push(full);
  }
  return out;
}

/** API client modules whose functions hit require_admin routes. */
const ADMIN_API = [
  "admin-data",
  "scan-engine",
  "webhook-channels",
  "digest",
  "live-alerts",
  "mcp-tokens",
  "auto-fix-quota",
  "operations",
  "scanner-status",
  "project-insights",
  "admin-project-audit",
  "broadcasts",
  "finding-reviews",
  "report-templates",
];

const read = (f: string) => readFileSync(f, "utf8");

describe("admin pages are under the guarded layout", () => {
  test("admin/layout.tsx wraps every /admin page in AdminRoute", () => {
    const layout = read(join(DASH, "admin", "layout.tsx"));
    expect(layout).toContain("AdminRoute");
    // Structural: a page.tsx anywhere below admin/ is inside that layout.
    const pages = walk(join(DASH, "admin")).filter((f) => f.endsWith(`${sep}page.tsx`));
    expect(pages.length).toBeGreaterThan(0);
  });

  test("settings/layout.tsx wraps the settings pages in AdminRoute", () => {
    expect(read(join(DASH, "settings", "layout.tsx"))).toContain("AdminRoute");
  });
});

describe("settings pages that call admin APIs", () => {
  const pages = walk(join(DASH, "settings")).filter((f) => f.endsWith(`${sep}page.tsx`));

  test.each(pages.map((f) => relative(DASH, f)))("%s is admin-gated or wraps the call in a role check", (rel) => {
    const src = read(join(DASH, rel));
    const url = `/${rel.replace(/\\/g, "/").replace(/\/page\.tsx$/, "")}`;
    const callsAdminApi = ADMIN_API.some((m) => src.includes(`@/lib/api/${m}"`));
    if (!callsAdminApi) return;
    const gated = (ADMIN_SETTINGS_PATHS as readonly string[]).includes(url);
    const inline = /RequireRole|useHasRole|isAdmin/.test(src);
    expect(gated || inline).toBe(true);
  });
});

describe("no leftover Admins-only placeholders", () => {
  test("no page renders an 'Admins only' empty state", () => {
    const offenders = walk(DASH)
      .filter((f) => f.endsWith(".tsx") && !f.endsWith(".test.tsx"))
      .filter((f) => /title="Admins only"/.test(read(f)))
      .map((f) => relative(ROOT, f));
    expect(offenders).toEqual([]);
  });
});
