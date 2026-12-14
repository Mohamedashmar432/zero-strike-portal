import { render, screen } from "@testing-library/react";
import { beforeEach, describe, expect, test, vi } from "vitest";
import { ADMIN_SETTINGS_PATHS } from "@/lib/auth/access";
import SettingsLayout from "./layout";

const state = vi.hoisted(() => ({
  role: "user" as "user" | "admin" | "auditor",
  path: "/settings/profile",
  notFound: vi.fn(() => {
    throw new Error("NEXT_HTTP_ERROR_FALLBACK;404");
  }),
}));
vi.mock("@/providers/auth-provider", () => ({
  useAuth: () => ({ user: { id: "me", role: state.role }, isRestoringSession: false }),
}));
vi.mock("next/navigation", () => ({
  usePathname: () => state.path,
  notFound: state.notFound,
}));
vi.mock("@/components/layout/page-header", () => ({ PageHeader: () => null }));

function renderLayout() {
  return render(
    <SettingsLayout>
      <p>settings body</p>
    </SettingsLayout>
  );
}

beforeEach(() => {
  state.role = "user";
  state.path = "/settings/profile";
  state.notFound.mockClear();
});

describe("SettingsLayout", () => {
  test("a member keeps the shared pages and the nav lists no admin page", () => {
    renderLayout();
    expect(screen.getByText("settings body")).toBeTruthy();
    const hrefs = screen.getAllByRole("link").map((a) => a.getAttribute("href"));
    for (const p of ADMIN_SETTINGS_PATHS) expect(hrefs).not.toContain(p);
    expect(hrefs).toContain("/settings/notifications");
  });

  test.each([...ADMIN_SETTINGS_PATHS])("%s is a 404 for a member and an auditor", (path) => {
    state.path = path;
    for (const role of ["user", "auditor"] as const) {
      state.role = role;
      expect(() => renderLayout()).toThrow(/404/);
    }
  });

  test("an admin sees the pages and the nav entries", () => {
    state.role = "admin";
    state.path = "/settings/general";
    renderLayout();
    expect(screen.getByText("settings body")).toBeTruthy();
    const hrefs = screen.getAllByRole("link").map((a) => a.getAttribute("href"));
    for (const p of ADMIN_SETTINGS_PATHS) expect(hrefs).toContain(p);
  });
});
