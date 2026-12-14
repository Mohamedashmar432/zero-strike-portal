import { render, screen } from "@testing-library/react";
import { beforeEach, describe, expect, test, vi } from "vitest";
import AdminLayout from "./layout";

const state = vi.hoisted(() => ({
  role: "user" as "user" | "admin" | "auditor",
  restoring: false,
  loaded: true,
  path: "/admin/users",
  notFound: vi.fn(() => {
    throw new Error("NEXT_HTTP_ERROR_FALLBACK;404");
  }),
}));
vi.mock("@/providers/auth-provider", () => ({
  useAuth: () => ({
    user: state.loaded ? { id: "me", role: state.role } : null,
    isRestoringSession: state.restoring,
  }),
}));
vi.mock("next/navigation", () => ({
  usePathname: () => state.path,
  notFound: state.notFound,
}));

function renderLayout() {
  return render(
    <AdminLayout>
      <p>admin page body</p>
    </AdminLayout>
  );
}

beforeEach(() => {
  state.role = "user";
  state.restoring = false;
  state.loaded = true;
  state.path = "/admin/users";
  state.notFound.mockClear();
});

describe("AdminLayout", () => {
  test("a member gets the 404, never an Admins-only page, and the page never mounts", () => {
    expect(() => renderLayout()).toThrow(/404/);
    expect(state.notFound).toHaveBeenCalled();
    expect(screen.queryByText("admin page body")).toBeNull();
    expect(screen.queryByText("Admins only")).toBeNull();
  });

  test("an admin gets the page", () => {
    state.role = "admin";
    renderLayout();
    expect(screen.getByText("admin page body")).toBeTruthy();
    expect(state.notFound).not.toHaveBeenCalled();
  });

  test("an auditor is refused everywhere but the audit log", () => {
    state.role = "auditor";
    expect(() => renderLayout()).toThrow(/404/);
    state.notFound.mockClear();
    state.path = "/admin/audit-log";
    renderLayout();
    expect(screen.getByText("admin page body")).toBeTruthy();
    expect(state.notFound).not.toHaveBeenCalled();
  });

  test("renders nothing (and no 404) while the session restores, so nothing flashes", () => {
    state.restoring = true;
    state.loaded = false;
    const { container } = renderLayout();
    expect(container.textContent).toBe("");
    expect(state.notFound).not.toHaveBeenCalled();
  });
});
