import { render, screen } from "@testing-library/react";
import { beforeEach, describe, expect, test, vi } from "vitest";
import NotificationsPage from "./page";

const state = vi.hoisted(() => ({ admin: false, tab: "broadcasts" as string | null }));

vi.mock("@/lib/hooks/use-has-role", () => ({ useHasRole: () => state.admin }));
vi.mock("next/navigation", () => ({
  useRouter: () => ({ replace: vi.fn() }),
  useSearchParams: () => ({ get: () => state.tab }),
}));
vi.mock("@tanstack/react-query", () => ({
  useMutation: () => ({ mutate: vi.fn(), isPending: false }),
  useQueryClient: () => ({}),
}));
vi.mock("@/lib/notifications/use-unread", () => ({ useUnreadCounts: () => ({ data: undefined }) }));
vi.mock("@/components/layout/page-header", () => ({
  PageHeader: ({ actions }: { actions?: React.ReactNode }) => <div>{actions}</div>,
}));
vi.mock("@/components/notifications/notification-list", () => ({ NotificationList: () => <p>member list</p> }));
vi.mock("@/components/notifications/broadcast-panel", () => ({ BroadcastPanel: () => <p>broadcast panel</p> }));

beforeEach(() => {
  state.admin = false;
  state.tab = "broadcasts";
});

describe("Notifications page: Broadcasts tab", () => {
  test("is absent from the DOM for a non-admin, and ?tab=broadcasts falls back to the member list", () => {
    render(<NotificationsPage />);
    expect(screen.queryByRole("tab", { name: /Broadcasts/ })).toBeNull();
    expect(screen.queryByText("broadcast panel")).toBeNull();
    expect(screen.getByText("member list")).toBeTruthy();
  });

  test("is present for an admin and mounts the panel", () => {
    state.admin = true;
    render(<NotificationsPage />);
    expect(screen.getByRole("tab", { name: /Broadcasts/ })).toBeTruthy();
    expect(screen.getByText("broadcast panel")).toBeTruthy();
  });
});
