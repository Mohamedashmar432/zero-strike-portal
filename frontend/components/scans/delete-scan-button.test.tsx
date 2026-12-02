import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import { afterEach, describe, expect, test, vi } from "vitest";
import { deleteScan } from "@/lib/api/scans";
import { DeleteScanButton } from "./delete-scan-button";

const auth = vi.hoisted(() => ({ role: "admin" }));
vi.mock("@/providers/auth-provider", () => ({ useAuth: () => ({ user: { role: auth.role } }) }));
vi.mock("@/lib/api/scans", () => ({ deleteScan: vi.fn().mockResolvedValue(undefined) }));
vi.mock("sonner", () => ({ toast: { success: vi.fn(), error: vi.fn() } }));

const scan = { id: "s1", project_id: "p1", status: "pending" as const, scan_type: "cicd" as const, branch: "main" };

function renderButton(onDeleted = vi.fn()) {
  const client = new QueryClient();
  render(
    <QueryClientProvider client={client}>
      <DeleteScanButton scan={scan} onDeleted={onDeleted} />
    </QueryClientProvider>
  );
  return onDeleted;
}

describe("DeleteScanButton", () => {
  afterEach(() => {
    vi.clearAllMocks();
    auth.role = "admin";
  });

  test("renders nothing for anyone but a portal admin", () => {
    auth.role = "user";
    renderButton();
    expect(screen.queryByRole("button", { name: /delete scan/i })).toBeNull();
  });

  test("an admin confirms, the scan is deleted, and the caller is told", async () => {
    const onDeleted = renderButton();
    fireEvent.click(screen.getByRole("button", { name: /delete scan/i }));
    expect(screen.getByText(/pending CI\/CD scan of main/)).toBeTruthy();
    expect(deleteScan).not.toHaveBeenCalled(); // nothing happens before the confirm
    fireEvent.click(screen.getAllByRole("button", { name: /delete scan/i }).at(-1)!);
    await waitFor(() => expect(onDeleted).toHaveBeenCalled());
    expect(deleteScan).toHaveBeenCalledWith("s1");
  });
});
