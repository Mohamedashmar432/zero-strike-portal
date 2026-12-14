import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { render, screen, waitFor } from "@testing-library/react";
import { afterEach, describe, expect, test, vi } from "vitest";
import { listApiKeys } from "@/lib/api/api-keys";
import { ApiError } from "@/lib/api/client";
import { ProjectTokensTab } from "./project-tokens-tab";

vi.mock("sonner", () => ({ toast: { success: vi.fn(), error: vi.fn() } }));
vi.mock("@/lib/api/api-keys", () => ({ listApiKeys: vi.fn(), createApiKey: vi.fn(), revokeApiKey: vi.fn() }));

const NOTE = "Project tokens are visible to owners and admins.";

function mount(myRole: string | undefined) {
  // Default retry policy on purpose: the tab must supply its own retry predicate.
  const client = new QueryClient();
  render(
    <QueryClientProvider client={client}>
      <ProjectTokensTab projectId="p1" myRole={myRole} />
    </QueryClientProvider>
  );
}

afterEach(() => vi.clearAllMocks());

describe("Project Tokens tab", () => {
  test.each(["viewer", "auditor"])("%s: shows the note, never calls the endpoint, no Generate token", async (role) => {
    mount(role);
    expect(await screen.findByText(NOTE)).toBeTruthy();
    expect(listApiKeys).not.toHaveBeenCalled();
    expect(screen.queryByRole("button", { name: "Generate token" })).toBeNull();
  });

  test.each(["owner", "collaborator", "admin"])("%s: sees Generate token and the list", async (role) => {
    vi.mocked(listApiKeys).mockResolvedValue({ items: [], total: 0, page: 1, page_size: 20 } as never);
    mount(role);
    expect(await screen.findByRole("button", { name: "Generate token" })).toBeTruthy();
    await waitFor(() => expect(listApiKeys).toHaveBeenCalledTimes(1));
    expect(screen.queryByText(NOTE)).toBeNull();
  });

  test("a 403 is not retried and renders the note", async () => {
    vi.mocked(listApiKeys).mockRejectedValue(new ApiError(403, { detail: "no" }));
    mount("owner");
    expect(await screen.findByText(NOTE)).toBeTruthy();
    expect(listApiKeys).toHaveBeenCalledTimes(1);
  });
});
