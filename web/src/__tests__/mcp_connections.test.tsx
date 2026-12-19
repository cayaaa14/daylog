import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";
import { NotificationsPage } from "../pages/NotificationsPage";

describe("MCP Connections Revocation UI (Issue #23)", () => {
  afterEach(() => {
    vi.restoreAllMocks();
  });

  it("lists connected MCP client and revokes access token on button click", async () => {
    const fetchMock = vi.spyOn(globalThis, "fetch").mockImplementation(async (input, init) => {
      const url = String(input);
      if (url.endsWith("/api/v1/notifications")) {
        return new Response(JSON.stringify([]), { status: 200 });
      }
      if (url.endsWith("/api/v1/mcp/connections") && (!init?.method || init.method === "GET")) {
        return new Response(
          JSON.stringify([{ client_id: "claude-desktop", scopes: ["diary:read", "diary:write"] }]),
          { status: 200 },
        );
      }
      if (url.endsWith("/api/v1/mcp/connections") && init?.method === "DELETE") {
        return new Response(null, { status: 204 });
      }
      return new Response("{}", { status: 404 });
    });

    render(<NotificationsPage />);

    expect(await screen.findByText(/claude-desktop/i)).toBeInTheDocument();
    fireEvent.click(screen.getByRole("button", { name: /cabut koneksi mcp/i }));

    await waitFor(() => {
      expect(screen.getByText(/koneksi mcp dicabut/i)).toBeInTheDocument();
    });

    const delCall = fetchMock.mock.calls.find(
      ([url, init]) => String(url).endsWith("/api/v1/mcp/connections") && init?.method === "DELETE",
    );
    expect(delCall).toBeTruthy();
  });
});
