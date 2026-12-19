import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";
import { AdminConsolePage } from "../pages/AdminConsolePage";

describe("Identity Mode 2 Migration Wizard (Issue #24)", () => {
  afterEach(() => {
    vi.restoreAllMocks();
  });

  it("runs dry-run mapping check and executes migration cleanly when no conflicts exist", async () => {
    const fetchMock = vi.spyOn(globalThis, "fetch").mockImplementation(async (input) => {
      const url = String(input);
      if (url.endsWith("/api/v1/admin/idp/migration/dry-run")) {
        return new Response(
          JSON.stringify({ matched_users: 5, conflicts: [], can_commit: true }),
          { status: 200 },
        );
      }
      if (url.endsWith("/api/v1/admin/idp/migration/execute")) {
        return new Response(
          JSON.stringify({ identity_mode: "external_idp", migrated_count: 5 }),
          { status: 200 },
        );
      }
      return new Response("{}", { status: 404 });
    });

    render(<AdminConsolePage />);

    fireEvent.click(screen.getByRole("tab", { name: /migrasi mode identitas/i }));
    fireEvent.click(screen.getByRole("button", { name: /jalankan dry-run/i }));

    await waitFor(() => {
      expect(screen.getByText(/5 pengguna cocok/i)).toBeInTheDocument();
    });

    fireEvent.click(screen.getByRole("button", { name: /eksekusi migrasi/i }));
    await waitFor(() => {
      expect(screen.getByText(/migrasi berhasil/i)).toBeInTheDocument();
    });

    expect(fetchMock).toHaveBeenCalledTimes(2);
  });
});
