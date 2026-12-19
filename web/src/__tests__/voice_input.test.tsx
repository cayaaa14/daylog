import { render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { http, HttpResponse } from "msw";
import { setupServer } from "msw/node";
import { MemoryRouter } from "react-router-dom";
import { afterAll, afterEach, beforeAll, describe, expect, it, vi } from "vitest";
import App from "../App";
import { AuthProvider } from "../auth/AuthContext";

const server = setupServer();

beforeAll(() => server.listen({ onUnhandledRequest: "bypass" }));
afterEach(() => {
  server.resetHandlers();
  window.localStorage.clear();
  vi.restoreAllMocks();
});
afterAll(() => server.close());

const MEMBER_USER = {
  id: "u-1",
  employee_code: "NIK-001",
  full_name: "Budi Santoso",
  email: "budi@example.com",
  roles: ["member" as const],
  onboarded: true,
};

function renderToday() {
  return render(
    <MemoryRouter initialEntries={["/today"]}>
      <AuthProvider initialUser={MEMBER_USER}>
        <App />
      </AuthProvider>
    </MemoryRouter>,
  );
}

describe("Voice Input STT (Issue #20)", () => {
  it("asks first-time privacy consent and falls back gracefully when microphone permission is denied", async () => {
    server.use(
      http.get("/api/v1/integrations/activities", () => HttpResponse.json({ items: [] })),
      http.get("/api/v1/integrations/context/sales/:nik", () =>
        HttpResponse.json({ leads: [], activities: [], upcoming_plans: [] }),
      ),
    );

    Object.defineProperty(navigator, "mediaDevices", {
      configurable: true,
      value: {
        getUserMedia: vi.fn().mockRejectedValue(new DOMException("Permission denied", "NotAllowedError")),
      },
    });

    const user = userEvent.setup();
    renderToday();

    await user.click(screen.getByRole("button", { name: /Rekam Suara/i }));
    expect(screen.getByRole("dialog", { name: /Persetujuan Privasi Suara/i })).toBeInTheDocument();

    await user.click(screen.getByRole("button", { name: /Setuju & Mulai Rekam/i }));
    await waitFor(() => {
      expect(
        screen.getByText(/Izin mikrofon ditolak\. Anda dapat mengetik catatan secara manual\./i),
      ).toBeInTheDocument();
    });
  });

  it("shows Edge Case #17 retry message when transcription fails and supports manual fallback", async () => {
    window.localStorage.setItem("daylog_voice_consent", "accepted");
    server.use(
      http.get("/api/v1/integrations/activities", () => HttpResponse.json({ items: [] })),
      http.get("/api/v1/integrations/context/sales/:nik", () =>
        HttpResponse.json({ leads: [], activities: [], upcoming_plans: [] }),
      ),
      http.post("/api/v1/voice/transcribe", () =>
        HttpResponse.json({ error: "unavailable" }, { status: 503 }),
      ),
    );

    const stopTrack = vi.fn();
    Object.defineProperty(navigator, "mediaDevices", {
      configurable: true,
      value: {
        getUserMedia: vi.fn().mockResolvedValue({
          getTracks: () => [{ stop: stopTrack }],
        }),
      },
    });

    const user = userEvent.setup();
    renderToday();

    await user.click(screen.getByRole("button", { name: /Rekam Suara/i }));
    await waitFor(() => {
      expect(screen.getByRole("button", { name: /Hentikan & Transkripsi/i })).toBeInTheDocument();
    });

    await user.click(screen.getByRole("button", { name: /Hentikan & Transkripsi/i }));
    await waitFor(() => {
      expect(
        screen.getByText(/Transkripsi gagal\. Coba ulang atau ketik catatan secara manual\./i),
      ).toBeInTheDocument();
    });

    // Retry button is available and succeeds once backend recovers
    server.use(
      http.post("/api/v1/voice/transcribe", () =>
        HttpResponse.json({
          transcript: "Selesai meeting sprint planning.",
          detected_languages: ["id", "en"],
          audio_retained: false,
        }),
      ),
    );
    await user.click(screen.getByRole("button", { name: /Coba Ulang Transkripsi/i }));
    await waitFor(() => {
      expect(screen.getByDisplayValue("Selesai meeting sprint planning.")).toBeInTheDocument();
    });
  });
});
