import { useEffect, useState } from "react";
import { ErrorState, SuccessState } from "./StateViews";

interface McpConnection {
  client_id: string;
  scopes: string[];
}

export function McpConnectionsPanel() {
  const [connections, setConnections] = useState<McpConnection[]>([]);
  const [statusMessage, setStatusMessage] = useState<string | null>(null);
  const [errorMessage, setErrorMessage] = useState<string | null>(null);

  useEffect(() => {
    fetch("/api/v1/mcp/connections", { credentials: "include" })
      .then((r) => (r.ok ? r.json() : []))
      .then((data: McpConnection[]) => setConnections(Array.isArray(data) ? data : []))
      .catch(() => setConnections([]));
  }, []);

  async function handleRevokeAll() {
    setStatusMessage(null);
    setErrorMessage(null);
    try {
      const resp = await fetch("/api/v1/mcp/connections", {
        method: "DELETE",
        credentials: "include",
      });
      if (!resp.ok) throw new Error("Gagal mencabut koneksi MCP.");
      setConnections([]);
      setStatusMessage("Koneksi MCP dicabut.");
    } catch (err) {
      setErrorMessage(err instanceof Error ? err.message : "Gagal mencabut koneksi MCP.");
    }
  }

  return (
    <section className="card" aria-label="Koneksi Asisten AI (MCP)">
      <h2>Koneksi MCP (OAuth 2.1)</h2>
      {statusMessage && <SuccessState message={statusMessage} />}
      {errorMessage && <ErrorState message={errorMessage} />}

      {connections.length === 0 ? (
        <p>Belum ada koneksi asisten AI eksternal yang aktif.</p>
      ) : (
        <>
          <ul>
            {connections.map((c) => (
              <li key={c.client_id}>
                <strong>{c.client_id}</strong> — Scope: {c.scopes.join(", ")}
              </li>
            ))}
          </ul>
          <button type="button" className="btn-secondary" onClick={() => void handleRevokeAll()}>
            Cabut Koneksi MCP
          </button>
        </>
      )}
    </section>
  );
}
