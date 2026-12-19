import { useState } from "react";
import { ErrorState, SuccessState } from "./StateViews";

interface DryRunResult {
  matched_users: number;
  conflicts: string[];
  can_commit: boolean;
}

export function IdentityMigrationWizard() {
  const [targetMode, setTargetMode] = useState<"external_idp" | "standalone" | "nusawork">(
    "external_idp",
  );
  const [dryRun, setDryRun] = useState<DryRunResult | null>(null);
  const [statusMessage, setStatusMessage] = useState<string | null>(null);
  const [errorMessage, setErrorMessage] = useState<string | null>(null);

  async function runDryRun() {
    setStatusMessage(null);
    setErrorMessage(null);
    try {
      const resp = await fetch("/api/v1/admin/idp/migration/dry-run", {
        method: "POST",
        credentials: "include",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ mappings: [] }),
      });
      if (!resp.ok) throw new Error("Gagal menjalankan dry-run migrasi.");
      const data = (await resp.json()) as DryRunResult;
      setDryRun(data);
    } catch (err) {
      setErrorMessage(err instanceof Error ? err.message : "Gagal menjalankan dry-run migrasi.");
    }
  }

  async function executeMigration() {
    setStatusMessage(null);
    setErrorMessage(null);
    try {
      const resp = await fetch("/api/v1/admin/idp/migration/execute", {
        method: "POST",
        credentials: "include",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ target_mode: targetMode, mappings: [] }),
      });
      if (!resp.ok) throw new Error("Migrasi gagal dan otomatis di-rollback.");
      setStatusMessage("Migrasi berhasil dijalankan tanpa mengubah user_id internal.");
    } catch (err) {
      setErrorMessage(err instanceof Error ? err.message : "Migrasi gagal.");
    }
  }

  return (
    <div>
      <p>
        Pindahkan mode identitas (OIDC / SAML / SCIM 2.0) secara atomik dengan dry-run mapping dan
        rollback otomatis bila terjadi konflik.
      </p>

      {statusMessage && <SuccessState message={statusMessage} />}
      {errorMessage && <ErrorState message={errorMessage} />}

      <div className="form-group">
        <label htmlFor="target-identity-mode">Mode Target</label>
        <select
          id="target-identity-mode"
          value={targetMode}
          onChange={(e) =>
            setTargetMode(e.target.value as "external_idp" | "standalone" | "nusawork")
          }
        >
          <option value="external_idp">Mode 2: External IdP (OIDC/SAML/SCIM)</option>
          <option value="standalone">Mode 3: Standalone</option>
          <option value="nusawork">Mode 1: Nusawork</option>
        </select>
      </div>

      <div className="action-row">
        <button type="button" className="btn-secondary" onClick={() => void runDryRun()}>
          Jalankan Dry-Run
        </button>
        <button
          type="button"
          className="btn-primary"
          disabled={!dryRun?.can_commit}
          onClick={() => void executeMigration()}
        >
          Eksekusi Migrasi
        </button>
      </div>

      {dryRun && (
        <div className="state-box">
          <p>{dryRun.matched_users} pengguna cocok.</p>
          {dryRun.conflicts.length > 0 && (
            <ul>
              {dryRun.conflicts.map((c) => (
                <li key={c}>{c}</li>
              ))}
            </ul>
          )}
        </div>
      )}
    </div>
  );
}
