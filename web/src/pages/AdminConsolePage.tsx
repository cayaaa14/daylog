import { useState } from "react";
import { IdentityMigrationWizard } from "../components/IdentityMigrationWizard";

const TABS = [
  "Pengaturan Organisasi",
  "Migrasi Mode Identitas",
  "Tim & Role",
  "Integrasi & Replay Queue",
  "Kuota AI",
  "Audit Log (6 Kategori)",
] as const;

export function AdminConsolePage() {
  const [activeTab, setActiveTab] = useState<(typeof TABS)[number]>(TABS[0]);

  return (
    <section className="page-container">
      <h1>Admin Console</h1>

      <div role="tablist" aria-label="Menu Admin Console" className="action-row">
        {TABS.map((tab) => (
          <button
            key={tab}
            type="button"
            role="tab"
            aria-selected={activeTab === tab}
            className={activeTab === tab ? "btn-primary" : "btn-secondary"}
            onClick={() => setActiveTab(tab)}
          >
            {tab}
          </button>
        ))}
      </div>

      <section className="card" role="tabpanel" aria-label={activeTab}>
        <h2>{activeTab}</h2>
        {activeTab === "Migrasi Mode Identitas" ? (
          <IdentityMigrationWizard />
        ) : (
          <p>Kelola konfigurasi {activeTab.toLowerCase()} secara teraudit melalui API Admin.</p>
        )}
      </section>
    </section>
  );
}
