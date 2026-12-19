import { useEffect, useState } from "react";
import { McpConnectionsPanel } from "../components/McpConnectionsPanel";
import { EmptyState, LoadingState } from "../components/StateViews";

interface NotificationItem {
  id: string;
  title: string;
  body: string;
  is_read: boolean;
}

export function NotificationsPage() {
  const [loading, setLoading] = useState(true);
  const [items, setItems] = useState<NotificationItem[]>([]);

  useEffect(() => {
    fetch("/api/v1/notifications", { credentials: "include" })
      .then((r) => (r.ok ? r.json() : []))
      .then((data: NotificationItem[]) => setItems(data))
      .finally(() => setLoading(false));
  }, []);

  if (loading) {
    return (
      <section className="page-container">
        <h1>Notifikasi &amp; Pengaturan</h1>
        <LoadingState />
      </section>
    );
  }

  return (
    <section className="page-container">
      <h1>Notifikasi &amp; Pengaturan</h1>
      {items.length === 0 ? (
        <EmptyState
          title="Kotak notifikasi kosong"
          description="Pengingat diary, komentar, dan @mention akan tampil di sini."
        />
      ) : (
        <ul>
          {items.map((n) => (
            <li key={n.id}>
              <strong>{n.title}</strong> — {n.body}
            </li>
          ))}
        </ul>
      )}
      <McpConnectionsPanel />
    </section>
  );
}
