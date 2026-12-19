import { useEffect, useState, type FormEvent } from "react";
import {
  fetchActivityItems,
  fetchSalesContext,
  requestAiWriting,
  saveDiaryDraft,
  type ActivityItemDto,
  type AiWritingResponse,
  type SalesContextDto,
} from "../api/diary";
import { loginWithNik } from "../api/client";
import { useAuth } from "../auth/AuthContext";
import { RichTextToolbar } from "../components/RichTextEditor";
import { ErrorState, SuccessState } from "../components/StateViews";
import { VoiceRecorderPanel } from "../components/VoiceRecorderPanel";
import { clearLocalDraft, loadLocalDraft, saveLocalDraft } from "../diary/draftStore";

const TEMPLATES: Record<string, string> = {
  Umum: "Selesai:\n- \n\nSedang Dikerjakan:\n- \n\nRencana:\n- \n\nKendala:\n- ",
  Engineering:
    "Selesai:\n- PR/Issue:\n\nSedang Dikerjakan:\n- \n\nRencana:\n- \n\nKendala:\n- ",
  Sales:
    "Prospek Dihubungi:\n- \n\nFollow-up:\n- \n\nRencana 7 Hari:\n- \n\nKendala:\n- ",
};

function todayIso(): string {
  return new Date().toISOString().slice(0, 10);
}

export function TodayDiaryPage() {
  const { user, setUser } = useAuth();
  const [entryDate, setEntryDate] = useState<string>(() => todayIso());
  const [currentDate] = useState<string>(() => todayIso());
  const [content, setContent] = useState<string>(() => loadLocalDraft(todayIso())?.contentHtml ?? "");
  const [version, setVersion] = useState<number>(() => loadLocalDraft(todayIso())?.version ?? 1);
  const [templateName, setTemplateName] = useState<string>("Bebas");
  const [statusMessage, setStatusMessage] = useState<string | null>(null);
  const [offlineBanner, setOfflineBanner] = useState<boolean>(false);

  // 401 re-login modal state
  const [showReloginModal, setShowReloginModal] = useState(false);
  const [reloginNik, setReloginNik] = useState(user?.employee_code ?? "");
  const [reloginPassword, setReloginPassword] = useState("");
  const [reloginError, setReloginError] = useState<string | null>(null);

  // 409 conflict dialog state
  const [conflict, setConflict] = useState<{
    serverVersion: number;
    serverContentHtml: string;
  } | null>(null);

  // Side panels
  const [activities, setActivities] = useState<ActivityItemDto[]>([]);
  const [salesContext, setSalesContext] = useState<SalesContextDto>({
    leads: [],
    activities: [],
    upcoming_plans: [],
  });

  // Collaboration state
  const [tags, setTags] = useState<string[]>([]);
  const [tagInput, setTagInput] = useState("");
  const [comments, setComments] = useState<Array<{ id: string; text: string }>>([]);
  const [commentInput, setCommentInput] = useState("");
  const [reactionCount, setReactionCount] = useState(0);

  // AI Writing Assistant state (human-in-the-loop)
  const [aiPreview, setAiPreview] = useState<AiWritingResponse | null>(null);
  const [aiError, setAiError] = useState<string | null>(null);
  const [aiEditing, setAiEditing] = useState(false);
  const [aiEditedText, setAiEditedText] = useState("");

  useEffect(() => {
    void fetchActivityItems(entryDate).then(setActivities);
    if (user?.employee_code) {
      void fetchSalesContext(user.employee_code).then(setSalesContext);
    }
  }, [entryDate, user?.employee_code]);

  // Persist local draft immediately on every edit
  function updateContent(next: string) {
    setContent(next);
    saveLocalDraft(entryDate, next, version);
  }

  async function handleSaveDraft() {
    setStatusMessage(null);
    saveLocalDraft(entryDate, content, version);

    const res = await saveDiaryDraft({
      entryDate,
      contentHtml: content,
      expectedVersion: version,
    });

    if (res.kind === "saved") {
      const nextVersion = res.version ?? version + 1;
      setVersion(nextVersion);
      setOfflineBanner(false);
      clearLocalDraft(entryDate);
      setStatusMessage("Draft tersimpan.");
    } else if (res.kind === "offline") {
      setOfflineBanner(true);
    } else if (res.kind === "unauthorized") {
      setShowReloginModal(true);
    } else if (res.kind === "conflict") {
      setConflict({
        serverVersion: res.serverVersion ?? version + 1,
        serverContentHtml: res.serverContentHtml ?? "",
      });
    } else {
      setStatusMessage(res.message ?? "Gagal menyimpan draft.");
    }
  }

  // Periodic autosave every 30s
  useEffect(() => {
    const id = window.setInterval(() => {
      if (content.trim().length > 0) {
        void handleSaveDraft();
      }
    }, 30_000);
    return () => window.clearInterval(id);
  });

  async function handleRelogin(e: FormEvent) {
    e.preventDefault();
    setReloginError(null);
    try {
      const refreshedUser = await loginWithNik(reloginNik.trim(), reloginPassword);
      setUser(refreshedUser);
      setShowReloginModal(false);
      setReloginPassword("");
      await handleSaveDraft();
    } catch (err) {
      setReloginError(err instanceof Error ? err.message : "Login ulang gagal.");
    }
  }

  async function handleAiAction(
    action: "polish_notes" | "format_four_sections" | "draft_from_activities",
  ) {
    setAiError(null);
    setAiPreview(null);
    setAiEditing(false);
    const res = await requestAiWriting({ action, entryDate, draftText: content });
    if (res.kind === "ok") {
      setAiPreview(res.data);
      setAiEditedText(res.data.content);
    } else if (res.kind === "unavailable") {
      setAiError("Layanan AI sedang tidak tersedia. Anda tetap dapat menulis secara manual.");
    } else if (res.kind === "quota") {
      setAiError("Kuota penggunaan AI hari ini telah tercapai.");
    } else {
      setAiError(res.message);
    }
  }

  function applyTemplate(name: string) {
    setTemplateName(name);
    if (TEMPLATES[name]) {
      updateContent(TEMPLATES[name]);
    }
  }

  return (
    <section className="page-container diary-grid">
      <div className="diary-main">
        <h1>Daylog Hari Ini</h1>
        <p className="subtitle">Tanggal entri: {entryDate}</p>

        {entryDate < currentDate && (
          <div role="status" className="state-box state-loading">
            Hari telah berganti. Anda masih mengedit diary tanggal {entryDate}.{" "}
            <button type="button" className="btn-secondary" onClick={() => setEntryDate(currentDate)}>
              Pindah ke Hari Ini
            </button>
          </div>
        )}

        {offlineBanner && (
          <div role="alert" className="state-box state-warning">
            Koneksi terputus. Perubahan disimpan sementara di perangkat ini.
          </div>
        )}

        {statusMessage && <SuccessState message={statusMessage} />}

        <div className="template-row">
          <label htmlFor="template-select">Template Departemen</label>
          <select
            id="template-select"
            value={templateName}
            onChange={(e) => applyTemplate(e.target.value)}
          >
            <option value="Bebas">Mode Bebas</option>
            <option value="Umum">Umum (4 Bagian)</option>
            <option value="Engineering">Engineering</option>
            <option value="Sales">Sales</option>
          </select>
        </div>

        <RichTextToolbar content={content} onApplyHtml={updateContent} />

        <label htmlFor="diary-textarea">Isi Diary</label>
        <textarea
          id="diary-textarea"
          className="diary-textarea"
          rows={10}
          value={content}
          onChange={(e) => updateContent(e.target.value)}
          placeholder="Tulis progres hari ini (gunakan @nama untuk mention)..."
        />

        <div className="action-row">
          <button type="button" className="btn-primary" onClick={() => void handleSaveDraft()}>
            Simpan Draft
          </button>
          <button
            type="button"
            className="btn-secondary"
            onClick={() => void handleAiAction("polish_notes")}
          >
            Rapikan dengan AI
          </button>
          <button
            type="button"
            className="btn-secondary"
            onClick={() => void handleAiAction("format_four_sections")}
          >
            Format 4 Bagian
          </button>
          <button
            type="button"
            className="btn-secondary"
            onClick={() => void handleAiAction("draft_from_activities")}
          >
            Buat Draft dari Aktivitas
          </button>
        </div>

        <VoiceRecorderPanel
          onApplyTranscript={(transcript) =>
            updateContent(content ? `${content}\n${transcript}` : transcript)
          }
        />

        {aiError && <ErrorState message={aiError} />}

        {aiPreview && (
          <section className="ai-preview-box" aria-label="Preview AI Writing Assistant">
            <span className="ai-badge">{aiPreview.label}</span>
            {aiEditing ? (
              <textarea
                aria-label="Sunting hasil AI"
                className="diary-textarea"
                rows={5}
                value={aiEditedText}
                onChange={(e) => setAiEditedText(e.target.value)}
              />
            ) : (
              <p>{aiPreview.content}</p>
            )}
            <div className="action-row">
              <button
                type="button"
                className="btn-primary"
                onClick={() => {
                  updateContent(aiEditing ? aiEditedText : aiPreview.content);
                  setAiPreview(null);
                  setAiEditing(false);
                }}
              >
                Terapkan
              </button>
              <button type="button" className="btn-secondary" onClick={() => setAiEditing(true)}>
                Sunting
              </button>
              <button
                type="button"
                className="btn-secondary"
                onClick={() => {
                  setAiPreview(null);
                  setAiEditing(false);
                }}
              >
                Tolak
              </button>
            </div>
          </section>
        )}

        <section className="collab-section" aria-label="Kolaborasi Diary">
          <h2>Tag, Komentar &amp; Reaksi</h2>
          <div className="action-row">
            <input
              aria-label="Tambah tag"
              value={tagInput}
              onChange={(e) => setTagInput(e.target.value)}
              placeholder="Tambah tag..."
            />
            <button
              type="button"
              className="btn-secondary"
              onClick={() => {
                if (tagInput.trim()) {
                  setTags((prev) => [...prev, tagInput.trim()]);
                  setTagInput("");
                }
              }}
            >
              Tambah Tag
            </button>
            <button
              type="button"
              className="btn-secondary"
              onClick={() => setReactionCount((c) => c + 1)}
            >
              Apresiasi ({reactionCount})
            </button>
          </div>
          {tags.length > 0 && <p>Tag: {tags.join(", ")}</p>}

          <div className="action-row">
            <input
              aria-label="Tulis komentar"
              value={commentInput}
              onChange={(e) => setCommentInput(e.target.value)}
              placeholder="Tulis komentar atau @mention..."
            />
            <button
              type="button"
              className="btn-secondary"
              onClick={() => {
                if (commentInput.trim()) {
                  setComments((prev) => [
                    ...prev,
                    { id: String(Date.now()), text: commentInput.trim() },
                  ]);
                  setCommentInput("");
                }
              }}
            >
              Kirim Komentar
            </button>
          </div>
          {comments.map((c) => (
            <p key={c.id}>{c.text}</p>
          ))}
        </section>
      </div>

      <aside className="diary-sidebar">
        <section className="card" aria-label="Activity Items">
          <h2>Activity Items</h2>
          {activities.length === 0 ? (
            <p>Belum ada aktivitas integrasi hari ini.</p>
          ) : (
            <ul>
              {activities
                .filter((a) => !a.is_hidden_by_user)
                .map((item) => (
                  <li key={item.id}>
                    <strong>{item.title}</strong>
                    {item.is_late && <span> (Diterima terlambat)</span>}
                    <div className="action-row">
                      <button
                        type="button"
                        className="btn-secondary"
                        onClick={() => updateContent(`${content}\n- ${item.title}`.trim())}
                      >
                        Tarik ke Diary
                      </button>
                      <button
                        type="button"
                        className="btn-secondary"
                        onClick={() =>
                          setActivities((prev) =>
                            prev.map((a) =>
                              a.id === item.id ? { ...a, is_hidden_by_user: true } : a,
                            ),
                          )
                        }
                      >
                        Sembunyikan
                      </button>
                    </div>
                  </li>
                ))}
            </ul>
          )}
        </section>

        <section className="card" aria-label="Konteks Sales 7 Hari">
          <h2>Konteks Sales (Read-Only, 7 Hari)</h2>
          <p>Prospek baru: {salesContext.leads.length}</p>
          <p>Log aktivitas: {salesContext.activities.length}</p>
          <p>Rencana 7 hari ke depan: {salesContext.upcoming_plans.length}</p>
        </section>
      </aside>

      {showReloginModal && (
        <div role="dialog" aria-label="Sesi Berakhir" className="modal-backdrop">
          <div className="card">
            <h2>Sesi Berakhir</h2>
            <p>Sesi Anda berakhir. Masuk kembali untuk menyimpan draft lokal Anda.</p>
            {reloginError && <ErrorState message={reloginError} />}
            <form onSubmit={handleRelogin} className="auth-form">
              <label htmlFor="relogin-nik">NIK</label>
              <input
                id="relogin-nik"
                value={reloginNik}
                onChange={(e) => setReloginNik(e.target.value)}
                required
              />
              <label htmlFor="relogin-password">Password</label>
              <input
                id="relogin-password"
                type="password"
                value={reloginPassword}
                onChange={(e) => setReloginPassword(e.target.value)}
                required
              />
              <button type="submit" className="btn-primary">
                Masuk Kembali
              </button>
            </form>
          </div>
        </div>
      )}

      {conflict && (
        <div role="dialog" aria-label="Konflik Versi" className="modal-backdrop">
          <div className="card">
            <h2>Konflik Versi</h2>
            <p>Daylog diperbarui dari perangkat lain. Bandingkan versi sebelum menyimpan.</p>
            <div>
              <strong>Versi Server (v{conflict.serverVersion}):</strong>
              <p>{conflict.serverContentHtml}</p>
            </div>
            <div>
              <strong>Draft Lokal Anda (v{version}):</strong>
              <p>{content}</p>
            </div>
            <div className="action-row">
              <button
                type="button"
                className="btn-secondary"
                onClick={() => {
                  setVersion(conflict.serverVersion);
                  updateContent(conflict.serverContentHtml);
                  setConflict(null);
                }}
              >
                Gunakan Versi Server
              </button>
              <button
                type="button"
                className="btn-primary"
                onClick={() => {
                  setVersion(conflict.serverVersion);
                  setConflict(null);
                }}
              >
                Timpa dengan Draft Saya
              </button>
            </div>
          </div>
        </div>
      )}
    </section>
  );
}
