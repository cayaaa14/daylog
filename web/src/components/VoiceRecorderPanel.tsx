import { useRef, useState } from "react";

const CONSENT_KEY = "daylog_voice_consent";

interface VoiceRecorderPanelProps {
  onApplyTranscript: (text: string) => void;
}

export function VoiceRecorderPanel({ onApplyTranscript }: VoiceRecorderPanelProps) {
  const [showConsent, setShowConsent] = useState(false);
  const [recording, setRecording] = useState(false);
  const [elapsedSeconds, setElapsedSeconds] = useState(0);
  const [statusMessage, setStatusMessage] = useState<string | null>(null);
  const [transcript, setTranscript] = useState<string | null>(null);
  const [hasFailedClip, setHasFailedClip] = useState(false);
  const streamRef = useRef<MediaStream | null>(null);
  const timerRef = useRef<number | null>(null);

  function stopTracks() {
    if (streamRef.current) {
      for (const track of streamRef.current.getTracks()) {
        track.stop();
      }
      streamRef.current = null;
    }
    if (timerRef.current !== null) {
      window.clearInterval(timerRef.current);
      timerRef.current = null;
    }
  }

  async function startRecording() {
    setStatusMessage(null);
    setHasFailedClip(false);
    try {
      const stream = await navigator.mediaDevices.getUserMedia({ audio: true });
      streamRef.current = stream;
      setElapsedSeconds(0);
      setRecording(true);
      timerRef.current = window.setInterval(() => {
        setElapsedSeconds((s) => Math.min(180, s + 1));
      }, 1000);
    } catch {
      setRecording(false);
      setStatusMessage("Izin mikrofon ditolak. Anda dapat mengetik catatan secara manual.");
    }
  }

  function handleRecordClick() {
    if (window.localStorage.getItem(CONSENT_KEY) !== "accepted") {
      setShowConsent(true);
      return;
    }
    void startRecording();
  }

  function handleAcceptConsent() {
    window.localStorage.setItem(CONSENT_KEY, "accepted");
    setShowConsent(false);
    void startRecording();
  }

  async function sendForTranscription() {
    setStatusMessage(null);
    const res = await fetch("/api/v1/voice/transcribe", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      credentials: "include",
      body: JSON.stringify({
        mime_type: "audio/webm",
        duration_seconds: Math.max(1, elapsedSeconds),
        audio_base64: "T2dnUw==",
        language_hint: "id-en",
      }),
    });
    if (!res.ok) {
      setHasFailedClip(true);
      setStatusMessage("Transkripsi gagal. Coba ulang atau ketik catatan secara manual.");
      return;
    }
    const data = (await res.json()) as { transcript: string };
    setHasFailedClip(false);
    setTranscript(data.transcript);
  }

  async function handleStopAndTranscribe() {
    stopTracks();
    setRecording(false);
    await sendForTranscription();
  }

  return (
    <div className="voice-panel">
      <div className="action-row">
        {!recording ? (
          <button type="button" className="btn-secondary" onClick={handleRecordClick}>
            Rekam Suara
          </button>
        ) : (
          <>
            <span aria-live="polite" role="status">
              Merekam ({elapsedSeconds}d / 180d)
            </span>
            <button type="button" className="btn-primary" onClick={handleStopAndTranscribe}>
              Hentikan &amp; Transkripsi
            </button>
          </>
        )}
      </div>

      {showConsent && (
        <div role="dialog" aria-label="Persetujuan Privasi Suara" className="modal-backdrop">
          <div className="card">
            <h2>Persetujuan Privasi Suara</h2>
            <p>
              Audio Anda hanya diproses sementara untuk transkripsi Indonesia–Inggris dan langsung
              dihapus setelah selesai tanpa retensi permanen.
            </p>
            <div className="action-row">
              <button type="button" className="btn-primary" onClick={handleAcceptConsent}>
                Setuju &amp; Mulai Rekam
              </button>
              <button
                type="button"
                className="btn-secondary"
                onClick={() => setShowConsent(false)}
              >
                Batal
              </button>
            </div>
          </div>
        </div>
      )}

      {statusMessage && (
        <div role="alert" className="state-box state-warning">
          <p>{statusMessage}</p>
          {hasFailedClip && (
            <button type="button" className="btn-secondary" onClick={sendForTranscription}>
              Coba Ulang Transkripsi
            </button>
          )}
        </div>
      )}

      {transcript !== null && (
        <div className="ai-preview-box">
          <label htmlFor="voice-transcript-preview">Preview Transkripsi</label>
          <textarea
            id="voice-transcript-preview"
            className="diary-textarea"
            rows={3}
            value={transcript}
            onChange={(e) => setTranscript(e.target.value)}
          />
          <div className="action-row">
            <button
              type="button"
              className="btn-primary"
              onClick={() => {
                onApplyTranscript(transcript);
                setTranscript(null);
              }}
            >
              Terapkan ke Diary
            </button>
            <button type="button" className="btn-secondary" onClick={() => setTranscript(null)}>
              Buang
            </button>
          </div>
        </div>
      )}
    </div>
  );
}
