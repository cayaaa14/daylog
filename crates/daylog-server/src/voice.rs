use std::collections::HashMap;
use std::future::Future;
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::{Arc, Mutex};

use axum::{
    extract::State,
    http::{HeaderMap, StatusCode},
    response::{IntoResponse, Response},
    routing::post,
    Json, Router,
};
use chrono::{NaiveDate, Utc};
use serde::{Deserialize, Serialize};
use thiserror::Error;
use uuid::Uuid;

#[derive(Debug, Error)]
pub enum SttError {
    #[error("STT provider unavailable: {0}")]
    ProviderUnavailable(String),
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SttResult {
    pub transcript: String,
    pub detected_languages: Vec<String>,
}

pub trait SttProvider: Send + Sync + 'static {
    fn transcribe<'a>(
        &'a self,
        temp_audio_path: &'a Path,
        mime_type: &'a str,
        language_hint: &'a str,
    ) -> Pin<Box<dyn Future<Output = Result<SttResult, SttError>> + Send + 'a>>;
}

#[derive(Debug, Error)]
pub enum VoiceApiError {
    #[error("unauthorized")]
    Unauthorized,
    #[error("invalid audio request: {0}")]
    InvalidRequest(String),
    #[error("daily voice quota exceeded: {0}")]
    QuotaExceeded(String),
    #[error("Transkripsi gagal. Coba ulang atau ketik catatan secara manual.")]
    ProviderUnavailable,
    #[error("internal I/O error: {0}")]
    Io(#[from] std::io::Error),
}

impl IntoResponse for VoiceApiError {
    fn into_response(self) -> Response {
        let (status, msg) = match &self {
            Self::Unauthorized => (StatusCode::UNAUTHORIZED, self.to_string()),
            Self::InvalidRequest(_) => (StatusCode::BAD_REQUEST, self.to_string()),
            Self::QuotaExceeded(_) => (StatusCode::TOO_MANY_REQUESTS, self.to_string()),
            Self::ProviderUnavailable => (StatusCode::SERVICE_UNAVAILABLE, self.to_string()),
            Self::Io(_) => (StatusCode::INTERNAL_SERVER_ERROR, self.to_string()),
        };
        (status, Json(serde_json::json!({ "error": msg }))).into_response()
    }
}

#[derive(Debug, Clone)]
pub struct VoiceConfig {
    pub temp_dir: PathBuf,
    pub max_clip_seconds: u32,
    pub daily_quota_seconds: u32,
}

impl Default for VoiceConfig {
    fn default() -> Self {
        Self {
            temp_dir: std::env::temp_dir().join("daylog-voice-tmp"),
            max_clip_seconds: 180,
            daily_quota_seconds: 900,
        }
    }
}

#[derive(Debug, Clone, Deserialize)]
pub struct TranscribeRequest {
    pub mime_type: String,
    pub duration_seconds: u32,
    pub audio_base64: String,
    #[serde(default = "default_lang_hint")]
    pub language_hint: String,
}

fn default_lang_hint() -> String {
    "id-en".to_string()
}

#[derive(Debug, Clone, Serialize)]
pub struct TranscribeResponse {
    pub transcript: String,
    pub detected_languages: Vec<String>,
    pub audio_retained: bool,
    pub remaining_daily_seconds: u32,
}

/// RAII guard guaranteeing immediate deletion of temporary audio files
/// on both successful completion and error paths (zero audio retention).
struct TempAudioGuard {
    path: PathBuf,
}

impl Drop for TempAudioGuard {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.path);
    }
}

#[derive(Clone)]
pub struct VoiceService {
    provider: Arc<dyn SttProvider>,
    config: VoiceConfig,
    daily_usage: Arc<Mutex<HashMap<(Uuid, NaiveDate), u32>>>,
}

impl VoiceService {
    pub fn new(provider: Arc<dyn SttProvider>, config: VoiceConfig) -> Self {
        Self {
            provider,
            config,
            daily_usage: Arc::new(Mutex::new(HashMap::new())),
        }
    }
}

pub fn voice_router(service: VoiceService) -> Router {
    Router::new()
        .route("/api/v1/voice/transcribe", post(handle_transcribe))
        .with_state(service)
}

fn is_supported_mime(mime: &str) -> bool {
    matches!(
        mime.trim().to_ascii_lowercase().as_str(),
        "audio/webm" | "audio/webm;codecs=opus" | "audio/mp4" | "audio/m4a" | "audio/aac"
    )
}

fn extract_actor_id(headers: &HeaderMap) -> Result<Uuid, VoiceApiError> {
    let raw = headers
        .get("x-user-id")
        .and_then(|v| v.to_str().ok())
        .ok_or(VoiceApiError::Unauthorized)?;
    Uuid::parse_str(raw.trim()).map_err(|_| VoiceApiError::Unauthorized)
}

async fn handle_transcribe(
    State(service): State<VoiceService>,
    headers: HeaderMap,
    Json(req): Json<TranscribeRequest>,
) -> Result<Json<TranscribeResponse>, VoiceApiError> {
    let actor_id = extract_actor_id(&headers)?;

    if !is_supported_mime(&req.mime_type) {
        return Err(VoiceApiError::InvalidRequest(
            "supported formats are WebM/Opus and M4A/AAC".to_string(),
        ));
    }
    if req.duration_seconds == 0 || req.duration_seconds > service.config.max_clip_seconds {
        return Err(VoiceApiError::InvalidRequest(format!(
            "clip duration must be between 1 and {} seconds",
            service.config.max_clip_seconds
        )));
    }
    if req.audio_base64.trim().is_empty() {
        return Err(VoiceApiError::InvalidRequest(
            "audio payload cannot be empty".to_string(),
        ));
    }

    let today = Utc::now().date_naive();
    let remaining_after = {
        let mut usage = service.daily_usage.lock().expect("quota mutex");
        let entry = usage.entry((actor_id, today)).or_insert(0);
        if *entry + req.duration_seconds > service.config.daily_quota_seconds {
            return Err(VoiceApiError::QuotaExceeded(format!(
                "daily limit is {} seconds",
                service.config.daily_quota_seconds
            )));
        }
        *entry += req.duration_seconds;
        service.config.daily_quota_seconds - *entry
    };

    std::fs::create_dir_all(&service.config.temp_dir)?;
    let ext = if req.mime_type.to_ascii_lowercase().contains("webm") {
        "webm"
    } else {
        "m4a"
    };
    let temp_path = service
        .config
        .temp_dir
        .join(format!("{}.{ext}", Uuid::new_v4()));

    // Write temporary clip guarded by RAII Drop cleanup.
    std::fs::write(&temp_path, req.audio_base64.as_bytes())?;
    let _guard = TempAudioGuard {
        path: temp_path.clone(),
    };

    let result = service
        .provider
        .transcribe(&temp_path, &req.mime_type, &req.language_hint)
        .await
        .map_err(|_| VoiceApiError::ProviderUnavailable)?;

    Ok(Json(TranscribeResponse {
        transcript: result.transcript,
        detected_languages: result.detected_languages,
        audio_retained: false,
        remaining_daily_seconds: remaining_after,
    }))
}
