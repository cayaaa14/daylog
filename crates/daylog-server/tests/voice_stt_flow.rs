use std::future::Future;
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::{Arc, Mutex};

use axum::{
    body::{to_bytes, Body},
    http::{Request, StatusCode},
};
use daylog_server::voice::{
    voice_router, SttError, SttProvider, SttResult, VoiceConfig, VoiceService,
};
use tower::ServiceExt;
use uuid::Uuid;

struct MockSttProvider {
    should_fail: bool,
    observed_temp_path: Arc<Mutex<Option<PathBuf>>>,
}

impl SttProvider for MockSttProvider {
    fn transcribe<'a>(
        &'a self,
        temp_audio_path: &'a Path,
        _mime_type: &'a str,
        _language_hint: &'a str,
    ) -> Pin<Box<dyn Future<Output = Result<SttResult, SttError>> + Send + 'a>> {
        Box::pin(async move {
            assert!(
                temp_audio_path.exists(),
                "temp audio file must exist during transcription"
            );
            *self.observed_temp_path.lock().unwrap() = Some(temp_audio_path.to_path_buf());
            if self.should_fail {
                Err(SttError::ProviderUnavailable(
                    "mock stt upstream down".to_string(),
                ))
            } else {
                Ok(SttResult {
                    transcript: "Hari ini selesai deploy modul billing dan follow-up QA."
                        .to_string(),
                    detected_languages: vec!["id".to_string(), "en".to_string()],
                })
            }
        })
    }
}

#[tokio::test]
async fn deletes_temp_audio_file_immediately_after_successful_transcription() {
    let temp_dir = std::env::temp_dir().join(format!("daylog-voice-ok-{}", Uuid::new_v4()));
    let observed = Arc::new(Mutex::new(None));
    let service = VoiceService::new(
        Arc::new(MockSttProvider {
            should_fail: false,
            observed_temp_path: observed.clone(),
        }),
        VoiceConfig {
            temp_dir: temp_dir.clone(),
            ..VoiceConfig::default()
        },
    );
    let app = voice_router(service);

    let req = Request::builder()
        .method("POST")
        .uri("/api/v1/voice/transcribe")
        .header("content-type", "application/json")
        .header("x-user-id", Uuid::new_v4().to_string())
        .body(Body::from(
            serde_json::json!({
                "mime_type": "audio/webm",
                "duration_seconds": 45,
                "audio_base64": "T2dnUw==",
                "language_hint": "id-en"
            })
            .to_string(),
        ))
        .unwrap();

    let res = app.oneshot(req).await.unwrap();
    assert_eq!(res.status(), StatusCode::OK);
    let body = to_bytes(res.into_body(), usize::MAX).await.unwrap();
    let json: serde_json::Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(json["audio_retained"], false);
    assert!(json["transcript"]
        .as_str()
        .unwrap()
        .contains("deploy modul billing"));

    let path = observed.lock().unwrap().clone().expect("path observed");
    assert!(
        !path.exists(),
        "temp audio file must be deleted immediately after transcription"
    );
    let _ = std::fs::remove_dir_all(&temp_dir);
}

#[tokio::test]
async fn deletes_temp_audio_file_even_when_stt_provider_errors() {
    let temp_dir = std::env::temp_dir().join(format!("daylog-voice-err-{}", Uuid::new_v4()));
    let observed = Arc::new(Mutex::new(None));
    let service = VoiceService::new(
        Arc::new(MockSttProvider {
            should_fail: true,
            observed_temp_path: observed.clone(),
        }),
        VoiceConfig {
            temp_dir: temp_dir.clone(),
            ..VoiceConfig::default()
        },
    );
    let app = voice_router(service);

    let req = Request::builder()
        .method("POST")
        .uri("/api/v1/voice/transcribe")
        .header("content-type", "application/json")
        .header("x-user-id", Uuid::new_v4().to_string())
        .body(Body::from(
            serde_json::json!({
                "mime_type": "audio/mp4",
                "duration_seconds": 30,
                "audio_base64": "AAAA",
                "language_hint": "id-en"
            })
            .to_string(),
        ))
        .unwrap();

    let res = app.oneshot(req).await.unwrap();
    assert_eq!(res.status(), StatusCode::SERVICE_UNAVAILABLE);

    let path = observed.lock().unwrap().clone().expect("path observed");
    assert!(
        !path.exists(),
        "temp audio file must be deleted immediately on STT error"
    );
    let _ = std::fs::remove_dir_all(&temp_dir);
}

#[tokio::test]
async fn rejects_unsupported_mime_over_3_minutes_and_exceeded_daily_quota() {
    let temp_dir = std::env::temp_dir().join(format!("daylog-voice-lim-{}", Uuid::new_v4()));
    let service = VoiceService::new(
        Arc::new(MockSttProvider {
            should_fail: false,
            observed_temp_path: Arc::new(Mutex::new(None)),
        }),
        VoiceConfig {
            temp_dir: temp_dir.clone(),
            max_clip_seconds: 180,
            daily_quota_seconds: 120,
        },
    );
    let app = voice_router(service);
    let user_id = Uuid::new_v4().to_string();

    // Unsupported MIME type -> 400
    let bad_mime = Request::builder()
        .method("POST")
        .uri("/api/v1/voice/transcribe")
        .header("content-type", "application/json")
        .header("x-user-id", &user_id)
        .body(Body::from(
            serde_json::json!({
                "mime_type": "audio/wav",
                "duration_seconds": 10,
                "audio_base64": "AAAA"
            })
            .to_string(),
        ))
        .unwrap();
    assert_eq!(
        app.clone().oneshot(bad_mime).await.unwrap().status(),
        StatusCode::BAD_REQUEST
    );

    // Over 3 minutes -> 400
    let too_long = Request::builder()
        .method("POST")
        .uri("/api/v1/voice/transcribe")
        .header("content-type", "application/json")
        .header("x-user-id", &user_id)
        .body(Body::from(
            serde_json::json!({
                "mime_type": "audio/webm",
                "duration_seconds": 181,
                "audio_base64": "AAAA"
            })
            .to_string(),
        ))
        .unwrap();
    assert_eq!(
        app.clone().oneshot(too_long).await.unwrap().status(),
        StatusCode::BAD_REQUEST
    );

    // Within quota (90s) -> 200
    let ok_req = Request::builder()
        .method("POST")
        .uri("/api/v1/voice/transcribe")
        .header("content-type", "application/json")
        .header("x-user-id", &user_id)
        .body(Body::from(
            serde_json::json!({
                "mime_type": "audio/webm",
                "duration_seconds": 90,
                "audio_base64": "AAAA"
            })
            .to_string(),
        ))
        .unwrap();
    assert_eq!(
        app.clone().oneshot(ok_req).await.unwrap().status(),
        StatusCode::OK
    );

    // Exceeds daily quota (90 + 40 > 120) -> 429
    let over_quota = Request::builder()
        .method("POST")
        .uri("/api/v1/voice/transcribe")
        .header("content-type", "application/json")
        .header("x-user-id", &user_id)
        .body(Body::from(
            serde_json::json!({
                "mime_type": "audio/webm",
                "duration_seconds": 40,
                "audio_base64": "AAAA"
            })
            .to_string(),
        ))
        .unwrap();
    assert_eq!(
        app.oneshot(over_quota).await.unwrap().status(),
        StatusCode::TOO_MANY_REQUESTS
    );

    let _ = std::fs::remove_dir_all(&temp_dir);
}
