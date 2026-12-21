use std::sync::Arc;

use axum::{
    body::{to_bytes, Body},
    http::{Request, StatusCode},
};
use chrono::NaiveDate;
use daylog_integrations::ai_provider::{AiProviderConfig, AiVendor, HttpAiProvider};
use daylog_server::ai_phase2::{ai_phase2_router, AiPhase2Config, AiPhase2Service};
use sqlx::PgPool;
use tower::ServiceExt;
use uuid::Uuid;
use wiremock::matchers::{method, path};
use wiremock::{Mock, MockServer, ResponseTemplate};

async fn seed_user(pool: &PgPool, emp_code: &str, name: &str, branch_id: Uuid) -> Uuid {
    sqlx::query(
        r#"
        INSERT INTO organizational_units (id, type, name, status)
        VALUES ($1, 'branch', $2, 'active')
        ON CONFLICT (id) DO NOTHING
        "#,
    )
    .bind(branch_id)
    .bind(format!("Branch {branch_id}"))
    .execute(pool)
    .await
    .expect("seed branch");

    let user_id = Uuid::new_v4();
    sqlx::query(
        r#"
        INSERT INTO users (id, nik, full_name, email, status, primary_branch_id)
        VALUES ($1, $2, $3, $4, 'active', $5)
        "#,
    )
    .bind(user_id)
    .bind(emp_code)
    .bind(name)
    .bind(format!("{emp_code}@company.co.id"))
    .bind(branch_id)
    .execute(pool)
    .await
    .expect("seed user");
    user_id
}

async fn seed_role(
    pool: &PgPool,
    user_id: Uuid,
    role_code: &str,
    scope_type: &str,
    target: Option<Uuid>,
) {
    sqlx::query(
        r#"
        INSERT INTO user_roles (id, user_id, role_code, scope_type, scope_target_id)
        VALUES ($1, $2, $3, $4, $5)
        "#,
    )
    .bind(Uuid::new_v4())
    .bind(user_id)
    .bind(role_code)
    .bind(scope_type)
    .bind(target)
    .execute(pool)
    .await
    .expect("seed role");
}

async fn seed_entry(
    pool: &PgPool,
    owner_id: Uuid,
    entry_date: NaiveDate,
    status: &str,
    content_html: &str,
) -> Uuid {
    let id = Uuid::new_v4();
    sqlx::query(
        r#"
        INSERT INTO diary_entries (id, user_id, entry_date, status, content_html, version)
        VALUES ($1, $2, $3, $4, $5, 1)
        "#,
    )
    .bind(id)
    .bind(owner_id)
    .bind(entry_date)
    .bind(status)
    .bind(content_html)
    .execute(pool)
    .await
    .expect("seed entry");
    id
}

#[sqlx::test(migrations = "../daylog-db/migrations")]
async fn ai_qa_enforces_pre_retrieval_rbac_and_returns_source_citations(pool: PgPool) {
    let mock_server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/v1/chat/completions"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "choices": [{
                "message": {
                    "content": "Tim Cabang A mengalami blocker migrasi database sejak 17 Desember."
                }
            }],
            "model": "mock-gpt",
            "usage": { "prompt_tokens": 30, "completion_tokens": 20 }
        })))
        .mount(&mock_server)
        .await;

    let branch_a = Uuid::new_v4();
    let branch_b = Uuid::new_v4();

    let viewer_a = seed_user(&pool, "VWA-001", "Viewer Cabang A", branch_a).await;
    seed_role(&pool, viewer_a, "viewer", "branch", Some(branch_a)).await;

    let member_a = seed_user(&pool, "MBA-001", "Member Cabang A", branch_a).await;
    let member_b = seed_user(&pool, "MBB-001", "Member Cabang B", branch_b).await;

    let d1 = NaiveDate::from_ymd_opt(2026, 12, 17).unwrap();
    let allowed_entry = seed_entry(
        &pool,
        member_a,
        d1,
        "published",
        "Blocker migrasi database Cabang A belum selesai.",
    )
    .await;
    let _draft_entry = seed_entry(
        &pool,
        member_a,
        d1.succ_opt().unwrap(),
        "draft",
        "RAHASIA_DRAFT_PRIBADI_CABANG_A",
    )
    .await;
    let _out_of_scope_entry =
        seed_entry(&pool, member_b, d1, "published", "RAHASIA_LINTAS_CABANG_B").await;

    let provider = Arc::new(
        HttpAiProvider::new(AiProviderConfig {
            vendor: AiVendor::OpenAi,
            base_url: mock_server.uri(),
            api_key: Some("test-key".to_string()),
            model: "mock-gpt".to_string(),
            timeout_secs: 10,
        })
        .expect("provider"),
    );

    let service = AiPhase2Service::new(pool, provider, AiPhase2Config::default());
    let app = ai_phase2_router(service);

    let req = Request::builder()
        .method("POST")
        .uri("/api/v1/ai/qa")
        .header("content-type", "application/json")
        .header("x-user-id", viewer_a.to_string())
        .body(Body::from(
            serde_json::json!({
                "question": "Apa blocker utama di cabang saya?",
                "from": "2026-12-16",
                "to": "2026-12-18"
            })
            .to_string(),
        ))
        .unwrap();

    let res = app.oneshot(req).await.unwrap();
    assert_eq!(res.status(), StatusCode::OK);

    let body = to_bytes(res.into_body(), usize::MAX).await.unwrap();
    let json: serde_json::Value = serde_json::from_slice(&body).unwrap();

    assert_eq!(json["label"], "Dihasilkan AI");
    let citations = json["citations"].as_array().expect("citations array");
    assert_eq!(citations.len(), 1);
    assert_eq!(citations[0]["source_id"], allowed_entry.to_string());

    // Ensure wiremock received zero leaked out-of-scope or draft content
    let received = mock_server.received_requests().await.unwrap();
    assert_eq!(received.len(), 1);
    let sent_body = String::from_utf8_lossy(&received[0].body);
    assert!(!sent_body.contains("RAHASIA_DRAFT_PRIBADI_CABANG_A"));
    assert!(!sent_body.contains("RAHASIA_LINTAS_CABANG_B"));
    assert!(sent_body.contains("Blocker migrasi database Cabang A"));
}

#[sqlx::test(migrations = "../daylog-db/migrations")]
async fn ai_comparator_detects_carry_over_and_blockers_with_citations(pool: PgPool) {
    let mock_server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/v1/chat/completions"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "choices": [{
                "message": {
                    "content": "Rencana deploy billing tertunda dua hari berturut-turut."
                }
            }],
            "model": "mock-gpt",
            "usage": { "prompt_tokens": 25, "completion_tokens": 18 }
        })))
        .mount(&mock_server)
        .await;

    let branch = Uuid::new_v4();
    let mgr = seed_user(&pool, "MGR-001", "Manager Tim", branch).await;
    seed_role(&pool, mgr, "viewer", "branch", Some(branch)).await;
    let member = seed_user(&pool, "MEM-001", "Anggota Tim", branch).await;

    let d1 = NaiveDate::from_ymd_opt(2026, 12, 17).unwrap();
    let d2 = NaiveDate::from_ymd_opt(2026, 12, 18).unwrap();
    seed_entry(
        &pool,
        member,
        d1,
        "published",
        "Rencana besok: deploy billing. Blocker: menunggu approval QA.",
    )
    .await;
    seed_entry(
        &pool,
        member,
        d2,
        "published",
        "Carry-over: deploy billing. Blocker: menunggu approval QA.",
    )
    .await;

    let provider = Arc::new(
        HttpAiProvider::new(AiProviderConfig {
            vendor: AiVendor::OpenAi,
            base_url: mock_server.uri(),
            api_key: Some("test-key".to_string()),
            model: "mock-gpt".to_string(),
            timeout_secs: 10,
        })
        .expect("provider"),
    );

    let service = AiPhase2Service::new(pool, provider, AiPhase2Config::default());
    let app = ai_phase2_router(service);

    let req = Request::builder()
        .method("POST")
        .uri("/api/v1/ai/comparator")
        .header("content-type", "application/json")
        .header("x-user-id", mgr.to_string())
        .body(Body::from(
            serde_json::json!({
                "from": "2026-12-17",
                "to": "2026-12-18"
            })
            .to_string(),
        ))
        .unwrap();

    let res = app.oneshot(req).await.unwrap();
    assert_eq!(res.status(), StatusCode::OK);
    let body = to_bytes(res.into_body(), usize::MAX).await.unwrap();
    let json: serde_json::Value = serde_json::from_slice(&body).unwrap();

    assert_eq!(json["label"], "Dihasilkan AI");
    assert!(!json["blockers"].as_array().unwrap().is_empty());
    assert!(!json["carry_overs"].as_array().unwrap().is_empty());
    assert_eq!(json["citations"].as_array().unwrap().len(), 2);
}
