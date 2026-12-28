use std::collections::HashMap;
use std::time::Duration;

use axum::body::to_bytes;
use axum::http::{Request, StatusCode};
use daylog_integrations::nusawork::{NusaworkConnector, NusaworkError};
use daylog_server::router::build_app;
use daylog_server::state::{AppState, ServerConfig};
use serde_json::{json, Value};
use sqlx::postgres::PgPoolOptions;
use tower::ServiceExt;
use wiremock::matchers::{body_string_contains, method, path};
use wiremock::{Mock, MockServer, ResponseTemplate};

fn lazy_pool() -> sqlx::PgPool {
    PgPoolOptions::new()
        .connect_lazy("postgres://daylog:daylog@localhost:5432/daylog")
        .expect("lazy pool creation")
}

fn config_from_pairs(pairs: &[(&str, &str)]) -> ServerConfig {
    let map: HashMap<String, String> = pairs
        .iter()
        .map(|(k, v)| ((*k).to_string(), (*v).to_string()))
        .collect();
    ServerConfig::from_lookup(move |key| map.get(key).cloned()).expect("valid ServerConfig")
}

#[tokio::test]
async fn nusawork_sync_route_returns_503_when_env_unconfigured() {
    let config = config_from_pairs(&[]);
    assert!(config.nusawork.is_none());
    assert!(config.build_nusawork_client().is_none());

    let app = build_app(AppState::from_pool(lazy_pool()).with_config(config));
    let response = app
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/admin/integrations/nusawork/sync")
                .body(axum::body::Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();

    assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
    let bytes = to_bytes(response.into_body(), usize::MAX).await.unwrap();
    let body: Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(body["error"]["code"], "service_unavailable");
}

#[tokio::test]
async fn nusawork_client_from_env_fetches_snapshot_and_handles_timeout_without_leaking_secret() {
    let ok_server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/auth/api/oauth/token"))
        .and(body_string_contains("grant_type=client_credentials"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "access_token": "mock-nw-token"
        })))
        .mount(&ok_server)
        .await;
    Mock::given(method("GET"))
        .and(path("/emp/api/v4.1/client/employee/all"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "data": [
                {
                    "external_id": "NW-100",
                    "nik": "EMP-100",
                    "email": "sinta@daylog.co.id",
                    "full_name": "Sinta",
                    "job_title": "Lead",
                    "status": "active",
                    "timezone": "Asia/Jakarta"
                },
                {
                    "external_id": "NW-101",
                    "nik": "EMP-101",
                    "email": "exited@daylog.co.id",
                    "full_name": "Exited User",
                    "job_title": "Staff",
                    "status": "resigned",
                    "timezone": "Asia/Jakarta"
                }
            ]
        })))
        .mount(&ok_server)
        .await;
    Mock::given(method("GET"))
        .and(path("/api/v2/requests/time-offs/schedule"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "data": [{
                "employee_external_id": "NW-100",
                "leave_date": "2026-12-28",
                "leave_type": "annual",
                "status": "approved"
            }]
        })))
        .mount(&ok_server)
        .await;
    Mock::given(method("GET"))
        .and(path("/attendance/api/client/list-presence"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "data": [{
                "employee_external_id": "NW-100",
                "presence_date": "2026-12-28",
                "presence_status": "present"
            }]
        })))
        .mount(&ok_server)
        .await;

    let ok_uri = ok_server.uri();
    let cfg = config_from_pairs(&[
        ("NUSAWORK_BASE_URL", &ok_uri),
        ("NUSAWORK_CLIENT_ID", "nw-env-client-id"),
        ("NUSAWORK_CLIENT_SECRET", "super-secret-nw-env-value"),
        ("NUSAWORK_TIMEOUT_SECS", "5"),
        ("NUSAWORK_SYNC_INTERVAL_SECS", "1800"),
    ]);
    let client = cfg
        .build_nusawork_client()
        .expect("Nusawork client must be built from env");

    let dbg = format!("{cfg:?} {client:?}");
    assert!(!dbg.contains("super-secret-nw-env-value"));
    assert!(dbg.contains("[REDACTED]"));

    let snapshot = client.fetch_snapshot().await.expect("snapshot sync");
    assert_eq!(snapshot.employees.len(), 2);
    assert_eq!(snapshot.employees[1].status, "resigned");
    assert_eq!(snapshot.leaves.len(), 1);
    assert_eq!(snapshot.presences.len(), 1);

    // Timeout case via wiremock
    let slow_server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/auth/api/oauth/token"))
        .respond_with(
            ResponseTemplate::new(200)
                .set_delay(Duration::from_secs(2))
                .set_body_json(json!({ "access_token": "slow" })),
        )
        .mount(&slow_server)
        .await;

    let slow_uri = slow_server.uri();
    let timeout_cfg = config_from_pairs(&[
        ("NUSAWORK_BASE_URL", &slow_uri),
        ("NUSAWORK_CLIENT_ID", "nw-env-client-id"),
        ("NUSAWORK_CLIENT_SECRET", "super-secret-nw-timeout-value"),
        ("NUSAWORK_TIMEOUT_SECS", "1"),
    ]);
    let timeout_client = timeout_cfg
        .build_nusawork_client()
        .expect("build timeout client");
    let err = timeout_client
        .fetch_snapshot()
        .await
        .expect_err("expected timeout error");
    assert!(!err.to_string().contains("super-secret-nw-timeout-value"));
    match err {
        NusaworkError::Http(e) => assert!(e.is_timeout(), "expected timeout, got {e}"),
        other => panic!("expected Http timeout error, got {other:?}"),
    }
}
