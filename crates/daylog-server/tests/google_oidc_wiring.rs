use std::collections::HashMap;

use axum::body::to_bytes;
use axum::http::{header, Request, StatusCode};
use daylog_server::router::build_app;
use daylog_server::state::{AppState, ServerConfig};
use serde_json::{json, Value};
use sqlx::postgres::PgPoolOptions;
use tower::ServiceExt;
use wiremock::matchers::{method, path};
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

async fn mount_oidc_mock(
    server: &MockServer,
    sub: &str,
    email: &str,
    email_verified: bool,
    hd: Option<&str>,
) {
    Mock::given(method("POST"))
        .and(path("/token"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "access_token": "mock-access-token",
            "token_type": "Bearer",
            "expires_in": 3600
        })))
        .mount(server)
        .await;

    let mut body = json!({
        "sub": sub,
        "email": email,
        "email_verified": email_verified,
        "name": "Test User"
    });
    if let Some(domain) = hd {
        body["hd"] = json!(domain);
    }

    Mock::given(method("GET"))
        .and(path("/userinfo"))
        .respond_with(ResponseTemplate::new(200).set_body_json(body))
        .mount(server)
        .await;
}

fn configured_app(server: &MockServer) -> axum::Router {
    let auth_endpoint = format!("{}/authorize", server.uri());
    let token_endpoint = format!("{}/token", server.uri());
    let userinfo_endpoint = format!("{}/userinfo", server.uri());
    let config = config_from_pairs(&[
        ("GOOGLE_CLIENT_ID", "daylog-oidc-client-id"),
        ("GOOGLE_CLIENT_SECRET", "super-secret-oidc-client-value"),
        (
            "GOOGLE_REDIRECT_URI",
            "https://daylog.co.id/api/v1/auth/google/callback",
        ),
        ("GOOGLE_ALLOWED_DOMAINS", "daylog.co.id"),
        ("GOOGLE_ALLOW_PERSONAL_GMAIL", "false"),
        ("GOOGLE_AUTH_ENDPOINT", &auth_endpoint),
        ("GOOGLE_TOKEN_ENDPOINT", &token_endpoint),
        ("GOOGLE_USERINFO_ENDPOINT", &userinfo_endpoint),
    ]);
    let state = AppState::from_pool(lazy_pool()).with_config(config);
    build_app(state)
}

#[tokio::test]
async fn google_routes_return_503_when_oidc_env_is_unconfigured() {
    let config = config_from_pairs(&[]);
    assert!(config.google_oidc.is_none());
    let app = build_app(AppState::from_pool(lazy_pool()).with_config(config));

    for uri in [
        "/api/v1/auth/google/start",
        "/api/v1/auth/google/callback?code=abc&state=xyz",
    ] {
        let response = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri(uri)
                    .body(axum::body::Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(
            response.status(),
            StatusCode::SERVICE_UNAVAILABLE,
            "expected 503 for unconfigured Google OIDC on {uri}"
        );
        let bytes = to_bytes(response.into_body(), usize::MAX).await.unwrap();
        let json: Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(json["error"]["code"], "service_unavailable");
    }
}

#[tokio::test]
async fn google_start_redirects_without_leaking_client_secret() {
    let mock_server = MockServer::start().await;
    let app = configured_app(&mock_server);

    let response = app
        .oneshot(
            Request::builder()
                .uri("/api/v1/auth/google/start")
                .body(axum::body::Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();

    assert_eq!(response.status(), StatusCode::FOUND);
    let location = response
        .headers()
        .get(header::LOCATION)
        .expect("Location header")
        .to_str()
        .unwrap();
    assert!(location.starts_with(&format!("{}/authorize", mock_server.uri())));
    assert!(location.contains("client_id=daylog-oidc-client-id"));
    assert!(location.contains("response_type=code"));
    assert!(location.contains("hd=daylog.co.id"));
    assert!(!location.contains("super-secret-oidc-client-value"));

    let set_cookie = response
        .headers()
        .get(header::SET_COOKIE)
        .expect("OAuth state cookie")
        .to_str()
        .unwrap();
    assert!(set_cookie.contains("daylog_google_oauth_state="));
    assert!(set_cookie.contains("HttpOnly"));
}

#[tokio::test]
async fn google_callback_rejects_missing_code_missing_cookie_and_invalid_state() {
    let mock_server = MockServer::start().await;
    let app = configured_app(&mock_server);

    let missing_code = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/api/v1/auth/google/callback")
                .body(axum::body::Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(missing_code.status(), StatusCode::BAD_REQUEST);

    // Callback without OAuth state cookie must be rejected to prevent login CSRF
    let missing_cookie = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/api/v1/auth/google/callback?code=valid-code&state=some-state")
                .body(axum::body::Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(missing_cookie.status(), StatusCode::BAD_REQUEST);

    // Callback with cookie but missing state query param must be rejected
    let missing_state_param = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/api/v1/auth/google/callback?code=valid-code")
                .header(header::COOKIE, "daylog_google_oauth_state=expected-state")
                .body(axum::body::Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(missing_state_param.status(), StatusCode::BAD_REQUEST);

    // Callback with mismatched state must be rejected
    let mismatched_state = app
        .oneshot(
            Request::builder()
                .uri("/api/v1/auth/google/callback?code=valid-code&state=wrong-state")
                .header(header::COOKIE, "daylog_google_oauth_state=expected-state")
                .body(axum::body::Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(mismatched_state.status(), StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn google_callback_rejects_wrong_hd_domain() {
    let mock_server = MockServer::start().await;
    mount_oidc_mock(
        &mock_server,
        "sub-other-corp",
        "user@othercorp.com",
        true,
        Some("othercorp.com"),
    )
    .await;

    let app = configured_app(&mock_server);
    let response = app
        .oneshot(
            Request::builder()
                .uri("/api/v1/auth/google/callback?code=auth-code-wrong-hd&state=valid-csrf-state")
                .header(header::COOKIE, "daylog_google_oauth_state=valid-csrf-state")
                .body(axum::body::Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();

    assert_eq!(response.status(), StatusCode::FORBIDDEN);
    let bytes = to_bytes(response.into_body(), usize::MAX).await.unwrap();
    let body_text = String::from_utf8_lossy(&bytes);
    assert!(!body_text.contains("super-secret-oidc-client-value"));
    assert!(body_text.contains("forbidden"));
}

#[tokio::test]
async fn google_callback_rejects_unverified_email() {
    let mock_server = MockServer::start().await;
    mount_oidc_mock(
        &mock_server,
        "sub-unverified",
        "unverified@daylog.co.id",
        false,
        Some("daylog.co.id"),
    )
    .await;

    let app = configured_app(&mock_server);
    let response = app
        .oneshot(
            Request::builder()
                .uri(
                    "/api/v1/auth/google/callback?code=auth-code-unverified&state=valid-csrf-state",
                )
                .header(header::COOKIE, "daylog_google_oauth_state=valid-csrf-state")
                .body(axum::body::Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();

    assert_eq!(response.status(), StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn google_callback_rejects_personal_gmail() {
    let mock_server = MockServer::start().await;
    mount_oidc_mock(
        &mock_server,
        "sub-personal-gmail",
        "someone@gmail.com",
        true,
        None,
    )
    .await;

    let app = configured_app(&mock_server);
    let response = app
        .oneshot(
            Request::builder()
                .uri("/api/v1/auth/google/callback?code=auth-code-gmail&state=valid-csrf-state")
                .header(header::COOKIE, "daylog_google_oauth_state=valid-csrf-state")
                .body(axum::body::Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();

    assert_eq!(response.status(), StatusCode::FORBIDDEN);
}
