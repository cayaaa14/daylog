use axum::body::Body;
use axum::http::{Request, StatusCode};
use chrono::NaiveDate;
use daylog_server::mcp_server::{mcp_router, McpService, McpState};
use sha2::{Digest, Sha256};
use tower::ServiceExt;
use uuid::Uuid;

fn pkce_s256_hex(verifier: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(verifier.as_bytes());
    hex::encode(hasher.finalize())
}

#[tokio::test]
async fn oauth21_pkce_rotation_and_revocation_on_deactivate() {
    let state = McpState::default();
    let app = mcp_router(McpService::new(state.clone()));
    let user_id = Uuid::new_v4();
    let verifier = "daylog-pkce-verifier-0123456789abcdef";
    let challenge = pkce_s256_hex(verifier);

    // 1. Authorize with PKCE S256
    let auth_req = Request::builder()
        .method("POST")
        .uri("/api/v1/mcp/oauth/authorize")
        .header("content-type", "application/json")
        .header("x-user-id", user_id.to_string())
        .body(Body::from(
            serde_json::json!({
                "client_id": "claude-desktop",
                "scopes": ["diary:read", "diary:write"],
                "code_challenge": challenge,
                "code_challenge_method": "S256"
            })
            .to_string(),
        ))
        .unwrap();
    let auth_resp = app.clone().oneshot(auth_req).await.unwrap();
    assert_eq!(auth_resp.status(), StatusCode::OK);
    let auth_body: serde_json::Value = serde_json::from_slice(
        &axum::body::to_bytes(auth_resp.into_body(), usize::MAX)
            .await
            .unwrap(),
    )
    .unwrap();
    let code = auth_body["code"].as_str().unwrap().to_string();

    // 2. Reject wrong verifier
    let bad_tok_req = Request::builder()
        .method("POST")
        .uri("/api/v1/mcp/oauth/token")
        .header("content-type", "application/json")
        .body(Body::from(
            serde_json::json!({
                "grant_type": "authorization_code",
                "code": code,
                "code_verifier": "wrong-verifier"
            })
            .to_string(),
        ))
        .unwrap();
    assert_eq!(
        app.clone().oneshot(bad_tok_req).await.unwrap().status(),
        StatusCode::UNAUTHORIZED
    );

    // 3. Issue fresh single-use auth code and exchange with valid verifier
    let code_2 = state
        .create_auth_code(
            user_id,
            "claude-desktop",
            vec!["diary:read".to_string(), "diary:write".to_string()],
            challenge,
        )
        .unwrap();
    let tok_req = Request::builder()
        .method("POST")
        .uri("/api/v1/mcp/oauth/token")
        .header("content-type", "application/json")
        .body(Body::from(
            serde_json::json!({
                "grant_type": "authorization_code",
                "code": code_2,
                "code_verifier": verifier
            })
            .to_string(),
        ))
        .unwrap();
    let tok_resp = app.clone().oneshot(tok_req).await.unwrap();
    assert_eq!(tok_resp.status(), StatusCode::OK);
    let tok_body: serde_json::Value = serde_json::from_slice(
        &axum::body::to_bytes(tok_resp.into_body(), usize::MAX)
            .await
            .unwrap(),
    )
    .unwrap();
    let refresh_1 = tok_body["refresh_token"].as_str().unwrap().to_string();

    // 4. Rotate refresh token
    let rot_req = Request::builder()
        .method("POST")
        .uri("/api/v1/mcp/oauth/token")
        .header("content-type", "application/json")
        .body(Body::from(
            serde_json::json!({
                "grant_type": "refresh_token",
                "refresh_token": refresh_1
            })
            .to_string(),
        ))
        .unwrap();
    let rot_resp = app.clone().oneshot(rot_req).await.unwrap();
    assert_eq!(rot_resp.status(), StatusCode::OK);
    let rot_body: serde_json::Value = serde_json::from_slice(
        &axum::body::to_bytes(rot_resp.into_body(), usize::MAX)
            .await
            .unwrap(),
    )
    .unwrap();
    let access_2 = rot_body["access_token"].as_str().unwrap().to_string();
    let refresh_2 = rot_body["refresh_token"].as_str().unwrap().to_string();
    assert_ne!(refresh_1, refresh_2);

    // Reusing old refresh token must fail (401)
    let reuse_req = Request::builder()
        .method("POST")
        .uri("/api/v1/mcp/oauth/token")
        .header("content-type", "application/json")
        .body(Body::from(
            serde_json::json!({
                "grant_type": "refresh_token",
                "refresh_token": refresh_1
            })
            .to_string(),
        ))
        .unwrap();
    assert_eq!(
        app.clone().oneshot(reuse_req).await.unwrap().status(),
        StatusCode::UNAUTHORIZED
    );

    // 5. Deactivating user revokes all tokens -> tool call returns 401
    state.revoke_user_tokens(user_id);
    let call_after_revoke = Request::builder()
        .method("POST")
        .uri("/api/v1/mcp/tools/call")
        .header("content-type", "application/json")
        .header("authorization", format!("Bearer {access_2}"))
        .body(Body::from(
            serde_json::json!({
                "tool": "get_my_diary",
                "arguments": { "entry_date": "2026-12-19" },
                "confirmed": false
            })
            .to_string(),
        ))
        .unwrap();
    assert_eq!(
        app.oneshot(call_after_revoke).await.unwrap().status(),
        StatusCode::UNAUTHORIZED
    );
}

#[tokio::test]
async fn enforces_rbac_scope_403_version_conflict_409_and_invocation_log() {
    let state = McpState::default();
    let service = McpService::new(state.clone());
    let app = mcp_router(service);
    let user_id = Uuid::new_v4();

    // Seed web diary version 2 for Edge Case #4 concurrent write test
    let date = NaiveDate::from_ymd_opt(2026, 12, 19).unwrap();
    state.seed_diary(user_id, date, "Web draft v2", 2);

    // Issue read/write token WITHOUT team:read scope
    let verifier = "verifier-for-scope-test-0123456789";
    let code = state
        .create_auth_code(
            user_id,
            "claude-desktop",
            vec!["diary:read".to_string(), "diary:write".to_string()],
            pkce_s256_hex(verifier),
        )
        .unwrap();
    let tokens = state.exchange_code(&code, verifier).unwrap();

    // Missing scope -> 403
    let forbidden_req = Request::builder()
        .method("POST")
        .uri("/api/v1/mcp/tools/call")
        .header("content-type", "application/json")
        .header("authorization", format!("Bearer {}", tokens.access_token))
        .body(Body::from(
            serde_json::json!({
                "tool": "get_team_diaries",
                "arguments": { "entry_date": "2026-12-19" },
                "confirmed": false
            })
            .to_string(),
        ))
        .unwrap();
    assert_eq!(
        app.clone().oneshot(forbidden_req).await.unwrap().status(),
        StatusCode::FORBIDDEN
    );

    // Sensitive write without confirmation -> 400
    let unconfirmed_req = Request::builder()
        .method("POST")
        .uri("/api/v1/mcp/tools/call")
        .header("content-type", "application/json")
        .header("authorization", format!("Bearer {}", tokens.access_token))
        .body(Body::from(
            serde_json::json!({
                "tool": "update_diary_entry",
                "arguments": { "entry_date": "2026-12-19", "content": "MCP edit", "expected_version": 2 },
                "confirmed": false
            })
            .to_string(),
        ))
        .unwrap();
    assert_eq!(
        app.clone().oneshot(unconfirmed_req).await.unwrap().status(),
        StatusCode::BAD_REQUEST
    );

    // Stale expected_version (1 vs 2) -> 409 Conflict (Edge Case #4)
    let conflict_req = Request::builder()
        .method("POST")
        .uri("/api/v1/mcp/tools/call")
        .header("content-type", "application/json")
        .header("authorization", format!("Bearer {}", tokens.access_token))
        .body(Body::from(
            serde_json::json!({
                "tool": "update_diary_entry",
                "arguments": { "entry_date": "2026-12-19", "content": "MCP stale", "expected_version": 1 },
                "confirmed": true
            })
            .to_string(),
        ))
        .unwrap();
    assert_eq!(
        app.clone().oneshot(conflict_req).await.unwrap().status(),
        StatusCode::CONFLICT
    );

    // Correct expected_version (2) + confirmed -> 200 OK
    let ok_req = Request::builder()
        .method("POST")
        .uri("/api/v1/mcp/tools/call")
        .header("content-type", "application/json")
        .header("authorization", format!("Bearer {}", tokens.access_token))
        .body(Body::from(
            serde_json::json!({
                "tool": "update_diary_entry",
                "arguments": { "entry_date": "2026-12-19", "content": "MCP updated", "expected_version": 2 },
                "confirmed": true
            })
            .to_string(),
        ))
        .unwrap();
    assert_eq!(
        app.clone().oneshot(ok_req).await.unwrap().status(),
        StatusCode::OK
    );

    // List 7 tools
    let tools_req = Request::builder()
        .method("GET")
        .uri("/api/v1/mcp/tools")
        .body(Body::empty())
        .unwrap();
    let tools_resp = app.clone().oneshot(tools_req).await.unwrap();
    let tools_json: Vec<serde_json::Value> = serde_json::from_slice(
        &axum::body::to_bytes(tools_resp.into_body(), usize::MAX)
            .await
            .unwrap(),
    )
    .unwrap();
    assert_eq!(tools_json.len(), 7);

    // Invocation log must contain all 4 tool attempts
    let logs = state.list_invocation_logs(user_id);
    assert_eq!(logs.len(), 4);
    assert_eq!(logs[0].status_code, 403);
    assert_eq!(logs[1].status_code, 400);
    assert_eq!(logs[2].status_code, 409);
    assert_eq!(logs[3].status_code, 200);
}
