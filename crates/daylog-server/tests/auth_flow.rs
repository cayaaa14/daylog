use axum::extract::State;
use axum::http::{header, Request, StatusCode};
use axum::routing::post;
use axum::Router;
use chrono::Duration;
use daylog_db::{CreateUser, UserIdentityRepository, UserRepository};
use daylog_integrations::google_oidc::{GoogleOidcClient, GoogleOidcConfig, GoogleOidcError};
use daylog_server::auth::{
    build_session_layer, generate_totp_secret, hash_password, verify_password, AuthError,
    AuthPolicy, AuthService,
};
use serde_json::json;
use sqlx::PgPool;
use std::sync::Arc;
use totp_rs::{Algorithm, Secret, TOTP};
use tower::ServiceExt;
use tower_sessions::Session;
use tower_sessions_sqlx_store::PostgresStore;
use wiremock::matchers::{method, path};
use wiremock::{Mock, MockServer, ResponseTemplate};

async fn setup_session_store(pool: &PgPool) -> PostgresStore {
    let store = PostgresStore::new(pool.clone());
    store.migrate().await.expect("migrate tower_sessions table");
    store
}

async fn mock_google_oidc(
    server: &MockServer,
    sub: &str,
    email: &str,
    email_verified: bool,
    hd: Option<&str>,
) {
    Mock::given(method("POST"))
        .and(path("/token"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "access_token": "mock-google-access-token",
            "token_type": "Bearer",
            "expires_in": 3600
        })))
        .mount(server)
        .await;

    let mut userinfo = json!({
        "sub": sub,
        "email": email,
        "email_verified": email_verified,
        "name": "Test Employee"
    });
    if let Some(domain) = hd {
        userinfo["hd"] = json!(domain);
    }

    Mock::given(method("GET"))
        .and(path("/userinfo"))
        .respond_with(ResponseTemplate::new(200).set_body_json(userinfo))
        .mount(server)
        .await;
}

fn oidc_client(server: &MockServer, allowed_domains: Vec<&str>) -> GoogleOidcClient {
    GoogleOidcClient::new(GoogleOidcConfig {
        client_id: "test-client-id".to_string(),
        client_secret: "test-client-secret".to_string(),
        redirect_uri: "https://daylog.local/api/auth/google/callback".to_string(),
        token_endpoint: format!("{}/token", server.uri()),
        userinfo_endpoint: format!("{}/userinfo", server.uri()),
        allowed_domains: allowed_domains.into_iter().map(String::from).collect(),
        allow_personal_gmail: false,
    })
}

fn make_session_for_test(store: &PostgresStore) -> Session {
    Session::new(None, Arc::new(store.clone()), None)
}

#[sqlx::test(migrations = "../daylog-db/migrations")]
async fn google_sso_valid_workspace_login_links_sub_and_creates_session(pool: PgPool) {
    let store = setup_session_store(&pool).await;
    let users = UserRepository::new(&pool);
    let user = users
        .create(CreateUser {
            nik: "EMP-401".to_string(),
            email: "sari@daylog.co.id".to_string(),
            full_name: "Sari Wulandari".to_string(),
            job_title: Some("Product Manager".to_string()),
            timezone: "Asia/Jakarta".to_string(),
            primary_branch_id: None,
            primary_dept_id: None,
        })
        .await
        .expect("create active employee");

    let mock_server = MockServer::start().await;
    mock_google_oidc(
        &mock_server,
        "google-sub-sari-001",
        "sari@daylog.co.id",
        true,
        Some("daylog.co.id"),
    )
    .await;

    let oidc = oidc_client(&mock_server, vec!["daylog.co.id"]);
    let auth = AuthService::new(&pool, &store, AuthPolicy::default());
    let session = make_session_for_test(&store);

    let logged_in = auth
        .login_with_google(&oidc, "valid-auth-code", &session)
        .await
        .expect("valid Google Workspace SSO should succeed");

    assert_eq!(logged_in.id, user.id);

    let identities = UserIdentityRepository::new(&pool);
    let linked = identities
        .find_by_provider_subject("google", "google-sub-sari-001")
        .await
        .expect("query linked identity")
        .expect("google identity should be linked");
    assert_eq!(linked.user_id, user.id);

    let sid = session
        .id()
        .expect("session should have an ID after save")
        .to_string();
    assert!(
        auth.is_session_active(&sid)
            .await
            .expect("check active session"),
        "session must be recorded as active"
    );
}

#[sqlx::test(migrations = "../daylog-db/migrations")]
async fn google_sso_rejects_personal_gmail_wrong_hd_and_unverified_email(pool: PgPool) {
    let store = setup_session_store(&pool).await;
    let auth = AuthService::new(&pool, &store, AuthPolicy::default());

    // 1. Personal Gmail (no `hd` claim)
    let gmail_server = MockServer::start().await;
    mock_google_oidc(
        &gmail_server,
        "sub-gmail-1",
        "personal@gmail.com",
        true,
        None,
    )
    .await;
    let gmail_oidc = oidc_client(&gmail_server, vec!["daylog.co.id"]);
    let session1 = make_session_for_test(&store);
    let err1 = auth
        .login_with_google(&gmail_oidc, "code-1", &session1)
        .await
        .expect_err("personal Gmail must be rejected");
    assert!(matches!(
        err1,
        AuthError::GoogleOidc(GoogleOidcError::PersonalGmailForbidden)
    ));

    // 2. Wrong Workspace hd domain
    let wrong_hd_server = MockServer::start().await;
    mock_google_oidc(
        &wrong_hd_server,
        "sub-other-corp",
        "user@othercorp.com",
        true,
        Some("othercorp.com"),
    )
    .await;
    let wrong_hd_oidc = oidc_client(&wrong_hd_server, vec!["daylog.co.id"]);
    let session2 = make_session_for_test(&store);
    let err2 = auth
        .login_with_google(&wrong_hd_oidc, "code-2", &session2)
        .await
        .expect_err("wrong hd domain must be rejected");
    assert!(matches!(
        err2,
        AuthError::GoogleOidc(GoogleOidcError::DomainNotAllowed(_))
    ));

    // 3. Unverified email
    let unverified_server = MockServer::start().await;
    mock_google_oidc(
        &unverified_server,
        "sub-unverified",
        "unverified@daylog.co.id",
        false,
        Some("daylog.co.id"),
    )
    .await;
    let unverified_oidc = oidc_client(&unverified_server, vec!["daylog.co.id"]);
    let session3 = make_session_for_test(&store);
    let err3 = auth
        .login_with_google(&unverified_oidc, "code-3", &session3)
        .await
        .expect_err("unverified email must be rejected");
    assert!(matches!(
        err3,
        AuthError::GoogleOidc(GoogleOidcError::EmailNotVerified)
    ));
}

#[sqlx::test(migrations = "../daylog-db/migrations")]
async fn deactivating_user_revokes_active_sessions_and_blocks_all_login_methods(pool: PgPool) {
    let store = setup_session_store(&pool).await;
    let users = UserRepository::new(&pool);
    let user = users
        .create(CreateUser {
            nik: "EMP-402".to_string(),
            email: "rizky@daylog.co.id".to_string(),
            full_name: "Rizky Pratama".to_string(),
            job_title: None,
            timezone: "Asia/Jakarta".to_string(),
            primary_branch_id: None,
            primary_dept_id: None,
        })
        .await
        .expect("create employee");

    let auth = AuthService::new(&pool, &store, AuthPolicy::default());
    auth.set_local_password(user.id, "EMP-402", "StrongPass!2026")
        .await
        .expect("set local password");

    let mock_server = MockServer::start().await;
    mock_google_oidc(
        &mock_server,
        "google-sub-rizky",
        "rizky@daylog.co.id",
        true,
        Some("daylog.co.id"),
    )
    .await;
    let oidc = oidc_client(&mock_server, vec!["daylog.co.id"]);

    // Log in with both methods to create two active sessions
    let s1 = make_session_for_test(&store);
    auth.login_with_google(&oidc, "code-g", &s1)
        .await
        .expect("google login");
    let sid1 = s1.id().expect("sid1").to_string();

    let s2 = make_session_for_test(&store);
    auth.login_with_local_nik("EMP-402", "StrongPass!2026", None, &s2)
        .await
        .expect("local login");
    let sid2 = s2.id().expect("sid2").to_string();

    assert!(auth.is_session_active(&sid1).await.unwrap());
    assert!(auth.is_session_active(&sid2).await.unwrap());

    // Deactivate user (US-05 Negative Path & Edge Case #10)
    let revoked_count = auth
        .deactivate_user(user.id)
        .await
        .expect("deactivate user");
    assert_eq!(revoked_count, 2);
    assert!(!auth.is_session_active(&sid1).await.unwrap());
    assert!(!auth.is_session_active(&sid2).await.unwrap());

    // Subsequent login attempts via BOTH Google SSO and local NIK+password must fail
    let s3 = make_session_for_test(&store);
    let err_g = auth
        .login_with_google(&oidc, "code-g2", &s3)
        .await
        .expect_err("inactive user Google SSO must be rejected");
    assert!(matches!(err_g, AuthError::AccountInactive));

    let s4 = make_session_for_test(&store);
    let err_l = auth
        .login_with_local_nik("EMP-402", "StrongPass!2026", None, &s4)
        .await
        .expect_err("inactive user local login must be rejected");
    assert!(matches!(err_l, AuthError::AccountInactive));
}

#[sqlx::test(migrations = "../daylog-db/migrations")]
async fn local_auth_argon2id_lockout_reset_token_totp_and_last_method_guard(pool: PgPool) {
    let store = setup_session_store(&pool).await;
    let users = UserRepository::new(&pool);
    let user = users
        .create(CreateUser {
            nik: "EMP-403".to_string(),
            email: "nadia@daylog.co.id".to_string(),
            full_name: "Nadia Putri".to_string(),
            job_title: None,
            timezone: "Asia/Jakarta".to_string(),
            primary_branch_id: None,
            primary_dept_id: None,
        })
        .await
        .expect("create employee");

    // Verify Argon2id hash format
    let hash = hash_password("MyInitialPass!2026").expect("hash password");
    assert!(hash.starts_with("$argon2id$"), "must use Argon2id");
    assert!(verify_password("MyInitialPass!2026", &hash).unwrap());
    assert!(!verify_password("WrongPass", &hash).unwrap());

    let policy = AuthPolicy {
        max_failed_attempts: 3,
        lockout_duration: Duration::minutes(15),
        reset_token_ttl: Duration::minutes(30),
    };
    let auth = AuthService::new(&pool, &store, policy);
    auth.set_local_password(user.id, "EMP-403", "MyInitialPass!2026")
        .await
        .expect("set local password");

    // Cannot unlink last active login method
    let err_unlink = auth
        .unlink_identity(user.id, "local")
        .await
        .expect_err("must prevent removing last login method");
    assert!(matches!(err_unlink, AuthError::CannotRemoveLastLoginMethod));

    // Trigger brute-force lockout after 3 failed attempts
    for _ in 0..3 {
        let s = make_session_for_test(&store);
        let err = auth
            .login_with_local_nik("EMP-403", "WrongPass", None, &s)
            .await
            .expect_err("wrong password must fail");
        assert!(matches!(err, AuthError::InvalidCredentials));
    }
    let s_locked = make_session_for_test(&store);
    let err_lock = auth
        .login_with_local_nik("EMP-403", "MyInitialPass!2026", None, &s_locked)
        .await
        .expect_err("4th attempt during lockout must be blocked");
    assert!(matches!(err_lock, AuthError::LockedOut));

    // One-time password reset token clears lockout and updates password
    let reset_token = auth
        .create_password_reset_token(user.id)
        .await
        .expect("create reset token");
    auth.reset_password_with_token(&reset_token, "NewResetPass!2026")
        .await
        .expect("reset password");

    // Reusing the same one-time token must fail
    let err_reuse = auth
        .reset_password_with_token(&reset_token, "AnotherPass!2026")
        .await
        .expect_err("reused reset token must fail");
    assert!(matches!(err_reuse, AuthError::InvalidResetToken));

    // Enable optional TOTP MFA and verify login requires valid 6-digit code
    let secret = generate_totp_secret();
    auth.enable_mfa_totp(user.id, &secret)
        .await
        .expect("enable TOTP");

    let s_no_mfa = make_session_for_test(&store);
    let err_mfa = auth
        .login_with_local_nik("EMP-403", "NewResetPass!2026", None, &s_no_mfa)
        .await
        .expect_err("MFA-enabled user must provide TOTP code");
    assert!(matches!(err_mfa, AuthError::InvalidTotpCode));

    let totp = TOTP::new(
        Algorithm::SHA1,
        6,
        1,
        30,
        Secret::Encoded(secret.clone()).to_bytes().unwrap(),
        Some("Daylog".to_string()),
        "nadia@daylog.co.id".to_string(),
    )
    .expect("construct TOTP");
    let valid_code = totp.generate_current().expect("generate TOTP code");

    let s_ok = make_session_for_test(&store);
    let logged_in = auth
        .login_with_local_nik("EMP-403", "NewResetPass!2026", Some(&valid_code), &s_ok)
        .await
        .expect("login with valid new password + TOTP must succeed");
    assert_eq!(logged_in.id, user.id);
}

#[sqlx::test(migrations = "../daylog-db/migrations")]
async fn session_cookie_sets_httponly_secure_and_samesite_lax(pool: PgPool) {
    let store = setup_session_store(&pool).await;
    let layer = build_session_layer(store);

    async fn login_handler(State(()): State<()>, session: Session) -> StatusCode {
        session
            .insert("auth_user_id", Uuid::new_v4())
            .await
            .unwrap();
        StatusCode::OK
    }

    use uuid::Uuid;
    let app = Router::new()
        .route("/test-login", post(login_handler))
        .with_state(())
        .layer(layer);

    let resp = app
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/test-login")
                .body(axum::body::Body::empty())
                .unwrap(),
        )
        .await
        .expect("router response");

    assert_eq!(resp.status(), StatusCode::OK);
    let cookie = resp
        .headers()
        .get(header::SET_COOKIE)
        .expect("Set-Cookie header must be present")
        .to_str()
        .unwrap();
    assert!(
        cookie.contains("HttpOnly"),
        "cookie missing HttpOnly: {cookie}"
    );
    assert!(cookie.contains("Secure"), "cookie missing Secure: {cookie}");
    assert!(
        cookie.contains("SameSite=Lax"),
        "cookie missing SameSite=Lax: {cookie}"
    );
}

#[sqlx::test(migrations = "../daylog-db/migrations")]
async fn revoked_google_identity_cannot_login_after_unlink(pool: PgPool) {
    let store = setup_session_store(&pool).await;
    let users = UserRepository::new(&pool);
    let user = users
        .create(CreateUser {
            nik: "EMP-404".to_string(),
            email: "dimas@daylog.co.id".to_string(),
            full_name: "Dimas Saputra".to_string(),
            job_title: None,
            timezone: "Asia/Jakarta".to_string(),
            primary_branch_id: None,
            primary_dept_id: None,
        })
        .await
        .expect("create employee");

    let auth = AuthService::new(&pool, &store, AuthPolicy::default());
    // Add local login so Google is not the last remaining login method
    auth.set_local_password(user.id, "EMP-404", "StrongPass!2026")
        .await
        .expect("set local password");

    let mock_server = MockServer::start().await;
    mock_google_oidc(
        &mock_server,
        "google-sub-dimas-001",
        "dimas@daylog.co.id",
        true,
        Some("daylog.co.id"),
    )
    .await;
    let oidc = oidc_client(&mock_server, vec!["daylog.co.id"]);

    // First Google login links the Google identity
    let s1 = make_session_for_test(&store);
    auth.login_with_google(&oidc, "code-initial", &s1)
        .await
        .expect("initial Google login should succeed");

    // Explicitly unlink Google identity
    auth.unlink_identity(user.id, "google")
        .await
        .expect("unlink Google identity should succeed");

    // Subsequent Google login using the revoked identity must be rejected
    let s2 = make_session_for_test(&store);
    let err = auth
        .login_with_google(&oidc, "code-after-unlink", &s2)
        .await
        .expect_err("revoked Google identity must be rejected");
    assert!(
        matches!(err, AuthError::IdentityRevoked),
        "expected AuthError::IdentityRevoked, got {err:?}"
    );
    assert!(
        s2.id().is_none(),
        "rejected login must not create an active session"
    );

    // Ensure the revoked identity was not silently re-activated
    let identities = UserIdentityRepository::new(&pool);
    let identity = identities
        .find_by_provider_subject("google", "google-sub-dimas-001")
        .await
        .expect("query identity")
        .expect("identity row should still exist");
    assert!(!identity.is_active);
    assert!(identity.revoked_at.is_some());
}

#[sqlx::test(migrations = "../daylog-db/migrations")]
async fn repeated_failed_totp_attempts_trigger_lockout(pool: PgPool) {
    let store = setup_session_store(&pool).await;
    let users = UserRepository::new(&pool);
    let user = users
        .create(CreateUser {
            nik: "EMP-405".to_string(),
            email: "rina@daylog.co.id".to_string(),
            full_name: "Rina Kusuma".to_string(),
            job_title: None,
            timezone: "Asia/Jakarta".to_string(),
            primary_branch_id: None,
            primary_dept_id: None,
        })
        .await
        .expect("create employee");

    let policy = AuthPolicy {
        max_failed_attempts: 3,
        lockout_duration: Duration::minutes(15),
        reset_token_ttl: Duration::minutes(30),
    };
    let auth = AuthService::new(&pool, &store, policy);
    auth.set_local_password(user.id, "EMP-405", "ValidPass!2026")
        .await
        .expect("set local password");

    let secret = generate_totp_secret();
    auth.enable_mfa_totp(user.id, &secret)
        .await
        .expect("enable TOTP");

    let totp = TOTP::new(
        Algorithm::SHA1,
        6,
        1,
        30,
        Secret::Encoded(secret.clone()).to_bytes().unwrap(),
        Some("Daylog".to_string()),
        "rina@daylog.co.id".to_string(),
    )
    .expect("construct TOTP");
    let valid_code = totp.generate_current().expect("generate TOTP code");
    let wrong_code = if valid_code == "000000" {
        "999999"
    } else {
        "000000"
    };

    // 3 consecutive failed TOTP attempts must be recorded
    for _ in 0..3 {
        let s = make_session_for_test(&store);
        let err = auth
            .login_with_local_nik("EMP-405", "ValidPass!2026", Some(wrong_code), &s)
            .await
            .expect_err("wrong TOTP code must fail");
        assert!(matches!(err, AuthError::InvalidTotpCode));
    }

    // 4th attempt must be locked out even with a valid TOTP code
    let s_locked = make_session_for_test(&store);
    let err_lock = auth
        .login_with_local_nik("EMP-405", "ValidPass!2026", Some(&valid_code), &s_locked)
        .await
        .expect_err("account must be locked out after repeated failed TOTP attempts");
    assert!(matches!(err_lock, AuthError::LockedOut));
}

#[sqlx::test(migrations = "../daylog-db/migrations")]
async fn google_callback_route_rejects_inactive_user_and_logs_in_active_user(pool: PgPool) {
    let _store = setup_session_store(&pool).await;
    let users = UserRepository::new(&pool);

    let active_user = users
        .create(CreateUser {
            nik: "EMP-901".to_string(),
            email: "active.route@daylog.co.id".to_string(),
            full_name: "Active Route User".to_string(),
            job_title: Some("Engineer".to_string()),
            timezone: "Asia/Jakarta".to_string(),
            primary_branch_id: None,
            primary_dept_id: None,
        })
        .await
        .expect("create active user");

    let inactive_user = users
        .create(CreateUser {
            nik: "EMP-902".to_string(),
            email: "inactive.route@daylog.co.id".to_string(),
            full_name: "Inactive Route User".to_string(),
            job_title: Some("Engineer".to_string()),
            timezone: "Asia/Jakarta".to_string(),
            primary_branch_id: None,
            primary_dept_id: None,
        })
        .await
        .expect("create inactive user");
    sqlx::query("UPDATE users SET status = 'inactive' WHERE id = $1")
        .bind(inactive_user.id)
        .execute(&pool)
        .await
        .expect("deactivate user");

    // 1. Active user succeeds via GET /api/v1/auth/google/callback
    let active_server = MockServer::start().await;
    mock_google_oidc(
        &active_server,
        "google-sub-route-active",
        "active.route@daylog.co.id",
        true,
        Some("daylog.co.id"),
    )
    .await;
    let active_oidc = Arc::new(oidc_client(&active_server, vec!["daylog.co.id"]));
    let active_app = daylog_server::router::build_app(
        daylog_server::state::AppState::from_pool(pool.clone()).with_google_oidc(Some(active_oidc)),
    );
    let ok_resp = active_app
        .oneshot(
            Request::builder()
                .uri("/api/v1/auth/google/callback?code=valid-route-code&state=csrf-active-state")
                .header(
                    header::COOKIE,
                    "daylog_google_oauth_state=csrf-active-state",
                )
                .body(axum::body::Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(ok_resp.status(), StatusCode::OK);
    let ok_bytes = axum::body::to_bytes(ok_resp.into_body(), usize::MAX)
        .await
        .unwrap();
    let ok_json: serde_json::Value = serde_json::from_slice(&ok_bytes).unwrap();
    assert_eq!(ok_json["user_id"], active_user.id.to_string());

    // 2. Inactive user is rejected with 403 Forbidden via GET /api/v1/auth/google/callback
    let inactive_server = MockServer::start().await;
    mock_google_oidc(
        &inactive_server,
        "google-sub-route-inactive",
        "inactive.route@daylog.co.id",
        true,
        Some("daylog.co.id"),
    )
    .await;
    let inactive_oidc = Arc::new(oidc_client(&inactive_server, vec!["daylog.co.id"]));
    let inactive_app = daylog_server::router::build_app(
        daylog_server::state::AppState::from_pool(pool).with_google_oidc(Some(inactive_oidc)),
    );
    let err_resp = inactive_app
        .oneshot(
            Request::builder()
                .uri("/api/v1/auth/google/callback?code=inactive-route-code&state=csrf-inactive-state")
                .header(header::COOKIE, "daylog_google_oauth_state=csrf-inactive-state")
                .body(axum::body::Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(err_resp.status(), StatusCode::FORBIDDEN);
}
