use std::collections::HashMap;

use axum::{
    body::{to_bytes, Body},
    http::{header, Request, StatusCode},
    routing::{get, post},
    Router,
};
use daylog_db::{CreateUser, UserRepository};
use daylog_server::{
    auth::{
        build_session_layer_from_config, build_signed_session_layer, AuthPolicy, AuthService,
        SESSION_USER_ID_KEY,
    },
    router::build_app,
    state::{AppState, ServerConfig},
};
use sqlx::{postgres::PgPoolOptions, PgPool};
use tower::ServiceExt;
use tower_sessions::{MemoryStore, Session};
use tower_sessions_sqlx_store::PostgresStore;
use uuid::Uuid;

fn lazy_pool() -> PgPool {
    PgPoolOptions::new()
        .connect_lazy("postgres://daylog:daylog@127.0.0.1:5432/daylog")
        .expect("lazy pool")
}

fn lookup(pairs: &[(&str, &str)]) -> impl Fn(&str) -> Option<String> {
    let map: HashMap<String, String> = pairs
        .iter()
        .map(|(k, v)| ((*k).to_string(), (*v).to_string()))
        .collect();
    move |key| map.get(key).cloned()
}

fn extract_cookie_pair(set_cookie: &str) -> String {
    set_cookie
        .split(';')
        .next()
        .expect("cookie key=value")
        .trim()
        .to_string()
}

#[tokio::test]
async fn signed_session_layer_sets_flags_verifies_signature_and_handles_revocation() {
    let secret = "k8f92mP4qR7sT1uV3wX6yZ0aB2cD5eF8gH9jK1lM";
    let user_id = Uuid::new_v4();

    async fn login(session: Session) -> StatusCode {
        let uid = Uuid::parse_str("11111111-2222-3333-4444-555555555555").unwrap();
        session.insert(SESSION_USER_ID_KEY, uid).await.unwrap();
        StatusCode::OK
    }

    async fn me(session: Session) -> (StatusCode, String) {
        match session.get::<Uuid>(SESSION_USER_ID_KEY).await.unwrap() {
            Some(uid) => (StatusCode::OK, uid.to_string()),
            None => (StatusCode::UNAUTHORIZED, "none".to_string()),
        }
    }

    async fn logout(session: Session) -> StatusCode {
        session.flush().await.unwrap();
        StatusCode::NO_CONTENT
    }

    let store = MemoryStore::default();
    let prod_app = Router::new()
        .route("/login", post(login))
        .route("/me", get(me))
        .route("/logout", post(logout))
        .layer(build_signed_session_layer(store, secret, true));

    // 1. Login creates signed session cookie with HttpOnly, Secure, SameSite=Lax
    let login_res = prod_app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/login")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(login_res.status(), StatusCode::OK);
    let set_cookie = login_res
        .headers()
        .get(header::SET_COOKIE)
        .expect("Set-Cookie header must be present")
        .to_str()
        .unwrap()
        .to_string();
    assert!(set_cookie.starts_with("daylog_session="), "{set_cookie}");
    assert!(set_cookie.contains("HttpOnly"), "{set_cookie}");
    assert!(set_cookie.contains("Secure"), "{set_cookie}");
    assert!(set_cookie.contains("SameSite=Lax"), "{set_cookie}");
    assert!(!set_cookie.contains(secret), "secret leaked in cookie");

    let cookie_header = extract_cookie_pair(&set_cookie);

    // 2. Valid signed cookie authenticates /me
    let me_res = prod_app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/me")
                .header(header::COOKIE, &cookie_header)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(me_res.status(), StatusCode::OK);
    let body = to_bytes(me_res.into_body(), usize::MAX).await.unwrap();
    assert_eq!(body, "11111111-2222-3333-4444-555555555555");

    // 3. Tampering with cookie signature is rejected
    let tampered = format!("{cookie_header}tampered");
    let tampered_res = prod_app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/me")
                .header(header::COOKIE, tampered)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(tampered_res.status(), StatusCode::UNAUTHORIZED);

    // 4. Logout revokes session so old cookie no longer authenticates
    let logout_res = prod_app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/logout")
                .header(header::COOKIE, &cookie_header)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(logout_res.status(), StatusCode::NO_CONTENT);

    let after_logout = prod_app
        .oneshot(
            Request::builder()
                .uri("/me")
                .header(header::COOKIE, &cookie_header)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(after_logout.status(), StatusCode::UNAUTHORIZED);

    // 5. Development mode omits Secure flag while preserving HttpOnly and SameSite=Lax
    let dev_app = Router::new()
        .route(
            "/login",
            post(move |session: Session| async move {
                session.insert(SESSION_USER_ID_KEY, user_id).await.unwrap();
                StatusCode::OK
            }),
        )
        .layer(build_signed_session_layer(
            MemoryStore::default(),
            "local-dev-secret",
            false,
        ));
    let dev_res = dev_app
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/login")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(dev_res.status(), StatusCode::OK);
    let dev_cookie = dev_res
        .headers()
        .get(header::SET_COOKIE)
        .expect("dev Set-Cookie header")
        .to_str()
        .unwrap();
    assert!(dev_cookie.contains("HttpOnly"), "{dev_cookie}");
    assert!(dev_cookie.contains("SameSite=Lax"), "{dev_cookie}");
    assert!(!dev_cookie.contains("Secure"), "{dev_cookie}");
}

#[tokio::test]
async fn build_app_mounts_session_layer_and_wires_optional_smtp_from_config() {
    let dev_config = ServerConfig::from_lookup(lookup(&[])).unwrap();
    let dev_state = AppState::from_pool(lazy_pool()).with_config(dev_config);
    assert!(
        dev_state.email_sender.is_none(),
        "SMTP must be explicitly disabled when SMTP_HOST is unset"
    );
    let dev_app = build_app(dev_state);
    let health = dev_app
        .oneshot(
            Request::builder()
                .uri("/healthz")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(health.status(), StatusCode::OK);

    let prod_config = ServerConfig::from_lookup(lookup(&[
        ("DAYLOG_ENV", "production"),
        (
            "DATABASE_URL",
            "postgres://daylog:daylog@127.0.0.1:5432/daylog",
        ),
        (
            "SESSION_SECRET",
            "prod-secret-key-with-plenty-of-entropy-0123456789",
        ),
        ("SMTP_HOST", "smtp.example.com"),
        ("SMTP_PORT", "587"),
        ("SMTP_USERNAME", "mailer"),
        ("SMTP_PASSWORD", "super-secret-smtp-pass"),
        ("SMTP_FROM", "noreply@example.com"),
    ]))
    .unwrap();
    let prod_state = AppState::from_pool(lazy_pool()).with_config(prod_config);
    assert!(
        prod_state.email_sender.is_some(),
        "SMTP sender must be wired when SMTP_* env vars are configured"
    );
    let prod_app = build_app(prod_state);
    let health_prod = prod_app
        .oneshot(
            Request::builder()
                .uri("/healthz")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(health_prod.status(), StatusCode::OK);
}

#[sqlx::test(migrations = "../daylog-db/migrations")]
async fn postgres_signed_session_created_and_revoked_via_revoke_all_user_sessions(pool: PgPool) {
    let store = PostgresStore::new(pool.clone());
    store.migrate().await.expect("migrate tower_sessions table");

    let config = ServerConfig::from_lookup(lookup(&[
        ("DAYLOG_ENV", "production"),
        (
            "DATABASE_URL",
            "postgres://daylog:daylog@127.0.0.1:5432/daylog",
        ),
        (
            "SESSION_SECRET",
            "prod-postgres-session-secret-key-at-least-32-bytes",
        ),
    ]))
    .unwrap();

    let user = UserRepository::new(&pool)
        .create(CreateUser {
            nik: "EMP-SESS-01".to_string(),
            email: "session.test@daylog.co.id".to_string(),
            full_name: "Session Test User".to_string(),
            job_title: Some("Engineer".to_string()),
            timezone: "Asia/Jakarta".to_string(),
            primary_branch_id: None,
            primary_dept_id: None,
        })
        .await
        .expect("create user");
    let user_id = user.id;

    let setup_auth = AuthService::new(&pool, &store, AuthPolicy::default());
    setup_auth
        .set_local_password(user_id, &user.nik, "StrongPass!2026")
        .await
        .expect("set local password");

    let layer = build_session_layer_from_config(store.clone(), &config);
    let login_pool = pool.clone();
    let login_store = store.clone();

    let app = Router::new()
        .route(
            "/login",
            post(move |session: Session| {
                let login_pool = login_pool.clone();
                let login_store = login_store.clone();
                async move {
                    let auth = AuthService::new(&login_pool, &login_store, AuthPolicy::default());
                    auth.login_with_local_nik("EMP-SESS-01", "StrongPass!2026", None, &session)
                        .await
                        .expect("login with local password");
                    StatusCode::OK
                }
            }),
        )
        .route(
            "/me",
            get(|session: Session| async move {
                match session.get::<Uuid>(SESSION_USER_ID_KEY).await.unwrap() {
                    Some(_) => StatusCode::OK,
                    None => StatusCode::UNAUTHORIZED,
                }
            }),
        )
        .layer(layer);

    let login_res = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/login")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(login_res.status(), StatusCode::OK);
    let set_cookie = login_res
        .headers()
        .get(header::SET_COOKIE)
        .expect("Set-Cookie header")
        .to_str()
        .unwrap()
        .to_string();
    assert!(set_cookie.contains("HttpOnly"), "{set_cookie}");
    assert!(set_cookie.contains("Secure"), "{set_cookie}");
    assert!(set_cookie.contains("SameSite=Lax"), "{set_cookie}");
    let cookie_header = extract_cookie_pair(&set_cookie);

    // Session is active before revocation
    let before = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/me")
                .header(header::COOKIE, &cookie_header)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(before.status(), StatusCode::OK);

    // Revoke all sessions for the user via AuthService::revoke_all_user_sessions
    let auth = AuthService::new(&pool, &store, AuthPolicy::default());
    let revoked = auth
        .revoke_all_user_sessions(user_id)
        .await
        .expect("revoke_all_user_sessions");
    assert_eq!(revoked, 1);

    // Old signed cookie is no longer valid after DB revocation
    let after = app
        .oneshot(
            Request::builder()
                .uri("/me")
                .header(header::COOKIE, &cookie_header)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(after.status(), StatusCode::UNAUTHORIZED);
}
