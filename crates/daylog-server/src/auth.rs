use std::str::FromStr;
use std::sync::Arc;

use argon2::password_hash::rand_core::OsRng;
use argon2::password_hash::{PasswordHash, PasswordHasher, PasswordVerifier, SaltString};
use argon2::Argon2;
use axum::extract::{Query, State};
use axum::http::header::{COOKIE, LOCATION, SET_COOKIE};
use axum::http::{HeaderMap, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use axum::{Json, Router};
use chrono::{Duration, Utc};
use daylog_db::users::UsersRepository;
use daylog_db::{CreateUserIdentity, User, UserIdentityRepository, UserRepository};
use daylog_integrations::google_oidc::{GoogleOidcClient, GoogleOidcError};
use rand::RngCore;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use sqlx::PgPool;
use thiserror::Error;
use totp_rs::{Algorithm, Secret, TOTP};
use tower_sessions::cookie::{Key, SameSite};
use tower_sessions::service::SignedCookie;
use tower_sessions::session::Id as SessionId;
use tower_sessions::{Expiry, Session, SessionManagerLayer, SessionStore};
use tower_sessions_sqlx_store::PostgresStore;
use uuid::Uuid;

use crate::error::AppError;

pub const SESSION_USER_ID_KEY: &str = "auth_user_id";

#[derive(Debug, Clone)]
pub struct AuthPolicy {
    pub max_failed_attempts: i64,
    pub lockout_duration: Duration,
    pub reset_token_ttl: Duration,
}

impl Default for AuthPolicy {
    fn default() -> Self {
        Self {
            max_failed_attempts: 5,
            lockout_duration: Duration::minutes(15),
            reset_token_ttl: Duration::minutes(30),
        }
    }
}

#[derive(Debug, Error)]
pub enum AuthError {
    #[error("Akun Anda sudah tidak aktif. Hubungi Administrator.")]
    AccountInactive,
    #[error("invalid NIK or password")]
    InvalidCredentials,
    #[error("too many failed login attempts; account temporarily locked")]
    LockedOut,
    #[error("invalid or expired password reset token")]
    InvalidResetToken,
    #[error("MFA TOTP code required or invalid")]
    InvalidTotpCode,
    #[error("cannot remove the last active login method")]
    CannotRemoveLastLoginMethod,
    #[error("user not provisioned for Google SSO auto-linking")]
    UserNotProvisioned,
    #[error("login identity has been revoked")]
    IdentityRevoked,
    #[error("Google OIDC verification failed: {0}")]
    GoogleOidc(#[from] GoogleOidcError),
    #[error("database error: {0}")]
    Db(#[from] sqlx::Error),
    #[error("session error: {0}")]
    Session(String),
    #[error("password hashing error: {0}")]
    PasswordHash(String),
}

pub fn build_session_layer(store: PostgresStore) -> SessionManagerLayer<PostgresStore> {
    SessionManagerLayer::new(store)
        .with_name("daylog_session")
        .with_http_only(true)
        .with_secure(true)
        .with_same_site(SameSite::Lax)
        .with_expiry(Expiry::OnInactivity(time::Duration::hours(24)))
}

/// Derives a 64-byte cookie signing key from the configured `SESSION_SECRET`.
fn derive_session_cookie_key(secret: &str) -> Key {
    let mut part1 = Sha256::new();
    part1.update(b"daylog-session-cookie-signing-v1:");
    part1.update(secret.as_bytes());

    let mut part2 = Sha256::new();
    part2.update(b"daylog-session-cookie-encryption-v1:");
    part2.update(secret.as_bytes());

    let mut master = [0u8; 64];
    master[..32].copy_from_slice(&part1.finalize());
    master[32..].copy_from_slice(&part2.finalize());
    Key::from(&master)
}

/// Builds a signed `SessionManagerLayer` for any `SessionStore`.
///
/// Sets `HttpOnly`, `SameSite=Lax`, and `Secure` according to `secure`
/// (`true` outside development mode, `false` in local development).
pub fn build_signed_session_layer<S>(
    store: S,
    secret: &str,
    secure: bool,
) -> SessionManagerLayer<S, SignedCookie>
where
    S: SessionStore + Clone,
{
    let key = derive_session_cookie_key(secret);
    SessionManagerLayer::new(store)
        .with_name("daylog_session")
        .with_http_only(true)
        .with_secure(secure)
        .with_same_site(SameSite::Lax)
        .with_expiry(Expiry::OnInactivity(time::Duration::hours(24)))
        .with_signed(key)
}

/// Builds the production/development signed PostgreSQL session layer from `ServerConfig`.
pub fn build_session_layer_from_config(
    store: PostgresStore,
    config: &crate::state::ServerConfig,
) -> SessionManagerLayer<PostgresStore, SignedCookie> {
    build_signed_session_layer(
        store,
        config.session_secret_for_signing(),
        config.session_cookie_secure(),
    )
}

pub fn hash_password(plain: &str) -> Result<String, AuthError> {
    let salt = SaltString::generate(&mut OsRng);
    Argon2::default()
        .hash_password(plain.as_bytes(), &salt)
        .map(|h| h.to_string())
        .map_err(|e| AuthError::PasswordHash(e.to_string()))
}

pub fn verify_password(plain: &str, hash: &str) -> Result<bool, AuthError> {
    let parsed = PasswordHash::new(hash).map_err(|e| AuthError::PasswordHash(e.to_string()))?;
    Ok(Argon2::default()
        .verify_password(plain.as_bytes(), &parsed)
        .is_ok())
}

pub fn generate_totp_secret() -> String {
    Secret::generate_secret().to_encoded().to_string()
}

pub fn verify_totp_code(secret_base32: &str, code: &str) -> Result<bool, AuthError> {
    let bytes = Secret::Encoded(secret_base32.to_string())
        .to_bytes()
        .map_err(|_| AuthError::InvalidTotpCode)?;
    let totp = TOTP::new(
        Algorithm::SHA1,
        6,
        1,
        30,
        bytes,
        Some("Daylog".to_string()),
        "daylog-user".to_string(),
    )
    .map_err(|_| AuthError::InvalidTotpCode)?;
    totp.check_current(code)
        .map_err(|_| AuthError::InvalidTotpCode)
}

fn sha256_hex(input: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(input.as_bytes());
    hex::encode(hasher.finalize())
}

fn generate_random_token_hex() -> String {
    let mut buf = [0u8; 32];
    rand::thread_rng().fill_bytes(&mut buf);
    hex::encode(buf)
}

pub struct AuthService<'a> {
    pool: &'a PgPool,
    session_store: &'a PostgresStore,
    policy: AuthPolicy,
}

impl<'a> AuthService<'a> {
    pub fn new(pool: &'a PgPool, session_store: &'a PostgresStore, policy: AuthPolicy) -> Self {
        Self {
            pool,
            session_store,
            policy,
        }
    }

    fn users_repo(&self) -> UsersRepository {
        UsersRepository::new(self.pool.clone())
    }

    async fn establish_session(&self, user_id: Uuid, session: &Session) -> Result<(), AuthError> {
        session
            .insert(SESSION_USER_ID_KEY, user_id)
            .await
            .map_err(|e| AuthError::Session(e.to_string()))?;
        session
            .save()
            .await
            .map_err(|e| AuthError::Session(e.to_string()))?;

        let sid = session
            .id()
            .ok_or_else(|| AuthError::Session("session missing ID after save".to_string()))?
            .to_string();

        self.users_repo().upsert_session(&sid, user_id).await?;

        Ok(())
    }

    pub async fn login_with_google(
        &self,
        oidc: &GoogleOidcClient,
        authorization_code: &str,
        session: &Session,
    ) -> Result<User, AuthError> {
        let verified = oidc.exchange_and_verify(authorization_code).await?;

        let users = UserRepository::new(self.pool);
        let identities = UserIdentityRepository::new(self.pool);

        let user = if let Some(existing_identity) = identities
            .find_by_provider_subject("google", &verified.sub)
            .await
            .map_err(|e| match e {
                daylog_db::DbError::Sqlx(se) => AuthError::Db(se),
            })? {
            let existing_user = users
                .find_by_id(existing_identity.user_id)
                .await
                .map_err(|e| match e {
                    daylog_db::DbError::Sqlx(se) => AuthError::Db(se),
                })?
                .ok_or(AuthError::UserNotProvisioned)?;

            if existing_user.status != "active" {
                self.revoke_all_user_sessions(existing_user.id).await?;
                return Err(AuthError::AccountInactive);
            }

            if !existing_identity.is_active || existing_identity.revoked_at.is_some() {
                return Err(AuthError::IdentityRevoked);
            }

            existing_user
        } else {
            // Anti-account takeover: auto-link ONLY to an existing provisioned active employee
            // matching the verified Workspace email, and never silently re-link an explicitly
            // revoked Google identity.
            let provisioned = users
                .find_by_email(&verified.email)
                .await
                .map_err(|e| match e {
                    daylog_db::DbError::Sqlx(se) => AuthError::Db(se),
                })?
                .ok_or(AuthError::UserNotProvisioned)?;

            if provisioned.status != "active" {
                return Err(AuthError::AccountInactive);
            }

            let has_revoked_google = self
                .users_repo()
                .has_revoked_google_identity(provisioned.id)
                .await?;

            if has_revoked_google {
                return Err(AuthError::IdentityRevoked);
            }

            identities
                .create(CreateUserIdentity {
                    user_id: provisioned.id,
                    provider: "google".to_string(),
                    provider_subject: verified.sub,
                    password_hash: None,
                    mfa_enabled: false,
                })
                .await
                .map_err(|e| match e {
                    daylog_db::DbError::Sqlx(se) => AuthError::Db(se),
                })?;

            provisioned
        };

        if user.status != "active" {
            self.revoke_all_user_sessions(user.id).await?;
            return Err(AuthError::AccountInactive);
        }

        self.establish_session(user.id, session).await?;
        Ok(user)
    }

    pub async fn set_local_password(
        &self,
        user_id: Uuid,
        nik: &str,
        plain_password: &str,
    ) -> Result<(), AuthError> {
        let hash = hash_password(plain_password)?;
        self.users_repo()
            .upsert_local_password(user_id, nik, &hash)
            .await?;
        Ok(())
    }

    async fn is_locked_out(&self, identifier: &str) -> Result<bool, AuthError> {
        let cutoff = Utc::now() - self.policy.lockout_duration;
        let failed_count = self
            .users_repo()
            .count_recent_failed_attempts(identifier, cutoff)
            .await?;
        Ok(failed_count >= self.policy.max_failed_attempts)
    }

    async fn record_login_attempt(
        &self,
        identifier: &str,
        succeeded: bool,
    ) -> Result<(), AuthError> {
        self.users_repo()
            .record_login_attempt(identifier, succeeded)
            .await?;
        Ok(())
    }

    async fn clear_failed_attempts(&self, identifier: &str) -> Result<(), AuthError> {
        self.users_repo().clear_failed_attempts(identifier).await?;
        Ok(())
    }

    pub async fn login_with_local_nik(
        &self,
        nik: &str,
        plain_password: &str,
        totp_code: Option<&str>,
        session: &Session,
    ) -> Result<User, AuthError> {
        if self.is_locked_out(nik).await? {
            return Err(AuthError::LockedOut);
        }

        let users = UserRepository::new(self.pool);
        let Some(user) = users.find_by_nik(nik).await.map_err(|e| match e {
            daylog_db::DbError::Sqlx(se) => AuthError::Db(se),
        })?
        else {
            self.record_login_attempt(nik, false).await?;
            return Err(AuthError::InvalidCredentials);
        };

        if user.status != "active" {
            self.revoke_all_user_sessions(user.id).await?;
            return Err(AuthError::AccountInactive);
        }

        let row = self.users_repo().local_credentials(user.id).await?;

        let Some(daylog_db::users::LocalCredentials {
            password_hash: Some(password_hash),
            mfa_enabled,
            totp_secret,
        }) = row
        else {
            self.record_login_attempt(nik, false).await?;
            return Err(AuthError::InvalidCredentials);
        };

        if !verify_password(plain_password, &password_hash)? {
            self.record_login_attempt(nik, false).await?;
            return Err(AuthError::InvalidCredentials);
        }

        if mfa_enabled {
            let valid = match (totp_secret.as_deref(), totp_code) {
                (Some(secret), Some(code)) => verify_totp_code(secret, code).unwrap_or(false),
                _ => false,
            };
            if !valid {
                self.record_login_attempt(nik, false).await?;
                return Err(AuthError::InvalidTotpCode);
            }
        }

        self.clear_failed_attempts(nik).await?;
        self.record_login_attempt(nik, true).await?;
        self.establish_session(user.id, session).await?;
        Ok(user)
    }

    pub async fn enable_mfa_totp(
        &self,
        user_id: Uuid,
        secret_base32: &str,
    ) -> Result<(), AuthError> {
        self.users_repo()
            .enable_mfa_totp(user_id, secret_base32)
            .await?;
        Ok(())
    }

    pub async fn create_password_reset_token(&self, user_id: Uuid) -> Result<String, AuthError> {
        let raw_token = generate_random_token_hex();
        let token_hash = sha256_hex(&raw_token);
        let expires_at = Utc::now() + self.policy.reset_token_ttl;

        self.users_repo()
            .insert_password_reset_token(user_id, &token_hash, expires_at)
            .await?;

        Ok(raw_token)
    }

    pub async fn reset_password_with_token(
        &self,
        raw_token: &str,
        new_password: &str,
    ) -> Result<(), AuthError> {
        let token_hash = sha256_hex(raw_token);
        let user_id = self
            .users_repo()
            .consume_password_reset_token(&token_hash)
            .await?;

        let user_id = user_id.ok_or(AuthError::InvalidResetToken)?;
        let users = UserRepository::new(self.pool);
        let user = users
            .find_by_id(user_id)
            .await
            .map_err(|e| match e {
                daylog_db::DbError::Sqlx(se) => AuthError::Db(se),
            })?
            .ok_or(AuthError::InvalidResetToken)?;

        self.set_local_password(user.id, &user.nik, new_password)
            .await?;
        self.clear_failed_attempts(&user.nik).await?;
        self.revoke_all_user_sessions(user.id).await?;
        Ok(())
    }

    pub async fn unlink_identity(&self, user_id: Uuid, provider: &str) -> Result<(), AuthError> {
        let active_count = self.users_repo().count_active_identities(user_id).await?;

        if active_count <= 1 {
            return Err(AuthError::CannotRemoveLastLoginMethod);
        }

        self.users_repo()
            .revoke_identity_provider(user_id, provider)
            .await?;

        Ok(())
    }

    pub async fn revoke_all_user_sessions(&self, user_id: Uuid) -> Result<u64, AuthError> {
        let session_ids = self.users_repo().session_ids_for_user(user_id).await?;

        let mut revoked = 0u64;
        for sid_str in &session_ids {
            if let Ok(sid) = SessionId::from_str(sid_str) {
                self.session_store
                    .delete(&sid)
                    .await
                    .map_err(|e| AuthError::Session(e.to_string()))?;
            }
            revoked += 1;
        }

        self.users_repo().delete_user_sessions(user_id).await?;

        Ok(revoked)
    }

    pub async fn deactivate_user(&self, user_id: Uuid) -> Result<u64, AuthError> {
        let repo = self.users_repo();
        repo.mark_user_inactive(user_id).await?;
        repo.revoke_all_identities(user_id).await?;

        self.revoke_all_user_sessions(user_id).await
    }

    pub async fn is_session_active(&self, session_id: &str) -> Result<bool, AuthError> {
        let tracked = self.users_repo().session_exists(session_id).await?;

        if !tracked {
            return Ok(false);
        }

        let sid = SessionId::from_str(session_id).map_err(|e| AuthError::Session(e.to_string()))?;
        let record = self
            .session_store
            .load(&sid)
            .await
            .map_err(|e| AuthError::Session(e.to_string()))?;

        Ok(record.is_some())
    }
}

const GOOGLE_OAUTH_STATE_COOKIE: &str = "daylog_google_oauth_state";

#[derive(Clone)]
struct GoogleAuthState {
    pool: PgPool,
    session_store: PostgresStore,
    oidc: Option<Arc<GoogleOidcClient>>,
    auth_endpoint: String,
    secure_cookies: bool,
}

#[derive(Debug, Deserialize)]
pub struct GoogleCallbackQuery {
    pub code: Option<String>,
    pub state: Option<String>,
    pub error: Option<String>,
}

#[derive(Debug, Serialize)]
pub struct GoogleLoginResponse {
    pub user_id: Uuid,
    pub nik: String,
    pub email: String,
    pub full_name: String,
    pub status: String,
}

fn extract_cookie_value(headers: &HeaderMap, name: &str) -> Option<String> {
    let prefix = format!("{name}=");
    headers
        .get_all(COOKIE)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|raw| raw.split(';'))
        .map(str::trim)
        .find_map(|pair| pair.strip_prefix(&prefix).map(ToString::to_string))
}

async fn google_start_handler(State(state): State<GoogleAuthState>) -> Result<Response, AppError> {
    let Some(oidc) = state.oidc.as_ref() else {
        return Err(AppError::service_unavailable(
            "Google OIDC login is not configured",
        ));
    };

    let oauth_state = generate_random_token_hex();
    let redirect_url = oidc
        .authorization_url(&state.auth_endpoint, &oauth_state)
        .map_err(|e| AppError::from(AuthError::GoogleOidc(e)))?;

    let location = HeaderValue::from_str(&redirect_url)
        .map_err(|e| AppError::internal(format!("invalid Google authorization URL: {e}")))?;
    let secure_attr = if state.secure_cookies { "; Secure" } else { "" };
    let cookie_val = format!(
        "{GOOGLE_OAUTH_STATE_COOKIE}={oauth_state}; HttpOnly; SameSite=Lax; Path=/api/v1/auth/google; Max-Age=600{secure_attr}"
    );
    let set_cookie = HeaderValue::from_str(&cookie_val)
        .map_err(|e| AppError::internal(format!("invalid OAuth state cookie: {e}")))?;

    let mut response = StatusCode::FOUND.into_response();
    response.headers_mut().insert(LOCATION, location);
    response.headers_mut().append(SET_COOKIE, set_cookie);
    Ok(response)
}

async fn google_callback_handler(
    State(state): State<GoogleAuthState>,
    headers: HeaderMap,
    Query(query): Query<GoogleCallbackQuery>,
    session: Session,
) -> Result<Response, AppError> {
    let Some(oidc) = state.oidc.as_ref() else {
        return Err(AppError::service_unavailable(
            "Google OIDC login is not configured",
        ));
    };

    if let Some(err) = query.error.as_deref().filter(|s| !s.trim().is_empty()) {
        return Err(AppError::unauthorized(format!(
            "Google OIDC authorization error: {err}"
        )));
    }

    let code = query
        .code
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| AppError::bad_request("missing required OAuth authorization code"))?;

    let expected_state = extract_cookie_value(&headers, GOOGLE_OAUTH_STATE_COOKIE)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| AppError::bad_request("missing OAuth state cookie"))?;
    let provided_state = query.state.as_deref().unwrap_or_default();
    if provided_state.is_empty() || provided_state != expected_state {
        return Err(AppError::bad_request("invalid OAuth state parameter"));
    }

    let auth = AuthService::new(&state.pool, &state.session_store, AuthPolicy::default());
    let user = auth
        .login_with_google(oidc, code, &session)
        .await
        .map_err(AppError::from)?;

    let body = GoogleLoginResponse {
        user_id: user.id,
        nik: user.nik,
        email: user.email,
        full_name: user.full_name,
        status: user.status,
    };

    let secure_attr = if state.secure_cookies { "; Secure" } else { "" };
    let clear_cookie = format!(
        "{GOOGLE_OAUTH_STATE_COOKIE}=; HttpOnly; SameSite=Lax; Path=/api/v1/auth/google; Max-Age=0{secure_attr}"
    );
    let mut response = (StatusCode::OK, Json(body)).into_response();
    if let Ok(header_val) = HeaderValue::from_str(&clear_cookie) {
        response.headers_mut().append(SET_COOKIE, header_val);
    }
    Ok(response)
}

/// Builds the Google OIDC login start and callback router backed by `PostgresStore` sessions.
pub fn google_auth_router(
    pool: PgPool,
    oidc: Option<Arc<GoogleOidcClient>>,
    auth_endpoint: String,
    secure_cookies: bool,
) -> Router {
    let session_store = PostgresStore::new(pool.clone());
    let state = GoogleAuthState {
        pool,
        session_store: session_store.clone(),
        oidc,
        auth_endpoint,
        secure_cookies,
    };

    Router::new()
        .route("/api/v1/auth/google/start", get(google_start_handler))
        .route("/api/v1/auth/google/callback", get(google_callback_handler))
        .layer(build_session_layer(session_store).with_secure(secure_cookies))
        .with_state(state)
}
