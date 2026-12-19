use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use axum::{
    extract::State,
    http::{HeaderMap, StatusCode},
    response::{IntoResponse, Response},
    routing::{get, post},
    Json, Router,
};
use chrono::{DateTime, Duration, NaiveDate, Utc};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use thiserror::Error;
use uuid::Uuid;

const ACCESS_TOKEN_TTL_MINUTES: i64 = 15;
const MAX_CALLS_PER_USER_WINDOW: usize = 120;

#[derive(Debug, Error)]
pub enum McpError {
    #[error("unauthorized")]
    Unauthorized,
    #[error("forbidden: missing required scope {0}")]
    Forbidden(String),
    #[error("confirmation required for sensitive write tool")]
    ConfirmationRequired,
    #[error("version conflict: expected {expected}, actual {actual}")]
    VersionConflict { expected: i64, actual: i64 },
    #[error("rate limit exceeded")]
    RateLimited,
    #[error("invalid input: {0}")]
    InvalidInput(String),
}

impl IntoResponse for McpError {
    fn into_response(self) -> Response {
        let status = match &self {
            Self::Unauthorized => StatusCode::UNAUTHORIZED,
            Self::Forbidden(_) => StatusCode::FORBIDDEN,
            Self::ConfirmationRequired | Self::InvalidInput(_) => StatusCode::BAD_REQUEST,
            Self::VersionConflict { .. } => StatusCode::CONFLICT,
            Self::RateLimited => StatusCode::TOO_MANY_REQUESTS,
        };
        (
            status,
            Json(serde_json::json!({ "error": self.to_string() })),
        )
            .into_response()
    }
}

/// Tool definition exposed via MCP (`FR-MCP-001`, PRD Section 17.2).
#[derive(Debug, Clone, Serialize)]
pub struct McpToolSpec {
    pub name: &'static str,
    pub required_scope: &'static str,
    pub requires_confirmation: bool,
    pub description: &'static str,
}

pub const MCP_TOOLS: [McpToolSpec; 7] = [
    McpToolSpec {
        name: "get_my_diary",
        required_scope: "diary:read",
        requires_confirmation: false,
        description: "Membaca diary milik pengguna sendiri untuk tanggal tertentu.",
    },
    McpToolSpec {
        name: "create_diary_entry",
        required_scope: "diary:write",
        requires_confirmation: true,
        description: "Membuat entri diary baru (memerlukan konfirmasi pengguna).",
    },
    McpToolSpec {
        name: "update_diary_entry",
        required_scope: "diary:write",
        requires_confirmation: true,
        description:
            "Memperbarui entri diary dengan validasi expected_version (409) dan konfirmasi.",
    },
    McpToolSpec {
        name: "get_team_diaries",
        required_scope: "team:read",
        requires_confirmation: false,
        description: "Membaca diary tim sesuai cakupan RBAC pengguna.",
    },
    McpToolSpec {
        name: "search_diaries",
        required_scope: "diary:read",
        requires_confirmation: false,
        description: "Mencari diary sesuai hak akses pengguna.",
    },
    McpToolSpec {
        name: "get_integrated_activities",
        required_scope: "activities:read",
        requires_confirmation: false,
        description: "Mengambil daftar aktivitas integrasi harian pengguna.",
    },
    McpToolSpec {
        name: "summarize_diaries",
        required_scope: "diary:read",
        requires_confirmation: false,
        description: "Meringkas catatan diary pengguna dalam rentang tanggal.",
    },
];

#[derive(Debug, Clone, Serialize)]
pub struct TokenPair {
    pub access_token: String,
    pub refresh_token: String,
    pub expires_in_seconds: i64,
    pub token_type: &'static str,
    pub scopes: Vec<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct McpConnectionSummary {
    pub client_id: String,
    pub scopes: Vec<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct McpInvocationLog {
    pub log_id: Uuid,
    pub user_id: Uuid,
    pub client_id: String,
    pub tool_name: String,
    pub required_scope: String,
    pub status_code: u16,
    pub outcome: String,
    pub timestamp: DateTime<Utc>,
}

#[derive(Debug, Clone)]
struct AuthCodeEntry {
    user_id: Uuid,
    client_id: String,
    scopes: Vec<String>,
    code_challenge: String,
}

#[derive(Debug, Clone)]
struct AccessTokenEntry {
    user_id: Uuid,
    client_id: String,
    scopes: Vec<String>,
    expires_at: DateTime<Utc>,
    revoked: bool,
}

#[derive(Debug, Clone)]
struct RefreshTokenEntry {
    user_id: Uuid,
    client_id: String,
    scopes: Vec<String>,
    revoked: bool,
}

#[derive(Debug, Clone)]
struct DiaryRecord {
    content: String,
    version: i64,
}

#[derive(Default)]
struct InnerState {
    auth_codes: HashMap<String, AuthCodeEntry>,
    access_tokens: HashMap<String, AccessTokenEntry>,
    refresh_tokens: HashMap<String, RefreshTokenEntry>,
    diaries: HashMap<(Uuid, NaiveDate), DiaryRecord>,
    invocation_logs: Vec<McpInvocationLog>,
    rate_counts: HashMap<Uuid, usize>,
}

/// Thread-safe state backing the MCP server, OAuth 2.1 PKCE tokens, and invocation logs.
#[derive(Clone, Default)]
pub struct McpState {
    inner: Arc<Mutex<InnerState>>,
}

fn sha256_hex(input: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(input.as_bytes());
    hex::encode(hasher.finalize())
}

impl McpState {
    pub fn seed_diary(&self, user_id: Uuid, date: NaiveDate, content: &str, version: i64) {
        if let Ok(mut guard) = self.inner.lock() {
            guard.diaries.insert(
                (user_id, date),
                DiaryRecord {
                    content: content.to_string(),
                    version,
                },
            );
        }
    }

    pub fn create_auth_code(
        &self,
        user_id: Uuid,
        client_id: &str,
        scopes: Vec<String>,
        code_challenge: String,
    ) -> Result<String, McpError> {
        if code_challenge.trim().is_empty() {
            return Err(McpError::InvalidInput(
                "code_challenge is required".to_string(),
            ));
        }
        let code = format!("mcp_code_{}", Uuid::new_v4().simple());
        let mut guard = self.inner.lock().map_err(|_| McpError::Unauthorized)?;
        guard.auth_codes.insert(
            code.clone(),
            AuthCodeEntry {
                user_id,
                client_id: client_id.to_string(),
                scopes,
                code_challenge,
            },
        );
        Ok(code)
    }

    pub fn exchange_code(&self, code: &str, code_verifier: &str) -> Result<TokenPair, McpError> {
        let mut guard = self.inner.lock().map_err(|_| McpError::Unauthorized)?;
        let entry = guard
            .auth_codes
            .remove(code)
            .ok_or(McpError::Unauthorized)?;
        let expected_hex = sha256_hex(code_verifier);
        if entry.code_challenge != expected_hex {
            return Err(McpError::Unauthorized);
        }
        Ok(Self::issue_tokens(
            &mut guard,
            entry.user_id,
            entry.client_id,
            entry.scopes,
        ))
    }

    pub fn rotate_refresh_token(&self, refresh_token: &str) -> Result<TokenPair, McpError> {
        let mut guard = self.inner.lock().map_err(|_| McpError::Unauthorized)?;
        let (user_id, client_id, scopes) = {
            let entry = guard
                .refresh_tokens
                .get_mut(refresh_token)
                .ok_or(McpError::Unauthorized)?;
            if entry.revoked {
                return Err(McpError::Unauthorized);
            }
            entry.revoked = true;
            (entry.user_id, entry.client_id.clone(), entry.scopes.clone())
        };
        Ok(Self::issue_tokens(&mut guard, user_id, client_id, scopes))
    }

    fn issue_tokens(
        guard: &mut InnerState,
        user_id: Uuid,
        client_id: String,
        scopes: Vec<String>,
    ) -> TokenPair {
        let access_token = format!("mcp_at_{}", Uuid::new_v4().simple());
        let refresh_token = format!("mcp_rt_{}", Uuid::new_v4().simple());
        let expires_at = Utc::now() + Duration::minutes(ACCESS_TOKEN_TTL_MINUTES);

        guard.access_tokens.insert(
            access_token.clone(),
            AccessTokenEntry {
                user_id,
                client_id: client_id.clone(),
                scopes: scopes.clone(),
                expires_at,
                revoked: false,
            },
        );
        guard.refresh_tokens.insert(
            refresh_token.clone(),
            RefreshTokenEntry {
                user_id,
                client_id,
                scopes: scopes.clone(),
                revoked: false,
            },
        );

        TokenPair {
            access_token,
            refresh_token,
            expires_in_seconds: ACCESS_TOKEN_TTL_MINUTES * 60,
            token_type: "Bearer",
            scopes,
        }
    }

    /// Revokes all active access and refresh tokens for a user (manual disconnect or deactivation).
    pub fn revoke_user_tokens(&self, user_id: Uuid) {
        if let Ok(mut guard) = self.inner.lock() {
            for entry in guard.access_tokens.values_mut() {
                if entry.user_id == user_id {
                    entry.revoked = true;
                }
            }
            for entry in guard.refresh_tokens.values_mut() {
                if entry.user_id == user_id {
                    entry.revoked = true;
                }
            }
        }
    }

    pub fn list_connections(&self, user_id: Uuid) -> Vec<McpConnectionSummary> {
        let Ok(guard) = self.inner.lock() else {
            return Vec::new();
        };
        let mut seen = HashMap::<String, Vec<String>>::new();
        for entry in guard.access_tokens.values() {
            if entry.user_id == user_id && !entry.revoked && entry.expires_at > Utc::now() {
                seen.insert(entry.client_id.clone(), entry.scopes.clone());
            }
        }
        seen.into_iter()
            .map(|(client_id, scopes)| McpConnectionSummary { client_id, scopes })
            .collect()
    }

    pub fn list_invocation_logs(&self, user_id: Uuid) -> Vec<McpInvocationLog> {
        let Ok(guard) = self.inner.lock() else {
            return Vec::new();
        };
        guard
            .invocation_logs
            .iter()
            .filter(|l| l.user_id == user_id)
            .cloned()
            .collect()
    }
}

#[derive(Clone)]
pub struct McpService {
    state: McpState,
}

impl McpService {
    pub fn new(state: McpState) -> Self {
        Self { state }
    }
}

fn extract_user_id(headers: &HeaderMap) -> Result<Uuid, McpError> {
    headers
        .get("x-user-id")
        .and_then(|v| v.to_str().ok())
        .and_then(|s| Uuid::parse_str(s).ok())
        .ok_or(McpError::Unauthorized)
}

fn extract_bearer(headers: &HeaderMap) -> Result<String, McpError> {
    let raw = headers
        .get("authorization")
        .and_then(|v| v.to_str().ok())
        .ok_or(McpError::Unauthorized)?;
    raw.strip_prefix("Bearer ")
        .map(str::to_string)
        .ok_or(McpError::Unauthorized)
}

#[derive(Debug, Deserialize)]
struct AuthorizeRequest {
    client_id: String,
    scopes: Vec<String>,
    code_challenge: String,
    code_challenge_method: String,
}

#[derive(Debug, Deserialize)]
struct TokenRequest {
    grant_type: String,
    code: Option<String>,
    code_verifier: Option<String>,
    refresh_token: Option<String>,
}

#[derive(Debug, Deserialize)]
struct ToolCallRequest {
    tool: String,
    #[serde(default)]
    arguments: serde_json::Value,
    #[serde(default)]
    confirmed: bool,
}

async fn authorize_handler(
    State(service): State<McpService>,
    headers: HeaderMap,
    Json(req): Json<AuthorizeRequest>,
) -> Result<Json<serde_json::Value>, McpError> {
    let user_id = extract_user_id(&headers)?;
    if req.code_challenge_method != "S256" {
        return Err(McpError::InvalidInput(
            "only PKCE S256 is supported".to_string(),
        ));
    }
    let code =
        service
            .state
            .create_auth_code(user_id, &req.client_id, req.scopes, req.code_challenge)?;
    Ok(Json(serde_json::json!({ "code": code })))
}

async fn token_handler(
    State(service): State<McpService>,
    Json(req): Json<TokenRequest>,
) -> Result<Json<TokenPair>, McpError> {
    let pair = match req.grant_type.as_str() {
        "authorization_code" => {
            let code = req
                .code
                .ok_or(McpError::InvalidInput("missing code".to_string()))?;
            let verifier = req
                .code_verifier
                .ok_or(McpError::InvalidInput("missing code_verifier".to_string()))?;
            service.state.exchange_code(&code, &verifier)?
        }
        "refresh_token" => {
            let rt = req
                .refresh_token
                .ok_or(McpError::InvalidInput("missing refresh_token".to_string()))?;
            service.state.rotate_refresh_token(&rt)?
        }
        _ => return Err(McpError::InvalidInput("unsupported grant_type".to_string())),
    };
    Ok(Json(pair))
}

async fn list_tools_handler() -> Json<Vec<McpToolSpec>> {
    Json(MCP_TOOLS.to_vec())
}

async fn list_connections_handler(
    State(service): State<McpService>,
    headers: HeaderMap,
) -> Result<Json<Vec<McpConnectionSummary>>, McpError> {
    let user_id = extract_user_id(&headers)?;
    Ok(Json(service.state.list_connections(user_id)))
}

async fn revoke_connections_handler(
    State(service): State<McpService>,
    headers: HeaderMap,
) -> Result<StatusCode, McpError> {
    let user_id = extract_user_id(&headers)?;
    service.state.revoke_user_tokens(user_id);
    Ok(StatusCode::NO_CONTENT)
}

async fn list_logs_handler(
    State(service): State<McpService>,
    headers: HeaderMap,
) -> Result<Json<Vec<McpInvocationLog>>, McpError> {
    let user_id = extract_user_id(&headers)?;
    Ok(Json(service.state.list_invocation_logs(user_id)))
}

async fn call_tool_handler(
    State(service): State<McpService>,
    headers: HeaderMap,
    Json(req): Json<ToolCallRequest>,
) -> Result<Json<serde_json::Value>, McpError> {
    let token = extract_bearer(&headers)?;
    let tool = MCP_TOOLS
        .iter()
        .find(|t| t.name == req.tool)
        .ok_or_else(|| McpError::InvalidInput(format!("unknown tool: {}", req.tool)))?;

    let mut guard = service
        .state
        .inner
        .lock()
        .map_err(|_| McpError::Unauthorized)?;
    let token_entry = guard
        .access_tokens
        .get(&token)
        .cloned()
        .ok_or(McpError::Unauthorized)?;
    if token_entry.revoked || token_entry.expires_at <= Utc::now() {
        return Err(McpError::Unauthorized);
    }

    let count = guard.rate_counts.entry(token_entry.user_id).or_insert(0);
    *count += 1;
    if *count > MAX_CALLS_PER_USER_WINDOW {
        guard.invocation_logs.push(McpInvocationLog {
            log_id: Uuid::new_v4(),
            user_id: token_entry.user_id,
            client_id: token_entry.client_id,
            tool_name: tool.name.to_string(),
            required_scope: tool.required_scope.to_string(),
            status_code: 429,
            outcome: "rate_limited".to_string(),
            timestamp: Utc::now(),
        });
        return Err(McpError::RateLimited);
    }

    if !token_entry.scopes.iter().any(|s| s == tool.required_scope) {
        guard.invocation_logs.push(McpInvocationLog {
            log_id: Uuid::new_v4(),
            user_id: token_entry.user_id,
            client_id: token_entry.client_id,
            tool_name: tool.name.to_string(),
            required_scope: tool.required_scope.to_string(),
            status_code: 403,
            outcome: "forbidden".to_string(),
            timestamp: Utc::now(),
        });
        return Err(McpError::Forbidden(tool.required_scope.to_string()));
    }

    if tool.requires_confirmation && !req.confirmed {
        guard.invocation_logs.push(McpInvocationLog {
            log_id: Uuid::new_v4(),
            user_id: token_entry.user_id,
            client_id: token_entry.client_id,
            tool_name: tool.name.to_string(),
            required_scope: tool.required_scope.to_string(),
            status_code: 400,
            outcome: "confirmation_required".to_string(),
            timestamp: Utc::now(),
        });
        return Err(McpError::ConfirmationRequired);
    }

    let result = match tool.name {
        "update_diary_entry" => {
            let date_str = req.arguments["entry_date"].as_str().unwrap_or("");
            let date = NaiveDate::parse_from_str(date_str, "%Y-%m-%d")
                .map_err(|_| McpError::InvalidInput("invalid entry_date".to_string()))?;
            let expected = req.arguments["expected_version"]
                .as_i64()
                .ok_or_else(|| McpError::InvalidInput("missing expected_version".to_string()))?;
            let content = req.arguments["content"].as_str().unwrap_or("").to_string();

            let key = (token_entry.user_id, date);
            let actual = guard.diaries.get(&key).map(|d| d.version).unwrap_or(0);
            if actual != expected {
                guard.invocation_logs.push(McpInvocationLog {
                    log_id: Uuid::new_v4(),
                    user_id: token_entry.user_id,
                    client_id: token_entry.client_id,
                    tool_name: tool.name.to_string(),
                    required_scope: tool.required_scope.to_string(),
                    status_code: 409,
                    outcome: "version_conflict".to_string(),
                    timestamp: Utc::now(),
                });
                return Err(McpError::VersionConflict { expected, actual });
            }
            let next_version = actual + 1;
            guard.diaries.insert(
                key,
                DiaryRecord {
                    content: content.clone(),
                    version: next_version,
                },
            );
            serde_json::json!({
                "entry_date": date.to_string(),
                "version": next_version,
                "content": content,
            })
        }
        "create_diary_entry" => {
            let date_str = req.arguments["entry_date"].as_str().unwrap_or("");
            let date = NaiveDate::parse_from_str(date_str, "%Y-%m-%d")
                .map_err(|_| McpError::InvalidInput("invalid entry_date".to_string()))?;
            let content = req.arguments["content"].as_str().unwrap_or("").to_string();
            let key = (token_entry.user_id, date);
            guard.diaries.insert(
                key,
                DiaryRecord {
                    content: content.clone(),
                    version: 1,
                },
            );
            serde_json::json!({
                "entry_date": date.to_string(),
                "version": 1,
                "content": content,
            })
        }
        "get_my_diary" => {
            let date_str = req.arguments["entry_date"].as_str().unwrap_or("");
            let date = NaiveDate::parse_from_str(date_str, "%Y-%m-%d")
                .map_err(|_| McpError::InvalidInput("invalid entry_date".to_string()))?;
            match guard.diaries.get(&(token_entry.user_id, date)) {
                Some(d) => serde_json::json!({
                    "entry_date": date.to_string(),
                    "version": d.version,
                    "content": d.content,
                }),
                None => serde_json::json!({ "entry_date": date.to_string(), "entry": null }),
            }
        }
        _ => serde_json::json!({
            "tool": tool.name,
            "status": "ok",
            "user_id": token_entry.user_id,
        }),
    };

    guard.invocation_logs.push(McpInvocationLog {
        log_id: Uuid::new_v4(),
        user_id: token_entry.user_id,
        client_id: token_entry.client_id,
        tool_name: tool.name.to_string(),
        required_scope: tool.required_scope.to_string(),
        status_code: 200,
        outcome: "ok".to_string(),
        timestamp: Utc::now(),
    });

    Ok(Json(result))
}

pub fn mcp_router(service: McpService) -> Router {
    Router::new()
        .route("/api/v1/mcp/oauth/authorize", post(authorize_handler))
        .route("/api/v1/mcp/oauth/token", post(token_handler))
        .route("/api/v1/mcp/tools", get(list_tools_handler))
        .route("/api/v1/mcp/tools/call", post(call_tool_handler))
        .route(
            "/api/v1/mcp/connections",
            get(list_connections_handler).delete(revoke_connections_handler),
        )
        .route("/api/v1/mcp/invocation-logs", get(list_logs_handler))
        .with_state(service)
}
