use std::collections::{HashMap, HashSet};
use std::sync::Arc;

use axum::{
    extract::State,
    http::{HeaderMap, StatusCode},
    response::{IntoResponse, Response},
    routing::post,
    Json, Router,
};
use chrono::NaiveDate;
use daylog_core::ai_governance::{build_safe_prompt, AI_GENERATED_LABEL};
use daylog_integrations::ai_provider::{AiCompletionRequest, AiProvider, AiProviderError};
use serde::{Deserialize, Serialize};
use sqlx::{PgPool, Row};
use thiserror::Error;
use uuid::Uuid;

#[derive(Debug, Error)]
pub enum AiPhase2Error {
    #[error("unauthorized")]
    Unauthorized,
    #[error("forbidden: {0}")]
    Forbidden(String),
    #[error("invalid request: {0}")]
    InvalidRequest(String),
    #[error("AI provider unavailable: {0}")]
    ProviderUnavailable(String),
    #[error("database error: {0}")]
    Database(#[from] sqlx::Error),
}

impl IntoResponse for AiPhase2Error {
    fn into_response(self) -> Response {
        let (status, msg) = match &self {
            Self::Unauthorized => (StatusCode::UNAUTHORIZED, self.to_string()),
            Self::Forbidden(_) => (StatusCode::FORBIDDEN, self.to_string()),
            Self::InvalidRequest(_) => (StatusCode::BAD_REQUEST, self.to_string()),
            Self::ProviderUnavailable(_) => (StatusCode::SERVICE_UNAVAILABLE, self.to_string()),
            Self::Database(_) => (StatusCode::INTERNAL_SERVER_ERROR, self.to_string()),
        };
        (status, Json(serde_json::json!({ "error": msg }))).into_response()
    }
}

#[derive(Debug, Clone)]
pub struct AiPhase2Config {
    pub max_context_entries: usize,
    pub max_tokens: u32,
}

impl Default for AiPhase2Config {
    fn default() -> Self {
        Self {
            max_context_entries: 30,
            max_tokens: 600,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AiSourceCitation {
    pub source_id: Uuid,
    pub entry_date: NaiveDate,
    pub owner_id: Uuid,
    pub owner_name: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AiFactExcerpt {
    pub source_id: Uuid,
    pub entry_date: NaiveDate,
    pub owner_name: String,
    pub excerpt: String,
}

#[derive(Debug, Clone, Deserialize)]
pub struct AiQaRequest {
    pub question: String,
    pub from: NaiveDate,
    pub to: NaiveDate,
}

#[derive(Debug, Clone, Serialize)]
pub struct AiQaResponse {
    pub label: String,
    pub facts: Vec<AiFactExcerpt>,
    pub interpretation: String,
    pub model: String,
    pub redaction_count: usize,
    pub citations: Vec<AiSourceCitation>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct AiComparatorRequest {
    pub from: NaiveDate,
    pub to: NaiveDate,
}

#[derive(Debug, Clone, Serialize)]
pub struct AiComparatorResponse {
    pub label: String,
    pub interpretation: String,
    pub carry_overs: Vec<String>,
    pub blockers: Vec<String>,
    pub recurring_tasks: Vec<String>,
    pub model: String,
    pub redaction_count: usize,
    pub citations: Vec<AiSourceCitation>,
}

#[derive(Clone)]
pub struct AiPhase2Service {
    pool: PgPool,
    provider: Arc<dyn AiProvider>,
    config: AiPhase2Config,
}

impl AiPhase2Service {
    pub fn new(pool: PgPool, provider: Arc<dyn AiProvider>, config: AiPhase2Config) -> Self {
        Self {
            pool,
            provider,
            config,
        }
    }
}

#[derive(Debug, Clone)]
struct AuthorizedEntry {
    id: Uuid,
    owner_id: Uuid,
    owner_name: String,
    entry_date: NaiveDate,
    content_plain: String,
}

pub fn ai_phase2_router(service: AiPhase2Service) -> Router {
    Router::new()
        .route("/api/v1/ai/qa", post(handle_ai_qa))
        .route("/api/v1/ai/comparator", post(handle_ai_comparator))
        .with_state(service)
}

fn extract_actor_id(headers: &HeaderMap) -> Result<Uuid, AiPhase2Error> {
    let raw = headers
        .get("x-user-id")
        .and_then(|v| v.to_str().ok())
        .ok_or(AiPhase2Error::Unauthorized)?;
    Uuid::parse_str(raw.trim()).map_err(|_| AiPhase2Error::Unauthorized)
}

/// Pre-retrieval RBAC query (FR-AI-002, BR-011):
/// Guarantees zero leakage of other users' drafts, out-of-scope branches/departments/teams,
/// or diary content to pure System Administrators (Scenario 7).
async fn load_authorized_entries(
    pool: &PgPool,
    actor_id: Uuid,
    from: NaiveDate,
    to: NaiveDate,
    limit: usize,
) -> Result<Vec<AuthorizedEntry>, AiPhase2Error> {
    let role_rows = sqlx::query(
        r#"
        SELECT role_code, scope_type, scope_target_id
        FROM user_roles
        WHERE user_id = $1
        "#,
    )
    .bind(actor_id)
    .fetch_all(pool)
    .await?;

    let mut has_global_read = false;
    let mut allowed_branches: HashSet<Uuid> = HashSet::new();
    let mut allowed_departments: HashSet<Uuid> = HashSet::new();
    let mut allowed_teams: HashSet<Uuid> = HashSet::new();
    let mut is_manager = false;

    for row in role_rows {
        let role_code: String = row.get("role_code");
        let scope_type: String = row.get("scope_type");
        let target: Option<Uuid> = row.get("scope_target_id");

        // Pure Administrator never reads diary content without separate viewer/manager scope.
        if role_code == "admin" {
            continue;
        }
        if role_code == "manager" || role_code == "viewer" {
            if role_code == "manager" {
                is_manager = true;
            }
            match scope_type.as_str() {
                "global" => has_global_read = true,
                "branch" => {
                    if let Some(id) = target {
                        allowed_branches.insert(id);
                    }
                }
                "department" => {
                    if let Some(id) = target {
                        allowed_departments.insert(id);
                    }
                }
                "team" => {
                    if let Some(id) = target {
                        allowed_teams.insert(id);
                    }
                }
                _ => {}
            }
        }
    }

    let branch_vec: Vec<Uuid> = allowed_branches.into_iter().collect();
    let dept_vec: Vec<Uuid> = allowed_departments.into_iter().collect();
    let team_vec: Vec<Uuid> = allowed_teams.into_iter().collect();

    let rows = sqlx::query(
        r#"
        SELECT de.id, de.user_id, u.full_name, de.entry_date, de.content_html AS content_plain
        FROM diary_entries de
        JOIN users u ON u.id = de.user_id
        WHERE de.entry_date >= $1
          AND de.entry_date <= $2
          AND (
              de.user_id = $3
              OR (
                  de.status IN ('published', 'locked')
                  AND (
                      $4
                      OR u.primary_branch_id = ANY($5)
                      OR u.primary_dept_id = ANY($6)
                      OR EXISTS (
                          SELECT 1 FROM team_memberships tm
                          WHERE tm.user_id = u.id
                            AND tm.team_id = ANY($7)
                      )
                      OR (
                          $8 AND EXISTS (
                              SELECT 1 FROM reporting_relationships rl
                              WHERE rl.employee_id = u.id
                                AND rl.manager_id = $3
                                AND (rl.effective_to IS NULL OR rl.effective_to > NOW())
                          )
                      )
                  )
              )
          )
        ORDER BY de.entry_date ASC, de.id ASC
        LIMIT $9
        "#,
    )
    .bind(from)
    .bind(to)
    .bind(actor_id)
    .bind(has_global_read)
    .bind(&branch_vec)
    .bind(&dept_vec)
    .bind(&team_vec)
    .bind(is_manager)
    .bind(limit as i64)
    .fetch_all(pool)
    .await?;

    Ok(rows
        .into_iter()
        .map(|r| AuthorizedEntry {
            id: r.get("id"),
            owner_id: r.get("user_id"),
            owner_name: r.get("full_name"),
            entry_date: r.get("entry_date"),
            content_plain: r.get("content_plain"),
        })
        .collect())
}

fn extract_comparator_signals(
    entries: &[AuthorizedEntry],
) -> (Vec<String>, Vec<String>, Vec<String>) {
    let mut carry_overs: Vec<String> = Vec::new();
    let mut blockers: Vec<String> = Vec::new();
    let mut task_counts: HashMap<String, usize> = HashMap::new();

    for entry in entries {
        for raw_segment in entry.content_plain.split(['\n', '.']) {
            let segment = raw_segment.trim();
            if segment.is_empty() {
                continue;
            }
            let lower = segment.to_ascii_lowercase();
            if lower.contains("blocker")
                || lower.contains("terhambat")
                || lower.contains("menunggu")
            {
                let item = segment.to_string();
                if !blockers.contains(&item) {
                    blockers.push(item);
                }
            }
            if lower.contains("carry-over")
                || lower.contains("carry over")
                || lower.contains("tertunda")
                || lower.contains("lanjut")
            {
                let item = segment.to_string();
                if !carry_overs.contains(&item) {
                    carry_overs.push(item);
                }
            }
            if let Some(after_colon) = segment.split_once(':').map(|(_, rhs)| rhs.trim()) {
                let normalized = after_colon.to_ascii_lowercase();
                if !normalized.is_empty() {
                    *task_counts.entry(normalized).or_insert(0) += 1;
                }
            }
        }
    }

    let mut recurring_tasks: Vec<String> = task_counts
        .into_iter()
        .filter_map(|(task, count)| if count >= 2 { Some(task) } else { None })
        .collect();
    recurring_tasks.sort();

    (carry_overs, blockers, recurring_tasks)
}

async fn handle_ai_qa(
    State(service): State<AiPhase2Service>,
    headers: HeaderMap,
    Json(req): Json<AiQaRequest>,
) -> Result<Json<AiQaResponse>, AiPhase2Error> {
    let actor_id = extract_actor_id(&headers)?;
    let question = req.question.trim();
    if question.is_empty() {
        return Err(AiPhase2Error::InvalidRequest(
            "question cannot be empty".to_string(),
        ));
    }
    if req.from > req.to {
        return Err(AiPhase2Error::InvalidRequest(
            "invalid date range".to_string(),
        ));
    }

    let entries = load_authorized_entries(
        &service.pool,
        actor_id,
        req.from,
        req.to,
        service.config.max_context_entries,
    )
    .await?;

    let mut blocks: Vec<(String, String)> = Vec::with_capacity(entries.len() + 1);
    blocks.push(("question".to_string(), question.to_string()));
    let mut facts = Vec::with_capacity(entries.len());
    let mut citations = Vec::with_capacity(entries.len());

    for entry in &entries {
        blocks.push((
            format!("diary_{}_{}", entry.entry_date, entry.id),
            entry.content_plain.clone(),
        ));
        facts.push(AiFactExcerpt {
            source_id: entry.id,
            entry_date: entry.entry_date,
            owner_name: entry.owner_name.clone(),
            excerpt: entry.content_plain.clone(),
        });
        citations.push(AiSourceCitation {
            source_id: entry.id,
            entry_date: entry.entry_date,
            owner_id: entry.owner_id,
            owner_name: entry.owner_name.clone(),
        });
    }

    let block_refs: Vec<(&str, &str)> = blocks
        .iter()
        .map(|(k, v)| (k.as_str(), v.as_str()))
        .collect();
    let (system_prompt, user_prompt, mask_stats) = build_safe_prompt(
        "Anda adalah asisten AI Q&A internal Daylog. Pisahkan fakta dari interpretasi AI secara eksplisit.",
        "Jawab pertanyaan bahasa alami berikut hanya berdasarkan entri sumber terisolasi.",
        &block_refs,
    );

    let completion = service
        .provider
        .complete(AiCompletionRequest {
            system_prompt,
            user_prompt,
            max_tokens: service.config.max_tokens,
            temperature: 0.2,
        })
        .await
        .map_err(|e: AiProviderError| AiPhase2Error::ProviderUnavailable(e.to_string()))?;

    Ok(Json(AiQaResponse {
        label: AI_GENERATED_LABEL.to_string(),
        facts,
        interpretation: completion.content,
        model: completion.model,
        redaction_count: mask_stats.redaction_count,
        citations,
    }))
}

async fn handle_ai_comparator(
    State(service): State<AiPhase2Service>,
    headers: HeaderMap,
    Json(req): Json<AiComparatorRequest>,
) -> Result<Json<AiComparatorResponse>, AiPhase2Error> {
    let actor_id = extract_actor_id(&headers)?;
    if req.from > req.to {
        return Err(AiPhase2Error::InvalidRequest(
            "invalid date range".to_string(),
        ));
    }

    let entries = load_authorized_entries(
        &service.pool,
        actor_id,
        req.from,
        req.to,
        service.config.max_context_entries,
    )
    .await?;

    let (carry_overs, blockers, recurring_tasks) = extract_comparator_signals(&entries);
    let mut blocks: Vec<(String, String)> = Vec::with_capacity(entries.len());
    let mut citations = Vec::with_capacity(entries.len());

    for entry in &entries {
        blocks.push((
            format!("diary_{}_{}", entry.entry_date, entry.id),
            entry.content_plain.clone(),
        ));
        citations.push(AiSourceCitation {
            source_id: entry.id,
            entry_date: entry.entry_date,
            owner_id: entry.owner_id,
            owner_name: entry.owner_name.clone(),
        });
    }

    let block_refs: Vec<(&str, &str)> = blocks
        .iter()
        .map(|(k, v)| (k.as_str(), v.as_str()))
        .collect();
    let (system_prompt, user_prompt, mask_stats) = build_safe_prompt(
        "Anda adalah asisten AI Comparator internal Daylog.",
        "Bandingkan rencana hari kerja lalu vs realisasi. Soroti pekerjaan tertunda (carry-over), blocker, dan tugas berulang tanpa progres.",
        &block_refs,
    );

    let completion = service
        .provider
        .complete(AiCompletionRequest {
            system_prompt,
            user_prompt,
            max_tokens: service.config.max_tokens,
            temperature: 0.2,
        })
        .await
        .map_err(|e: AiProviderError| AiPhase2Error::ProviderUnavailable(e.to_string()))?;

    Ok(Json(AiComparatorResponse {
        label: AI_GENERATED_LABEL.to_string(),
        interpretation: completion.content,
        carry_overs,
        blockers,
        recurring_tasks,
        model: completion.model,
        redaction_count: mask_stats.redaction_count,
        citations,
    }))
}
