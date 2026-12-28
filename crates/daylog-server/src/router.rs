use axum::{middleware as axum_mw, routing::get, Json, Router};
use daylog_integrations::google_oidc::DEFAULT_GOOGLE_AUTH_ENDPOINT;
use tower_http::compression::CompressionLayer;
use tower_sessions_sqlx_store::PostgresStore;
use utoipa::OpenApi;

use crate::{
    admin::{admin_router, AdminService},
    ai_gateway::{ai_gateway_router, AiGatewayConfig, AiGatewayService},
    ai_phase2::{ai_phase2_router, AiPhase2Config, AiPhase2Service},
    auth::{build_session_layer_from_config, google_auth_router},
    comparator::build_comparator_router,
    dashboard::{dashboard_router, DashboardService},
    diary::diary_router,
    error::{ErrorBody, ErrorEnvelope},
    external_idp::{external_idp_router, ExternalIdpService},
    health::{health_router, readyz_router},
    integrations_api::build_integration_router,
    mcp_server::{mcp_router, McpService},
    middleware::{
        body_limit_middleware, build_cors_layer, http_trace_layer, propagate_request_id_layer,
        rate_limit_middleware, set_request_id_layer, sync_error_request_id_middleware,
        RateLimiters,
    },
    notifications::{notifications_router, NotificationService},
    observability::{http_metrics_middleware, metrics_router, MetricsState},
    org_sync::optional_nusawork_sync_router,
    pull_and_push::pull_and_push_router,
    sales_context::build_sales_context_router,
    search::build_search_router,
    semantic_search::{semantic_search_router, SemanticSearchService},
    standalone_auth::{standalone_auth_router, StandaloneAuthService},
    state::AppState,
    voice::{voice_router, VoiceConfig, VoiceService},
};

/// Combined OpenAPI 3.1 metadata for the unified Daylog server.
#[derive(OpenApi)]
#[openapi(
    info(
        title = "Daylog Unified API",
        version = "1.0.0",
        description = "Unified API surface for Daylog server modules (/healthz, /api/v1/*, /api/v1/mcp/*)."
    ),
    components(schemas(ErrorEnvelope, ErrorBody))
)]
pub struct DaylogOpenApi;

async fn openapi_json_handler() -> Json<utoipa::openapi::OpenApi> {
    Json(DaylogOpenApi::openapi())
}

/// Assembles the unified Axum application router from a shared `AppState`.
pub fn build_app(state: AppState) -> Router {
    let pool = state.pool;
    let ai_provider = state.ai_provider;
    let stt_provider = state.stt_provider;
    let nusawork_client = state.nusawork_client;
    let google_oidc = state.google_oidc;
    let google_auth_endpoint = state
        .config
        .google_oidc
        .as_ref()
        .map(|cfg| cfg.auth_endpoint.clone())
        .unwrap_or_else(|| DEFAULT_GOOGLE_AUTH_ENDPOINT.to_string());
    let secure_cookies = state.config.session_cookie_secure();
    let email_sender = state.email_sender;
    let session_layer =
        build_session_layer_from_config(PostgresStore::new(pool.clone()), &state.config);
    let crm_config = state.config.crm_config;
    let cors_origins = state.config.cors_allowed_origins;
    let metrics_bearer_token = state.config.metrics_bearer_token;
    let mcp_state = state.mcp_state;
    let pull_and_push_state = state.pull_and_push_state;
    let rate_limiters = RateLimiters::default();
    let metrics_state = MetricsState::new(metrics_bearer_token);

    Router::new()
        .route("/api/v1/openapi.json", get(openapi_json_handler))
        .merge(health_router())
        .merge(readyz_router(pool.clone()))
        .merge(metrics_router(metrics_state))
        .merge(optional_nusawork_sync_router(pool.clone(), nusawork_client))
        .merge(google_auth_router(
            pool.clone(),
            google_oidc,
            google_auth_endpoint,
            secure_cookies,
        ))
        .merge(admin_router(AdminService::new(pool.clone())))
        .merge(ai_gateway_router(AiGatewayService::new(
            pool.clone(),
            ai_provider.clone(),
            AiGatewayConfig::default(),
        )))
        .merge(ai_phase2_router(AiPhase2Service::new(
            pool.clone(),
            ai_provider,
            AiPhase2Config::default(),
        )))
        .merge(build_comparator_router(pool.clone()))
        .merge(dashboard_router(DashboardService::new(pool.clone())))
        .merge(diary_router(pool.clone()))
        .merge(external_idp_router(ExternalIdpService::new(pool.clone())))
        .merge(build_integration_router(pool.clone()))
        .merge(mcp_router(McpService::new(mcp_state)))
        .merge(notifications_router(NotificationService::new(
            pool.clone(),
            email_sender,
        )))
        .merge(pull_and_push_router(pull_and_push_state))
        .merge(build_sales_context_router(pool.clone(), crm_config))
        .merge(build_search_router(pool.clone()))
        .merge(semantic_search_router(SemanticSearchService::new(
            pool.clone(),
        )))
        .merge(standalone_auth_router(StandaloneAuthService::new(pool)))
        .merge(voice_router(VoiceService::new(
            stt_provider,
            VoiceConfig::default(),
        )))
        .layer(session_layer)
        .layer(axum_mw::from_fn(body_limit_middleware))
        .layer(axum_mw::from_fn(http_metrics_middleware))
        .layer(axum_mw::from_fn_with_state(
            rate_limiters,
            rate_limit_middleware,
        ))
        .layer(axum_mw::from_fn(sync_error_request_id_middleware))
        .layer(CompressionLayer::new())
        .layer(build_cors_layer(&cors_origins))
        .layer(http_trace_layer())
        .layer(propagate_request_id_layer())
        .layer(set_request_id_layer())
}
