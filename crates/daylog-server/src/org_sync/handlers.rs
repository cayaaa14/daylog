use super::*;
use crate::error::AppError;
use daylog_integrations::nusawork::HttpNusaworkClient;

pub async fn init_apalis_sync_storage(
    pool: &PgPool,
) -> Result<PostgresStorage<NusaworkSyncJob>, OrgSyncError> {
    let mut migrator = PostgresStorage::migrations();
    migrator.set_ignore_missing(true);
    migrator
        .run(pool)
        .await
        .map_err(|e| OrgSyncError::Apalis(e.to_string()))?;
    Ok(PostgresStorage::new(pool.clone()))
}

pub async fn enqueue_nusawork_sync_job(
    storage: &mut PostgresStorage<NusaworkSyncJob>,
    job: NusaworkSyncJob,
) -> Result<(), OrgSyncError> {
    storage
        .push(job)
        .await
        .map(|_| ())
        .map_err(|e| OrgSyncError::Apalis(e.to_string()))
}

/// Executes a single `NusaworkSyncJob` against the configured `NusaworkConnector`.
pub async fn execute_nusawork_sync_job<C: NusaworkConnector>(
    pool: &PgPool,
    session_store: &PostgresStore,
    connector: &C,
    job: NusaworkSyncJob,
) -> Result<SyncReport, OrgSyncError> {
    let service = NusaworkSyncService::new(pool, session_store);
    service.sync_once(connector, job.trigger_kind).await
}

struct AdminSyncState<C> {
    pool: PgPool,
    session_store: PostgresStore,
    connector: Arc<C>,
}

async fn handle_manual_sync<C: NusaworkConnector + 'static>(
    State(state): State<Arc<AdminSyncState<C>>>,
) -> Result<(StatusCode, Json<SyncReport>), StatusCode> {
    let service = NusaworkSyncService::new(&state.pool, &state.session_store);
    let report = service
        .sync_once(state.connector.as_ref(), SyncTriggerKind::Manual)
        .await
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
    Ok((StatusCode::OK, Json(report)))
}

pub fn admin_org_sync_router<C>(
    pool: PgPool,
    session_store: PostgresStore,
    connector: Arc<C>,
) -> Router
where
    C: NusaworkConnector + 'static,
{
    let state = Arc::new(AdminSyncState {
        pool,
        session_store,
        connector,
    });
    Router::new()
        .route(
            "/api/admin/integrations/nusawork/sync",
            post(handle_manual_sync::<C>),
        )
        .with_state(state)
}

#[derive(Clone)]
struct OptionalNusaworkSyncState {
    pool: PgPool,
    session_store: PostgresStore,
    connector: Option<Arc<HttpNusaworkClient>>,
}

async fn handle_optional_manual_sync(
    State(state): State<OptionalNusaworkSyncState>,
) -> Result<(StatusCode, Json<SyncReport>), AppError> {
    let Some(connector) = state.connector.as_ref() else {
        return Err(AppError::service_unavailable(
            "Nusawork integration is not configured",
        ));
    };
    let service = NusaworkSyncService::new(&state.pool, &state.session_store);
    let report = service
        .sync_once(connector.as_ref(), SyncTriggerKind::Manual)
        .await
        .map_err(|e| AppError::internal(format!("nusawork sync failed: {e}")))?;
    Ok((StatusCode::OK, Json(report)))
}

/// Mounts the manual Nusawork sync endpoint in the unified router, returning `503`
/// explicitly when `NUSAWORK_*` env variables are unconfigured.
pub fn optional_nusawork_sync_router(
    pool: PgPool,
    connector: Option<Arc<HttpNusaworkClient>>,
) -> Router {
    let session_store = PostgresStore::new(pool.clone());
    let state = OptionalNusaworkSyncState {
        pool,
        session_store,
        connector,
    };
    Router::new()
        .route(
            "/api/admin/integrations/nusawork/sync",
            post(handle_optional_manual_sync),
        )
        .with_state(state)
}
