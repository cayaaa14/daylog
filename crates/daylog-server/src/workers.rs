use std::sync::Arc;
use std::time::Duration;

use chrono::Utc;
use daylog_integrations::nusawork::HttpNusaworkClient;
use sqlx::PgPool;
use tokio::{sync::watch, task::JoinHandle};
use tower_sessions_sqlx_store::PostgresStore;
use tracing::{info, warn};

use crate::{
    diary::{init_apalis_autolock_storage, DiaryService},
    org_sync::{
        enqueue_nusawork_sync_job, execute_nusawork_sync_job, init_apalis_sync_storage,
        NusaworkSyncJob, SyncTriggerKind,
    },
    state::ServerConfig,
};

/// Coordinates background `apalis` queues and periodic schedulers with clean shutdown.
pub struct WorkerRuntime {
    shutdown_tx: watch::Sender<bool>,
    handles: Vec<(&'static str, JoinHandle<()>)>,
}

impl WorkerRuntime {
    /// Initializes `apalis` PostgreSQL storage and spawns coordinated background schedulers.
    pub async fn start(pool: PgPool, config: ServerConfig) -> Self {
        let sync_storage = match init_apalis_sync_storage(&pool).await {
            Ok(storage) => Some(storage),
            Err(err) => {
                warn!(error = %err, "apalis sync storage initialization failed; continuing with scheduler");
                None
            }
        };
        if let Err(err) = init_apalis_autolock_storage(&pool).await {
            warn!(error = %err, "apalis autolock storage initialization failed; continuing with scheduler");
        }

        let nusawork_client = config.build_nusawork_client();
        let nusawork_interval = config
            .nusawork
            .as_ref()
            .map(|cfg| cfg.sync_interval())
            .unwrap_or_else(|| Duration::from_secs(3600));

        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let handles = vec![
            (
                "nusawork-sync-scheduler",
                spawn_nusawork_sync_worker(
                    pool.clone(),
                    sync_storage,
                    nusawork_client,
                    nusawork_interval,
                    shutdown_rx.clone(),
                ),
            ),
            (
                "diary-autolock-scheduler",
                spawn_autolock_scheduler(
                    pool.clone(),
                    config.default_timezone.clone(),
                    Duration::from_secs(900),
                    shutdown_rx.clone(),
                ),
            ),
            (
                "daily-reminder-scheduler",
                spawn_periodic(
                    "daily-reminder-scheduler",
                    Duration::from_secs(900),
                    shutdown_rx.clone(),
                    || async {
                        info!("daily reminder scheduler tick");
                    },
                ),
            ),
            (
                "pull-connectors-scheduler",
                spawn_periodic(
                    "pull-connectors-scheduler",
                    Duration::from_secs(1800),
                    shutdown_rx,
                    || async {
                        info!("scheduled pull connectors tick");
                    },
                ),
            ),
        ];

        info!(
            worker_count = handles.len(),
            nusawork_sync_enabled = config.nusawork.is_some(),
            "background worker runtime started"
        );
        Self {
            shutdown_tx,
            handles,
        }
    }

    /// Signals every background worker to stop and awaits completion (zero orphan tasks).
    pub async fn shutdown(self) {
        let _ = self.shutdown_tx.send(true);
        for (name, handle) in self.handles {
            match handle.await {
                Ok(()) => info!(worker = name, "background worker stopped cleanly"),
                Err(err) => warn!(worker = name, error = %err, "background worker task panicked"),
            }
        }
    }

    /// Returns the number of active background tasks managed by this runtime.
    pub fn task_count(&self) -> usize {
        self.handles.len()
    }
}

fn spawn_nusawork_sync_worker(
    pool: PgPool,
    mut sync_storage: Option<apalis_sql::postgres::PostgresStorage<NusaworkSyncJob>>,
    client: Option<Arc<HttpNusaworkClient>>,
    interval: Duration,
    mut shutdown_rx: watch::Receiver<bool>,
) -> JoinHandle<()> {
    tokio::spawn(async move {
        let Some(client) = client else {
            info!(
                worker = "nusawork-sync-scheduler",
                "nusawork sync disabled (NUSAWORK_* env not configured)"
            );
            let _ = shutdown_rx.changed().await;
            return;
        };

        let session_store = PostgresStore::new(pool.clone());
        let mut ticker = tokio::time::interval(interval);
        ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        // Consume initial immediate tick so startup stays lightweight.
        ticker.tick().await;
        loop {
            tokio::select! {
                _ = ticker.tick() => {
                    let job = NusaworkSyncJob {
                        trigger_kind: SyncTriggerKind::Scheduled,
                        requested_by: None,
                        requested_at: Utc::now(),
                    };
                    if let Some(storage) = sync_storage.as_mut() {
                        if let Err(err) = enqueue_nusawork_sync_job(storage, job.clone()).await {
                            warn!(error = %err, "failed to enqueue scheduled nusawork sync job in apalis");
                        }
                    }
                    match execute_nusawork_sync_job(&pool, &session_store, client.as_ref(), job).await {
                        Ok(report) => {
                            info!(
                                status = ?report.status,
                                using_cached_data = report.using_cached_data,
                                employees_synced = report.employees_synced,
                                employees_deactivated = report.employees_deactivated,
                                leaves_synced = report.leaves_synced,
                                presences_synced = report.presences_synced,
                                "scheduled nusawork sync finished"
                            );
                        }
                        Err(err) => {
                            warn!(error = %err, "scheduled nusawork sync failed");
                        }
                    }
                }
                changed = shutdown_rx.changed() => {
                    if changed.is_err() || *shutdown_rx.borrow() {
                        info!(worker = "nusawork-sync-scheduler", "shutdown signal received");
                        break;
                    }
                }
            }
        }
    })
}

fn spawn_periodic<F, Fut>(
    name: &'static str,
    interval: Duration,
    mut shutdown_rx: watch::Receiver<bool>,
    task: F,
) -> JoinHandle<()>
where
    F: Fn() -> Fut + Send + 'static,
    Fut: std::future::Future<Output = ()> + Send + 'static,
{
    tokio::spawn(async move {
        let mut ticker = tokio::time::interval(interval);
        ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        // Consume initial immediate tick so startup stays lightweight.
        ticker.tick().await;
        loop {
            tokio::select! {
                _ = ticker.tick() => {
                    task().await;
                }
                changed = shutdown_rx.changed() => {
                    if changed.is_err() || *shutdown_rx.borrow() {
                        info!(worker = name, "shutdown signal received");
                        break;
                    }
                }
            }
        }
    })
}

fn spawn_autolock_scheduler(
    pool: PgPool,
    timezone: String,
    interval: Duration,
    mut shutdown_rx: watch::Receiver<bool>,
) -> JoinHandle<()> {
    tokio::spawn(async move {
        let mut ticker = tokio::time::interval(interval);
        ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        ticker.tick().await;
        let diary = DiaryService::new(&pool);
        loop {
            tokio::select! {
                _ = ticker.tick() => {
                    match diary.auto_lock_expired_entries(Utc::now(), &timezone).await {
                        Ok(locked) if locked > 0 => {
                            info!(locked_count = locked, "auto-locked expired published diary entries");
                        }
                        Ok(_) => {}
                        Err(err) => {
                            warn!(error = %err, "auto-lock scheduler failed");
                        }
                    }
                }
                changed = shutdown_rx.changed() => {
                    if changed.is_err() || *shutdown_rx.borrow() {
                        info!(worker = "diary-autolock-scheduler", "shutdown signal received");
                        break;
                    }
                }
            }
        }
    })
}
