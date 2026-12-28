use std::time::Duration;

use daylog_server::{
    router::build_app,
    state::{AppState, LogFormat, ServerConfig},
    workers::WorkerRuntime,
};
use sqlx::postgres::PgPoolOptions;
use tokio::net::TcpListener;
use tower_sessions_sqlx_store::PostgresStore;
use tracing::{error, info};
use tracing_subscriber::{fmt, EnvFilter};

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let config = match ServerConfig::from_env() {
        Ok(cfg) => cfg,
        Err(err) => {
            init_tracing(LogFormat::Json);
            error!(error = %err, "failed to load server configuration");
            return Err(err.into());
        }
    };

    init_tracing(config.log_format);
    let ai_provider = config.build_ai_provider();
    info!(
        env = ?config.env,
        host = %config.host,
        port = config.port,
        max_connections = config.db_max_connections,
        ai_configured = config.ai_provider.is_some(),
        ai_model = ai_provider.model(),
        nusawork_configured = config.nusawork.is_some(),
        google_oidc_configured = config.google_oidc.is_some(),
        smtp_configured = config.smtp.is_some(),
        session_cookie_secure = config.session_cookie_secure(),
        "starting daylog-server"
    );

    let bind_addr = config.bind_addr();
    let pool = PgPoolOptions::new()
        .max_connections(config.db_max_connections)
        .acquire_timeout(Duration::from_secs(10))
        .connect(&config.database_url)
        .await?;

    daylog_db::MIGRATOR.run(&pool).await?;
    info!("database migrations applied");

    let session_store = PostgresStore::new(pool.clone());
    session_store.migrate().await?;
    info!("session store migrations applied");

    let workers = WorkerRuntime::start(pool.clone(), config.clone()).await;
    let state = AppState::from_pool(pool)
        .with_config(config)
        .with_ai_provider(ai_provider);
    let app = build_app(state);

    let listener = TcpListener::bind(&bind_addr).await?;
    info!(addr = %bind_addr, "daylog-server listening");

    axum::serve(listener, app)
        .with_graceful_shutdown(shutdown_signal())
        .await?;

    info!("HTTP server stopped; shutting down background workers");
    workers.shutdown().await;
    info!("daylog-server shutdown complete");

    Ok(())
}

fn init_tracing(log_format: LogFormat) {
    let filter = EnvFilter::try_from_default_env()
        .unwrap_or_else(|_| EnvFilter::new("info,tower_http=info,sqlx=warn"));
    match log_format {
        LogFormat::Json => {
            let _ = fmt()
                .with_env_filter(filter)
                .json()
                .with_current_span(true)
                .try_init();
        }
        LogFormat::Pretty => {
            let _ = fmt().with_env_filter(filter).pretty().try_init();
        }
    }
}

async fn shutdown_signal() {
    let ctrl_c = async {
        if let Err(err) = tokio::signal::ctrl_c().await {
            error!(error = %err, "failed to install SIGINT handler");
        }
    };

    #[cfg(unix)]
    let terminate = async {
        match tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()) {
            Ok(mut sig) => {
                sig.recv().await;
            }
            Err(err) => {
                error!(error = %err, "failed to install SIGTERM handler");
            }
        }
    };

    #[cfg(not(unix))]
    let terminate = std::future::pending::<()>();

    tokio::select! {
        _ = ctrl_c => {
            info!(signal = "SIGINT", "shutdown signal received");
        }
        _ = terminate => {
            info!(signal = "SIGTERM", "shutdown signal received");
        }
    }
}
