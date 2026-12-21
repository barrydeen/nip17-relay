use std::sync::Arc;

use anyhow::Context;
use tokio::net::TcpListener;
use tokio::sync::watch;
use tracing::{error, info, warn};
use tracing_subscriber::EnvFilter;

use nip17_relay::config::Config;
use nip17_relay::policy::{EventStore, WotChecker};
use nip17_relay::server::{self, RelayState};
use nip17_relay::storage::SqliteStore;
use nip17_relay::wot::WotManager;

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    // Install pure-Rust ring crypto provider for rustls before any outbound TLS connections.
    #[allow(deprecated)]
    let _ = rustls::crypto::ring::default_provider().install_default();

    tracing_subscriber::fmt()
        .with_env_filter(
            EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| EnvFilter::new("info,nip17_relay=info")),
        )
        .init();

    let config = Arc::new(Config::load().context("failed to load configuration")?);

    let sqlite_store = SqliteStore::open(&config.database_path)
        .with_context(|| format!("failed to open SQLite database at {}", config.database_path))?;
    let store: Arc<dyn EventStore> = Arc::new(sqlite_store);

    let wot = Arc::new(WotManager::new(
        config.operator_pubkey.clone(),
        config.wot.clone(),
        Arc::clone(&store),
    ));

    match wot.load_cached().await {
        Ok(true) => {
            let stats = wot.stats();
            info!(
                total_pubkeys = stats.total_pubkeys,
                hop0 = stats.hop0_count,
                hop1 = stats.hop1_count,
                hop2 = stats.hop2_count,
                last_refreshed_unix = ?stats.last_refreshed_unix,
                "loaded cached Web of Trust from SQLite"
            );
        }
        Ok(false) => {
            info!("no cached Web of Trust found in SQLite; starting with operator + extra allowed pubkeys");
        }
        Err(err) => {
            warn!(error = %err, "failed to load cached Web of Trust; continuing with initial WoT state");
        }
    }

    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let wot_handle = Arc::clone(&wot).spawn_refresh_loop(shutdown_rx);

    let listener = TcpListener::bind(&config.listen_addr)
        .await
        .with_context(|| format!("failed to bind listener on {}", config.listen_addr))?;
    let local_addr = listener.local_addr()?;

    let initial_stats = wot.stats();
    info!(
        listen_addr = %local_addr,
        relay_url = %config.relay_url,
        operator_pubkey = %config.operator_pubkey,
        database_path = %config.database_path,
        max_hops = config.wot.max_hops,
        wot_pubkeys = initial_stats.total_pubkeys,
        require_recipient_in_wot = config.policy.require_recipient_in_wot,
        public_read_dm_relay_list = config.policy.public_read_dm_relay_list,
        "starting nip17-relay"
    );

    let wot_checker: Arc<dyn WotChecker> = wot;
    let state = RelayState::new(Arc::clone(&config), store, wot_checker);

    let server_shutdown_tx = shutdown_tx.clone();
    let serve_result = server::serve(listener, state, async move {
        shutdown_signal().await;
        let _ = server_shutdown_tx.send(true);
    })
    .await;

    // Ensure the background WoT refresh task is notified even if `serve` exited early.
    let _ = shutdown_tx.send(true);
    if let Err(err) = wot_handle.await {
        warn!(error = %err, "WoT refresh background task join error");
    }

    serve_result?;
    info!("nip17-relay shut down cleanly");
    Ok(())
}

async fn shutdown_signal() {
    let ctrl_c = async {
        if let Err(err) = tokio::signal::ctrl_c().await {
            error!(error = %err, "failed to install Ctrl+C handler");
        }
    };

    #[cfg(unix)]
    let terminate = async {
        match tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()) {
            Ok(mut signal) => {
                signal.recv().await;
            }
            Err(err) => {
                error!(error = %err, "failed to install SIGTERM handler");
                std::future::pending::<()>().await;
            }
        }
    };

    #[cfg(not(unix))]
    let terminate = std::future::pending::<()>();

    tokio::select! {
        _ = ctrl_c => {
            info!("received SIGINT/Ctrl+C, initiating graceful shutdown");
        }
        _ = terminate => {
            info!("received SIGTERM, initiating graceful shutdown");
        }
    }
}
