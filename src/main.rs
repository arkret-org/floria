use std::path::Path;
use std::sync::Arc;

use anyhow::{Context, Result, bail};
use floria::audit::{AuditSink, HttpAuditSink, JsonlAuditSink};
use floria::auth::redact_url_credentials;
use floria::config::{Config, resolve_path};
use floria::nonce_store::{NonceStore, RedisFailurePolicy};
use floria::observability::{self, TelemetryGuard};
use floria::pushkin::PushkinRegistry;
use floria::rate_limit::NotifyRateLimiter;
use floria::retry_queue::{RetryQueue, RetryQueueCipher, RetryQueueConfig};
use floria::service::build_router_with_access_log;
use floria::{AppState, metrics};
use salvo::prelude::*;
use tokio::task::JoinSet;

fn main() -> Result<()> {
    if std::env::args_os().skip(1).eq(["--version"]) {
        println!("floria {}", env!("CARGO_PKG_VERSION"));
        return Ok(());
    }

    let loaded_config = Config::load_from_args()?;
    tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()?
        .block_on(run(loaded_config))
}

async fn run((config, path): (Config, std::path::PathBuf)) -> Result<()> {
    let _telemetry: TelemetryGuard =
        observability::init_telemetry(&config.observability()).context("initialise telemetry")?;
    tracing::info!(config = %path.display(), "using configuration file");
    metrics::init();

    let registry = Arc::new(PushkinRegistry::from_config(&config)?);
    if registry.is_empty() {
        bail!("no app IDs are configured; define at least one entry under apps");
    }

    let mut state = AppState::new(registry);
    state.audit_sink = build_audit_sink(&config, path.parent().unwrap_or_else(|| Path::new(".")))?;
    state.notify_auth = config.http.notify_auth.clone();
    state.gateway_service_resolution = config
        .http
        .notify_auth
        .gateway_service_resolution
        .clone()
        .map(Arc::new);
    state.registrations = Arc::new(floria::registrations::RegistrationDirectory::new(
        &config.http.registration_sources,
    )?);
    if config.http.registration_handoff.enabled() {
        let gateway_id = config
            .http
            .notify_auth
            .gateway_service_core_id()?
            .expect("validated registration handoff gateway identity");
        state.registration_handoff =
            floria::registration_handoff::RegistrationHandoffStore::from_config(
                &config.http.registration_handoff,
                gateway_id,
            )
            .await?
            .map(Arc::new);
    }
    state.provider_timing_bucket =
        std::time::Duration::from_secs(config.http.provider_timing_bucket_seconds);
    state.public_base_url = config.http.public_base_url.clone();
    state.trust_domain = config
        .http
        .trust_domain
        .as_deref()
        .map(|raw| arkret_wire::TrustDomainId::new(raw.to_owned()))
        .transpose()?;
    state.deployment_profiles = config.http.deployment_profiles.clone();
    state.pq_hybrid_tls_probe = config.http.pq_hybrid_tls_probe.clone();
    state.internal_auth = config.http.internal_auth.clone();
    if config.http.notify_auth.replay_window_seconds() > 0 {
        let ttl = std::time::Duration::from_secs(config.http.notify_auth.replay_window_seconds());
        let store_config = config.http.notify_auth.nonce_store.clone();
        let nonce_store = match store_config.backend_kind() {
            "redis" => {
                let redis_url = store_config
                    .redis_url
                    .clone()
                    .expect("validated notify_auth.nonce_store.redis_url");
                let policy = RedisFailurePolicy::parse(store_config.failure_policy());
                tracing::info!(
                    ttl_secs = ttl.as_secs(),
                    backend = "redis",
                    redis = %redact_url_credentials(&redis_url),
                    key_prefix = store_config.key_prefix(),
                    failure_policy = store_config.failure_policy(),
                    "enabling /notify HTTP Message Signature replay protection"
                );
                NonceStore::redis_with_policy(
                    ttl,
                    &redis_url,
                    store_config.key_prefix().to_owned(),
                    policy,
                )?
            }
            _ => {
                tracing::info!(
                    ttl_secs = ttl.as_secs(),
                    backend = "memory",
                    "enabling /notify HTTP Message Signature replay protection"
                );
                NonceStore::memory(ttl)
            }
        };
        state.notify_nonce_store = Some(Arc::new(nonce_store));
    }
    if config.http.notify_rate_limits.enabled() {
        let rate_config = config.http.notify_rate_limits.clone();
        let limiter = match rate_config.backend_kind() {
            "redis" => {
                let redis_url = rate_config
                    .redis_url
                    .clone()
                    .expect("validated notify_rate_limits.redis_url");
                let policy = RedisFailurePolicy::parse(rate_config.failure_policy());
                tracing::info!(
                    window_secs = rate_config.window_seconds.max(1),
                    backend = "redis",
                    redis = %redact_url_credentials(&redis_url),
                    key_prefix = rate_config.key_prefix(),
                    failure_policy = rate_config.failure_policy(),
                    "enabling /notify rate limits"
                );
                let key_prefix = rate_config.key_prefix().to_owned();
                NotifyRateLimiter::redis_with_policy(rate_config, &redis_url, key_prefix, policy)?
            }
            _ => {
                tracing::info!(
                    window_secs = rate_config.window_seconds.max(1),
                    backend = "memory",
                    "enabling /notify rate limits"
                );
                NotifyRateLimiter::new(rate_config)
            }
        };
        state.notify_rate_limiter = Some(Arc::new(limiter));
    }
    let queue_config = &config.http.notify_retry_queue;
    let handoff = &config.http.registration_handoff;
    let url=queue_config.postgres_url.as_deref().or_else(||handoff.postgres_url())
        .context("notify requires http.notify_retry_queue.postgres_url or registration_handoff.postgres_url")?;
    let key = queue_config
        .encryption_key_material()?
        .or_else(|| {
            handoff
                .encryption_key_hex
                .as_deref()
                .map(|key| format!("floria:notify:v1:{key}").into_bytes())
        })
        .context("notify requires a queue encryption key or registration handoff key")?;
    let gateway = state
        .notify_auth
        .gateway_service_core_id()?
        .map(|id| id.to_string())
        .unwrap_or_else(|| state.public_base_url.clone());
    let retry_config = RetryQueueConfig {
        max_attempt_count: queue_config.max_attempt_count,
        default_backoff: std::time::Duration::from_secs(queue_config.default_backoff_seconds),
        max_backoff: std::time::Duration::from_secs(queue_config.max_backoff_seconds),
        max_pending_jobs: queue_config.max_pending_jobs,
        max_pending_bytes: queue_config.max_pending_bytes,
        dead_letter_capacity: queue_config.dead_letter_capacity as usize,
    };
    let queue = Arc::new(
        RetryQueue::postgres(
            retry_config,
            url.to_owned(),
            gateway,
            RetryQueueCipher::new(&key),
        )
        .await?,
    );
    state.notify_retry_queue = Some(queue.clone());
    let state = Arc::new(state);
    let (shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);
    let worker_config = floria::retry_queue::RetryWorkerConfig {
        poll_interval: std::time::Duration::from_millis(queue_config.poll_interval_ms),
        batch_item_count: queue_config.batch_item_count as usize,
        dispatch_concurrency: queue_config.dispatch_concurrency as usize,
    };
    let grace = queue_config.grace_period();
    let router = Arc::new(build_router_with_access_log(
        state.clone(),
        &config.log.access,
    ));
    let mut servers = JoinSet::new();
    let mut handles = Vec::new();
    for bind in config.http.listen_addrs()? {
        let server = Server::new(TcpListener::new(bind.clone()).bind().await);
        handles.push(server.handle());
        let service = Service::new(router.clone()).catcher(salvo::catcher::Catcher::new(
            salvo::catcher::ProblemGoal::new(),
        ));
        tracing::info!(listen = %bind, "starting server");
        servers.spawn(async move {
            server.serve(service).await;
        });
    }
    if config.metrics.prometheus.enabled {
        let bind = config.metrics.prometheus.listen_addr()?;
        let server = Server::new(TcpListener::new(bind.clone()).bind().await);
        handles.push(server.handle());
        tracing::info!(listen = %bind, "starting prometheus metrics server");
        servers.spawn(async move {
            server.serve(metrics::build_router()).await;
        });
    }

    let mut worker = tokio::spawn(floria::retry_queue::run_worker(
        queue,
        state,
        worker_config,
        shutdown_rx,
    ));
    let mut worker_exited = false;
    let outcome: Result<()> = tokio::select! {
        signal = shutdown_signal() => signal.context("listen for termination signal"),
        result = servers.join_next() => match result {
            Some(Err(error)) => Err(error.into()),
            _ => Err(anyhow::anyhow!("server exited unexpectedly")),
        },
        result = &mut worker => {
            worker_exited = true;
            match result {
                Err(error) => Err(error.into()),
                Ok(()) => Err(anyhow::anyhow!("retry worker exited unexpectedly")),
            }
        }
    };

    tracing::info!(
        grace_secs = grace.as_secs(),
        "draining listeners and retry worker"
    );
    let _ = shutdown_tx.send(true);
    for handle in handles {
        handle.stop_graceful(Some(grace));
    }
    let drain = async {
        while let Some(result) = servers.join_next().await {
            if let Err(error) = result {
                tracing::warn!(%error, "server task failed during shutdown");
            }
        }
        if !worker_exited && let Err(error) = (&mut worker).await {
            tracing::warn!(%error, "retry worker failed during shutdown");
        }
    };
    if tokio::time::timeout(grace, drain).await.is_err() {
        tracing::warn!("shutdown grace period elapsed");
        servers.abort_all();
        worker.abort();
    }
    outcome
}

async fn shutdown_signal() -> std::io::Result<()> {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{SignalKind, signal};

        let mut terminate = signal(SignalKind::terminate())?;
        tokio::select! {
            result = tokio::signal::ctrl_c() => result,
            _ = terminate.recv() => Ok(()),
        }
    }
    #[cfg(not(unix))]
    tokio::signal::ctrl_c().await
}

fn build_audit_sink(config: &Config, config_dir: &Path) -> Result<Option<Arc<dyn AuditSink>>> {
    match config.audit.backend_kind() {
        "disabled" => Ok(None),
        "file" => {
            let path = resolve_path(
                config_dir,
                config.audit.file_path().expect("validated audit.file_path"),
            );
            tracing::info!(path = %path.display(), "enabling JSONL audit sink");
            Ok(Some(Arc::new(JsonlAuditSink::new(path))))
        }
        "http" => {
            let endpoint = config
                .audit
                .endpoint()
                .expect("validated audit.endpoint")
                .to_owned();
            tracing::info!(
                endpoint = %endpoint,
                bearer_auth = config.audit.bearer_token().is_some(),
                "enabling HTTP audit sink"
            );
            Ok(Some(Arc::new(HttpAuditSink::new(
                endpoint,
                config.audit.bearer_token().map(ToOwned::to_owned),
            ))))
        }
        backend => bail!("unsupported audit backend `{backend}`"),
    }
}
