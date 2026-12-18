//! Atomic gateway receipts and leased, single-device delivery.
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use arkret_push::PushNotificationEnvelope;

use crate::models::{NotificationContext, NotificationExt, PushNotifyHttpResponse};
mod store;
use anyhow::{Context, Result};
use arkret_retry::{Jitter, RetryPolicy};
use base64::Engine;
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{ChaCha20Poly1305, Key, Nonce};
use rand::RngExt;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use store::Store;
pub(crate) use store::{Decision, Submission};

use crate::postgres_support::PostgresPool;

/// AAD tag bound into every encrypted retry-queue envelope so a
/// payload moved between key prefixes / queues can't be replayed
/// against the wrong scope.
const RETRY_QUEUE_AAD: &[u8] = b"floria:retry_queue:v1";
const RETRY_NONCE_LEN: usize = 12;
// Reserve space for the longest redacted error and growth of the retry
// timestamp and attempt count, including base64 expansion.
const RETRY_HEADROOM: i64 = 128;

/// Wraps an AEAD key for encrypting on-disk retry envelopes. The wire
/// shape is `base64(nonce || ciphertext)`; the key material is hashed
/// with SHA-256 so the caller can pass any byte string.
#[derive(Clone)]
pub struct RetryQueueCipher {
    cipher: ChaCha20Poly1305,
}

impl std::fmt::Debug for RetryQueueCipher {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RetryQueueCipher").finish_non_exhaustive()
    }
}

impl RetryQueueCipher {
    pub fn new(key_material: &[u8]) -> Self {
        let key = Sha256::digest(key_material);
        // `chacha20poly1305 = "0.10"` is pinned to `generic-array = "0.14"`,
        // but `sha2 = "0.11"` from transitive deps exposes a deprecation
        // shim on `from_slice`. The chacha20poly1305 API still requires
        // this call shape until the crate moves to generic-array 1.x.
        #[allow(deprecated)]
        let cipher = ChaCha20Poly1305::new(Key::from_slice(&key));
        Self { cipher }
    }

    fn encrypt(&self, plaintext: &[u8]) -> Result<String> {
        let mut nonce_bytes = [0u8; RETRY_NONCE_LEN];
        rand::rng().fill(&mut nonce_bytes);
        #[allow(deprecated)]
        let nonce = Nonce::from_slice(&nonce_bytes);
        let ciphertext = self
            .cipher
            .encrypt(
                nonce,
                Payload {
                    msg: plaintext,
                    aad: RETRY_QUEUE_AAD,
                },
            )
            .map_err(|_| anyhow::anyhow!("retry-queue AEAD encryption failed"))?;
        let mut envelope = Vec::with_capacity(RETRY_NONCE_LEN + ciphertext.len());
        envelope.extend_from_slice(&nonce_bytes);
        envelope.extend_from_slice(&ciphertext);
        Ok(base64::engine::general_purpose::STANDARD.encode(envelope))
    }

    fn open(&self, wire: &str) -> Result<Vec<u8>> {
        let bytes = base64::engine::general_purpose::STANDARD
            .decode(wire)
            .context("retry-queue envelope is not valid base64")?;
        if bytes.len() < RETRY_NONCE_LEN {
            anyhow::bail!("retry-queue envelope is shorter than the nonce");
        }
        let (nonce_bytes, ciphertext) = bytes.split_at(RETRY_NONCE_LEN);
        #[allow(deprecated)]
        let nonce = Nonce::from_slice(nonce_bytes);
        self.cipher
            .decrypt(
                nonce,
                Payload {
                    msg: ciphertext,
                    aad: RETRY_QUEUE_AAD,
                },
            )
            .map_err(|_| anyhow::anyhow!("retry-queue AEAD decryption failed"))
    }
}

fn is_false(flag: &bool) -> bool {
    !*flag
}

/// One pending retry attempt.
///
/// `retry_at_unix_ms` is the absolute timestamp at which the worker
/// is allowed to re-dispatch this entry. `attempts` counts the prior
/// dispatch attempts (the one that failed plus any retry attempts).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RetryEnvelope {
    pub request_id: String,
    pub pushkin: String,
    pub source_id: arkret_wire::DidCoreId,
    pub notification: arkret_push::PushNotificationEnvelope,
    pub retry_at_unix_ms: u64,
    pub attempts: u32,
    pub last_error: String,
    // A rejected registration only needs its local tombstone persisted.
    #[serde(default, skip_serializing_if = "is_false")]
    pending_invalidation: bool,
    pub bucket_seconds: u64,
    pub registration_id: String,
    pub allow_plaintext_metadata: bool,
}

impl RetryEnvelope {
    pub fn new(
        request_id: impl Into<String>,
        pushkin: impl Into<String>,
        source_id: arkret_wire::DidCoreId,
        notification: arkret_push::PushNotificationEnvelope,
        retry_after: Duration,
        last_error: impl Into<String>,
    ) -> Self {
        Self {
            request_id: request_id.into(),
            pushkin: pushkin.into(),
            source_id,
            notification,
            retry_at_unix_ms: now_unix_ms()
                .saturating_add(u64::try_from(retry_after.as_millis()).unwrap_or(u64::MAX)),
            attempts: 1,
            last_error: last_error.into(),
            pending_invalidation: false,
            bucket_seconds: 0,
            registration_id: String::new(),
            allow_plaintext_metadata: false,
        }
    }

    pub fn with_attempt(mut self, attempts: u32) -> Self {
        self.attempts = attempts;
        self
    }
}

#[derive(Debug, Clone)]
pub struct RetryQueueConfig {
    pub max_attempt_count: u32,
    pub default_backoff: Duration,
    pub max_backoff: Duration,
    /// Maximum live jobs per gateway, including leased and delayed work.
    pub max_pending_jobs: u32,
    /// Maximum reserved ciphertext bytes per gateway.
    pub max_pending_bytes: u64,
    pub dead_letter_capacity: usize,
}

impl Default for RetryQueueConfig {
    fn default() -> Self {
        Self {
            max_attempt_count: 5,
            default_backoff: Duration::from_secs(30),
            max_backoff: Duration::from_secs(15 * 60),
            max_pending_jobs: 100_000,
            max_pending_bytes: 512 * 1024 * 1024,
            dead_letter_capacity: 1024,
        }
    }
}

impl RetryQueueConfig {
    fn reject_overflow(&self, response: &mut PushNotifyHttpResponse) {
        use arkret_push::{
            PushGatewaySubmissionOutcome, PushNotifyGatewayStatus, PushNotifyReasonCode,
        };
        let delay = self
            .default_backoff
            .as_millis()
            .clamp(1, 9_007_199_254_740_991) as u64;
        for outcome in &mut response.body.outcomes {
            if outcome.gateway_status == PushNotifyGatewayStatus::Accepted {
                *outcome = PushGatewaySubmissionOutcome::rejected(
                    outcome.device_id.clone(),
                    PushNotifyReasonCode::RateLimited,
                    Some(delay),
                );
            }
        }
    }
}

#[derive(Clone)]
struct Claim {
    id: i64,
    lease: i64,
    job: RetryEnvelope,
}
#[derive(Clone, Copy)]
enum Action {
    Delivered,
    Dead,
    Wait(Duration),
}

#[cfg(test)]
#[derive(Default)]
struct Memory {
    receipts: std::collections::HashMap<String, (String, PushNotifyHttpResponse)>,
    jobs: Vec<RetryEnvelope>,
    dead: Vec<RetryEnvelope>,
}
enum Backend {
    Postgres(Store),
    #[cfg(test)]
    Memory(std::sync::Mutex<Memory>),
}
pub struct RetryQueue {
    config: RetryQueueConfig,
    backend: Backend,
}

impl RetryQueue {
    pub async fn postgres(
        config: RetryQueueConfig,
        url: String,
        gateway: String,
        cipher: RetryQueueCipher,
    ) -> Result<Self> {
        tokio::task::spawn_blocking(move || {
            Ok(Self {
                config,
                backend: Backend::Postgres(Store::new(&url, gateway, cipher)?),
            })
        })
        .await?
    }
    #[cfg(test)]
    pub fn memory(config: RetryQueueConfig) -> Self {
        Self {
            config,
            backend: Backend::Memory(Default::default()),
        }
    }
    #[cfg(test)]
    fn mem(&self) -> std::sync::MutexGuard<'_, Memory> {
        match &self.backend {
            Backend::Memory(m) => m.lock().unwrap(),
            _ => panic!("expected test queue"),
        }
    }
    #[cfg(test)]
    fn enqueue(&self, job: RetryEnvelope) {
        self.mem().jobs.push(job)
    }
    #[cfg(test)]
    pub fn dead_letter(&self, job: RetryEnvelope) {
        let mut m = self.mem();
        m.dead.insert(0, job);
        m.dead.truncate(self.config.dead_letter_capacity)
    }
    #[cfg(test)]
    fn pending_len(&self) -> usize {
        self.mem().jobs.len()
    }
    #[cfg(test)]
    fn dead_letter_snapshot(&self, limit: usize) -> Vec<RetryEnvelope> {
        self.mem().dead.iter().take(limit).cloned().collect()
    }

    pub fn backend_name(&self) -> &'static str {
        match &self.backend {
            Backend::Postgres(_) => "postgres",
            #[cfg(test)]
            Backend::Memory(_) => "memory",
        }
    }
    pub fn ready(&self) -> Result<(), String> {
        match &self.backend {
            Backend::Postgres(pg) => pg.ready().map_err(|e| e.to_string()),
            #[cfg(test)]
            Backend::Memory(_) => Ok(()),
        }
    }
    async fn run<T: Send + 'static>(
        self: &Arc<Self>,
        f: impl FnOnce(&Store) -> Result<T> + Send + 'static,
    ) -> Result<T> {
        let queue = self.clone();
        tokio::task::spawn_blocking(move || match &queue.backend {
            Backend::Postgres(pg) => f(pg),
            #[cfg(test)]
            Backend::Memory(_) => anyhow::bail!("expected persistent queue"),
        })
        .await?
    }
    pub(crate) async fn decide(
        self: &Arc<Self>,
        s: &Submission,
        plan: Option<(PushNotifyHttpResponse, Vec<RetryEnvelope>)>,
    ) -> Result<Decision> {
        #[cfg(test)]
        if let Backend::Memory(m) = &self.backend {
            let mut m = m.lock().unwrap();
            if let Some((fp, response)) = m.receipts.get(&s.key) {
                return Ok(if fp == &s.fingerprint {
                    Decision::Replay(response.clone())
                } else {
                    Decision::Conflict
                });
            }
            let Some((mut response, jobs)) = plan else {
                return Ok(Decision::Miss);
            };
            let mut bytes = 0u64;
            for job in m.jobs.iter().chain(&jobs) {
                let len = serde_json::to_vec(job)?.len() + RETRY_NONCE_LEN + 16;
                bytes += (len.div_ceil(3) * 4) as u64 + RETRY_HEADROOM as u64;
            }
            if m.jobs.len() + jobs.len() > self.config.max_pending_jobs as usize
                || bytes > self.config.max_pending_bytes
            {
                self.config.reject_overflow(&mut response);
            } else {
                m.jobs.extend(jobs);
            }
            m.receipts
                .insert(s.key.clone(), (s.fingerprint.clone(), response.clone()));
            return Ok(Decision::Committed(response));
        }
        let s = s.clone();
        let config = self.config.clone();
        self.run(move |pg| pg.decide(&s, plan, &config)).await
    }
    pub(crate) async fn status(
        self: &Arc<Self>,
        hash: String,
    ) -> Result<Option<PushNotifyHttpResponse>> {
        self.run(move |pg| pg.status(&hash)).await
    }
    pub async fn dead_letter_snapshot_async(
        self: &Arc<Self>,
        limit: usize,
    ) -> Result<Vec<RetryEnvelope>> {
        #[cfg(test)]
        if let Backend::Memory(_) = &self.backend {
            return Ok(self.dead_letter_snapshot(limit));
        }
        self.run(move |pg| pg.dead(limit as i64)).await
    }
    async fn claim(self: &Arc<Self>) -> Result<Option<Claim>> {
        #[cfg(test)]
        if let Backend::Memory(m) = &self.backend {
            let mut m = m.lock().unwrap();
            return Ok(m
                .jobs
                .iter()
                .position(|j| j.retry_at_unix_ms <= now_unix_ms())
                .map(|i| Claim {
                    id: 0,
                    lease: 0,
                    job: m.jobs.remove(i),
                }));
        }
        self.run(Store::claim).await
    }
    // Do not dispatch if the database cannot confirm ownership. An
    // interrupted provider call must still consume its attempt after restart.
    async fn checkpoint(self: &Arc<Self>, claim: &Claim) -> Result<()> {
        #[cfg(test)]
        if let Backend::Memory(_) = &self.backend {
            return Ok(());
        }
        let snapshot = claim.clone();
        anyhow::ensure!(
            tokio::time::timeout(
                Duration::from_secs(5),
                self.run(move |pg| pg.save_claim(&snapshot, None)),
            )
            .await
            .context("notify checkpoint timed out")??,
            "expired notify claim"
        );
        Ok(())
    }

    async fn settle(self: &Arc<Self>, mut claim: Claim, action: Action) -> Result<bool> {
        if let Action::Wait(d) = action {
            claim.job.retry_at_unix_ms = now_unix_ms().saturating_add(d.as_millis() as u64)
        }
        #[cfg(test)]
        if let Backend::Memory(_) = &self.backend {
            match action {
                Action::Delivered => (),
                Action::Dead => self.dead_letter(claim.job),
                Action::Wait(_) => self.enqueue(claim.job),
            }
            return Ok(true);
        }
        self.run(move |pg| pg.save_claim(&claim, Some(action)))
            .await
    }
    pub fn next_retry_at(&self, attempts: u32) -> Duration {
        let policy = RetryPolicy::exponential(self.config.default_backoff, self.config.max_backoff);
        let mut jitter = Jitter::from_seed(rand::rng().random());
        policy.delay(attempts, &mut jitter)
    }
}

fn now_unix_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or(Duration::from_secs(0))
        .as_millis() as u64
}

const CIRCUIT_BREAKER_RETRY_AFTER: Duration = Duration::from_secs(30);

fn circuit_breaker_key(
    pushkin: &str,
    notification: &PushNotificationEnvelope,
) -> crate::circuit_breaker::BreakerKey {
    crate::circuit_breaker::BreakerKey::new(
        pushkin,
        notification
            .realm_route_token()
            .or_else(|| notification.realm_id()),
        notification.scope_route_token(),
    )
}

fn circuit_breaker_scope(notification: &PushNotificationEnvelope) -> (&'static str, Option<&str>) {
    if notification.scope_route_token().is_some() {
        ("scope", None)
    } else {
        ("realm", notification.realm_id())
    }
}

pub struct RetryWorkerConfig {
    pub poll_interval: Duration,
    pub batch_item_count: usize,
}

pub async fn run_worker(
    queue: Arc<RetryQueue>,
    state: Arc<crate::AppState>,
    config: RetryWorkerConfig,
    shutdown: tokio::sync::watch::Receiver<bool>,
) {
    if queue.backend_name() == "postgres" {
        tokio::select! {
            _ = maintain_queue(queue.clone()) => unreachable!(),
            _ = process_jobs(queue, state, config, shutdown) => {}
        }
    } else {
        process_jobs(queue, state, config, shutdown).await;
    }
}

async fn maintain_queue(queue: Arc<RetryQueue>) {
    let capacity = queue.config.dead_letter_capacity as i64;
    loop {
        match queue.run(move |pg| pg.maintain(capacity)).await {
            Ok((depth, bytes)) => crate::metrics::set_retry_queue_usage(depth, bytes),
            Err(error) => tracing::warn!(%error, "notify maintenance failed"),
        }
        tokio::time::sleep(Duration::from_secs(30)).await;
    }
}

async fn process_jobs(
    queue: Arc<RetryQueue>,
    state: Arc<crate::AppState>,
    config: RetryWorkerConfig,
    mut shutdown: tokio::sync::watch::Receiver<bool>,
) {
    let mut registration = RegistrationBackoff::default();
    'worker: loop {
        if *shutdown.borrow() || shutdown.has_changed().is_err() {
            break;
        }
        let mut processed = 0;
        for _ in 0..config.batch_item_count.max(1) {
            if *shutdown.borrow() {
                return;
            }
            let mut claim = match queue.claim().await {
                Ok(Some(c)) => c,
                Ok(None) => break,
                Err(error) => {
                    tracing::error!(%error,"notify claim failed");
                    break;
                }
            };
            // Claim one at a time so a slow provider cannot exhaust another device's lease.
            let mut observation = DeliveryObservation::default();
            let action = match deliver(
                &queue,
                &state,
                &mut claim,
                &mut registration,
                &mut observation,
            )
            .await
            {
                Ok(action) => action,
                Err(error) => {
                    tracing::warn!(%error, id = claim.id, "could not checkpoint delivery");
                    break;
                }
            };
            let id = claim.id;
            let provider = claim.job.pushkin.clone();
            let delivered =
                matches!(action, Action::Delivered).then(|| claim.job.notification.clone());
            match queue.settle(claim, action).await {
                Ok(true) => {
                    processed += 1;
                    record_settlement(action, &provider, &observation, delivered.as_ref());
                }
                Ok(false) => tracing::warn!(id, "expired notify claim"),
                Err(error) => {
                    tracing::error!(%error,id,"notify confirmation failed");
                    if registration.pause.is_none() {
                        break;
                    }
                }
            }
            // A registration outage affects the whole worker, not one device.
            if let Some(delay) = registration.pause.take() {
                tokio::select! {
                    _=tokio::time::sleep(delay)=>continue 'worker,
                    _=shutdown.changed()=>return,
                }
            }
        }
        if processed < config.batch_item_count.max(1) {
            tokio::select! {_=tokio::time::sleep(config.poll_interval)=>{},_=shutdown.changed()=>break}
        }
    }
}

#[derive(Default)]
struct RegistrationBackoff {
    failures: u32,
    pause: Option<Duration>,
}

impl RegistrationBackoff {
    fn failed(&mut self, queue: &RetryQueue) -> Action {
        let delay = queue.next_retry_at(self.failures);
        self.failures = self.failures.saturating_add(1);
        self.pause = Some(delay);
        Action::Wait(delay)
    }
}

#[derive(Default)]
struct DeliveryObservation {
    app: Option<String>,
    unknown: bool,
    rejected: bool,
}

async fn deliver(
    queue: &Arc<RetryQueue>,
    state: &crate::AppState,
    claim: &mut Claim,
    registration: &mut RegistrationBackoff,
    observation: &mut DeliveryObservation,
) -> Result<Action> {
    use crate::error::DispatchError;
    use crate::metrics;
    let job = &mut claim.job;
    if !job.pending_invalidation && job.attempts >= queue.config.max_attempt_count {
        observation.unknown = true;
        return Ok(Action::Dead);
    }
    let notification = &job.notification;
    let (Some(target), [requested]) = (
        notification.push_target_id.as_ref(),
        notification.devices.as_slice(),
    ) else {
        return Ok(Action::Dead);
    };
    let key = circuit_breaker_key(&job.pushkin, notification);
    if !job.pending_invalidation
        && state
            .circuit_breaker
            .as_ref()
            .is_some_and(|b| b.is_open(&key))
    {
        return Ok(Action::Wait(CIRCUIT_BREAKER_RETRY_AFTER));
    }

    let lookup = state.resolve_registration(&job.source_id, target, &requested.device_id);
    let device = match tokio::time::timeout(Duration::from_secs(30), lookup).await {
        Ok(Ok(Some(d)))
            if d.registration_id.as_str() == job.registration_id
                && (!job.allow_plaintext_metadata || d.visible_notification_opt_in) =>
        {
            d
        }
        Ok(Ok(_)) => {
            registration.failures = 0;
            job.last_error = "registration no longer current".into();
            return Ok(Action::Dead);
        }
        Ok(Err(_)) | Err(_) => {
            job.last_error = "registration lookup unavailable".into();
            return Ok(registration.failed(queue));
        }
    };
    if job.pending_invalidation {
        observation.rejected = true;
        return Ok(persist_rejection(queue, state, job, &device, registration).await);
    }
    let app_id = device.app_id.as_deref().unwrap_or_default();
    let candidates = state.registry.find_pushkins(app_id);
    let [pushkin] = candidates.as_slice() else {
        return Ok(Action::Dead);
    };
    if pushkin.name() != job.pushkin {
        return Ok(Action::Dead);
    }
    job.attempts += 1;
    job.last_error = "provider result unknown".into();
    queue.checkpoint(claim).await?;
    let job = &mut claim.job;
    let notification = &job.notification;
    let context = NotificationContext {
        request_id: job.request_id.clone(),
        start_time: Instant::now(),
        allow_plaintext_metadata: job.allow_plaintext_metadata,
    };
    observation.app = Some(app_id.to_owned());
    // Bound each stage separately within the two-minute claim. An
    // ambiguous dispatch consumes the same attempt budget as an error.
    let result = tokio::time::timeout(
        Duration::from_secs(55),
        pushkin.dispatch_notification(notification, &device, &context),
    )
    .await;
    observation.unknown = result.is_err();
    let result =
        result.unwrap_or_else(|_| Err(DispatchError::temporary("provider result unknown", None)));
    if let Some(b) = &state.circuit_breaker {
        let open = if result.is_ok() {
            b.record_success(&key);
            false
        } else {
            b.record_failure(&key)
        };
        let (kind, id) = circuit_breaker_scope(notification);
        metrics::set_circuit_breaker_state(pushkin.name(), kind, id, if open { 2 } else { 0 });
    }
    let action = match result {
        Ok(rejected) if rejected.is_empty() => Action::Delivered,
        Ok(rejected) => {
            if rejected
                .iter()
                .any(|token| token == device.push_key.as_str())
                && state.registration_handoff.is_some()
            {
                job.pending_invalidation = true;
                job.last_error = "provider rejected device".into();
                queue.checkpoint(claim).await?;
                let job = &mut claim.job;
                metrics::observe_pushkin_dispatch(
                    pushkin.name(),
                    "rejected",
                    context.start_time.elapsed(),
                );
                return Ok(persist_rejection(queue, state, job, &device, registration).await);
            }
            job.last_error = "provider rejected device".into();
            Action::Dead
        }
        Err(error) => {
            job.last_error = if observation.unknown {
                "provider result unknown"
            } else {
                error.safe_summary()
            }
            .into();
            match error {
                DispatchError::Temporary { retry_after, .. } => {
                    retry_failure(queue, job.attempts, retry_after)
                }
                _ => Action::Dead,
            }
        }
    };
    registration.failures = 0;
    let outcome = match action {
        Action::Delivered => "delivered",
        Action::Wait(_) => "retry",
        Action::Dead => "dead_letter",
    };
    metrics::observe_pushkin_dispatch(pushkin.name(), outcome, context.start_time.elapsed());
    Ok(action)
}

fn retry_failure(queue: &RetryQueue, attempts: u32, retry_after: Option<Duration>) -> Action {
    if attempts >= queue.config.max_attempt_count {
        Action::Dead
    } else {
        Action::Wait(retry_after.unwrap_or_else(|| queue.next_retry_at(attempts.saturating_sub(1))))
    }
}

async fn persist_rejection(
    queue: &RetryQueue,
    state: &crate::AppState,
    job: &mut RetryEnvelope,
    device: &arkret_push::PushRegistrationRecord,
    registration: &mut RegistrationBackoff,
) -> Action {
    if let Some(store) = &state.registration_handoff
        && matches!(
            tokio::time::timeout(
                Duration::from_secs(15),
                store.terminalize_provider_invalidation(&job.source_id, device)
            )
            .await,
            Ok(Ok(_))
        )
    {
        registration.failures = 0;
        job.last_error = "provider rejected device".into();
        return Action::Dead;
    }
    job.last_error = "registration invalidation persistence failed".into();
    registration.failed(queue)
}

fn record_settlement(
    action: Action,
    provider: &str,
    observation: &DeliveryObservation,
    delivered: Option<&PushNotificationEnvelope>,
) {
    use crate::metrics;
    let app = observation.app.as_deref();
    let outcome = match action {
        Action::Delivered => "delivered",
        Action::Wait(_) => "retry",
        Action::Dead if observation.unknown => "unknown",
        Action::Dead => "dead_letter",
    };
    match action {
        Action::Dead => metrics::notify_dead_letter(
            provider,
            if observation.unknown {
                "provider_result_unknown"
            } else if app.is_some() || observation.rejected {
                "provider_failure"
            } else {
                "registration_unknown"
            },
        ),
        Action::Wait(_) => metrics::notify_retry_enqueued(provider),
        Action::Delivered => {}
    }
    if let Some(app) = app {
        if let Some(notification) = delivered {
            crate::service::record_delivery(notification, provider, "accepted");
        } else {
            let status = match action {
                Action::Dead if observation.unknown => "unknown",
                Action::Dead => "rejected",
                _ => "retryable",
            };
            metrics::notify_delivery_outcome_by_provider(provider, status, 1);
        }
        metrics::notify_retry_replayed(provider, outcome);
        metrics::notify_delivery_outcome_by_app(app, outcome, 1);
    }
}
#[cfg(test)]
mod tests {
    mod capacity_probe {
        include!("retry_queue/capacity_probe.rs");
    }
    use std::collections::HashMap;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};

    use arkret_push::{
        PushNotificationEnvelope, PushRegistrationHandoffRequestBody, PushRegistrationRecord,
    };

    use super::*;

    struct CountingPushkin {
        calls: Arc<AtomicUsize>,
    }

    #[async_trait::async_trait]
    impl crate::pushkin::Pushkin for CountingPushkin {
        fn name(&self) -> &str {
            "org.arkret.fixture"
        }

        fn handles_app_id(&self, app_id: &str) -> bool {
            app_id == self.name()
        }

        async fn dispatch_notification(
            &self,
            _notification: &PushNotificationEnvelope,
            _device: &PushRegistrationRecord,
            _context: &crate::models::NotificationContext,
        ) -> Result<Vec<String>, crate::error::DispatchError> {
            self.calls.fetch_add(1, Ordering::SeqCst);
            Ok(Vec::new())
        }
    }

    struct RejectingPushkin {
        calls: Arc<AtomicUsize>,
        started: Option<Arc<tokio::sync::Semaphore>>,
        release: Option<Arc<tokio::sync::Notify>>,
    }

    #[async_trait::async_trait]
    impl crate::pushkin::Pushkin for RejectingPushkin {
        fn name(&self) -> &str {
            "org.arkret.fixture"
        }

        fn handles_app_id(&self, app_id: &str) -> bool {
            app_id == self.name()
        }

        async fn dispatch_notification(
            &self,
            _notification: &PushNotificationEnvelope,
            device: &PushRegistrationRecord,
            _context: &crate::models::NotificationContext,
        ) -> Result<Vec<String>, crate::error::DispatchError> {
            self.calls.fetch_add(1, Ordering::SeqCst);
            if let Some(started) = &self.started {
                started.add_permits(1);
            }
            if let Some(release) = &self.release {
                release.notified().await;
            }
            Ok(vec![device.push_key.as_str().to_owned()])
        }
    }

    fn test_notification() -> arkret_push::PushNotificationEnvelope {
        serde_json::from_value(serde_json::json!({"push_target_id":"ak:pseudonym:push:kosc9iQ4gVct1OB-b6X364WIFIsJFVbVzn7BMBs1sm8", "wakeup_kind":"message", "devices":[{"device_id":"ak:device:0196419b-0000-7000-8000-000000000001"}]})).unwrap()
    }

    async fn isolated_handoff_store(
        postgres_url: &str,
    ) -> (
        Arc<crate::registration_handoff::RegistrationHandoffStore>,
        arkret_wire::DidCoreId,
        String,
    ) {
        let gateway = arkret_wire::project_did_to_core_id(
            &arkret_wire::Did::new("did:web:gateway.example").unwrap(),
        )
        .unwrap();
        let table = format!("floria_retry_handoff_{}", uuid::Uuid::new_v4().simple());
        let mut config = crate::config::RegistrationHandoffConfig::default();
        config.postgres_url = Some(postgres_url.to_owned());
        config.table = table.clone();
        config.encryption_key_hex = Some(hex::encode([11_u8; 32]));
        config.receipt_signing_key_seed_hex = Some(hex::encode([7_u8; 32]));
        config.receipt_verification_method = Some("did:web:gateway.example#receipt".to_owned());
        let store = Arc::new(
            crate::registration_handoff::RegistrationHandoffStore::from_config(
                &config,
                gateway.clone(),
            )
            .await
            .unwrap()
            .unwrap(),
        );
        (store, gateway, table)
    }

    fn active_handoff_request(
        registration_id: impl serde::Serialize,
        push_key: &str,
        supersedes_registration_id: Option<&arkret_push::PushRegistrationId>,
    ) -> PushRegistrationHandoffRequestBody {
        serde_json::from_value(serde_json::json!({
            "registration_id": registration_id,
            "push_target_id": "ak:pseudonym:push:kosc9iQ4gVct1OB-b6X364WIFIsJFVbVzn7BMBs1sm8",
            "device_id": "ak:device:0196419b-0000-7000-8000-000000000001",
            "state": "active",
            "push_key": push_key,
            "platform": "apns",
            "app_id": "org.arkret.fixture",
            "visible_notification_opted_in": false,
            "supersedes_registration_id": supersedes_registration_id
        }))
        .unwrap()
    }

    fn spawn_handoff_retry_worker(
        queue: Arc<RetryQueue>,
        store: Arc<crate::registration_handoff::RegistrationHandoffStore>,
        pushkin: Arc<dyn crate::pushkin::Pushkin>,
    ) -> (
        tokio::sync::watch::Sender<bool>,
        tokio::task::JoinHandle<()>,
    ) {
        let registry = Arc::new(crate::pushkin::PushkinRegistry::new(HashMap::from([(
            "org.arkret.fixture".to_owned(),
            pushkin,
        )])));
        let (shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);
        let handle = tokio::spawn(async move {
            let mut state = crate::AppState::new(registry);
            state.registration_handoff = Some(store);
            state.public_base_url = "https://gateway.example/".into();
            run_worker(
                queue,
                Arc::new(state),
                RetryWorkerConfig {
                    poll_interval: Duration::from_millis(5),
                    batch_item_count: 1,
                },
                shutdown_rx,
            )
            .await;
        });
        (shutdown_tx, handle)
    }

    async fn drain_one_handoff_retry(
        store: Arc<crate::registration_handoff::RegistrationHandoffStore>,
        source: arkret_wire::DidCoreId,
        registration_id: &str,
        expect_dispatches: usize,
    ) -> (usize, usize) {
        let queue = Arc::new(RetryQueue::memory(RetryQueueConfig::default()));
        let mut job = RetryEnvelope::new(
            "handoff-retry",
            "org.arkret.fixture",
            source,
            test_notification(),
            Duration::ZERO,
            "push provider temporary failure",
        );
        job.registration_id = registration_id.to_owned();
        queue.enqueue(job);
        let calls = Arc::new(AtomicUsize::new(0));
        let registry = Arc::new(crate::pushkin::PushkinRegistry::new(HashMap::from([(
            "org.arkret.fixture".to_owned(),
            Arc::new(CountingPushkin {
                calls: calls.clone(),
            }) as Arc<dyn crate::pushkin::Pushkin>,
        )])));
        let (shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);
        let worker_queue = queue.clone();
        let handle = tokio::spawn(async move {
            let mut state = crate::AppState::new(registry);
            state.registration_handoff = Some(store);
            state.public_base_url = "https://gateway.example/".into();
            run_worker(
                worker_queue,
                Arc::new(state),
                RetryWorkerConfig {
                    poll_interval: Duration::from_millis(5),
                    batch_item_count: 1,
                },
                shutdown_rx,
            )
            .await;
        });
        tokio::time::timeout(Duration::from_secs(2), async {
            loop {
                let dead_letters = queue.dead_letter_snapshot(10).len();
                if queue.pending_len() == 0
                    && (calls.load(Ordering::SeqCst) == expect_dispatches || dead_letters == 1)
                {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .expect("retry worker did not settle the handoff envelope");
        shutdown_tx.send(true).unwrap();
        handle.await.unwrap();
        (
            calls.load(Ordering::SeqCst),
            queue.dead_letter_snapshot(10).len(),
        )
    }

    #[tokio::test]
    async fn handoff_retry_uses_exact_source_and_honors_revocation() {
        let postgres_url = std::env::var("FLORIA_HANDOFF_TEST_DATABASE_URL")
            .expect("FLORIA_HANDOFF_TEST_DATABASE_URL is required for this PostgreSQL test");
        let gateway = arkret_wire::project_did_to_core_id(
            &arkret_wire::Did::new("did:web:gateway.example").unwrap(),
        )
        .unwrap();
        let mut config = crate::config::RegistrationHandoffConfig::default();
        config.postgres_url = Some(postgres_url);
        config.encryption_key_hex = Some(hex::encode([11_u8; 32]));
        config.receipt_signing_key_seed_hex = Some(hex::encode([7_u8; 32]));
        config.receipt_verification_method = Some("did:web:gateway.example#receipt".to_owned());
        let store = Arc::new(
            crate::registration_handoff::RegistrationHandoffStore::from_config(
                &config,
                gateway.clone(),
            )
            .await
            .unwrap()
            .unwrap(),
        );
        let source = arkret_wire::DidCoreId::new(format!(
            "ak:did_core:web:retry-{}.example",
            uuid::Uuid::new_v4().simple()
        ))
        .unwrap();
        let request: PushRegistrationHandoffRequestBody =
            serde_json::from_value(serde_json::json!({
                "registration_id": format!("registration_{}", uuid::Uuid::new_v4().simple()),
                "push_target_id": "ak:pseudonym:push:kosc9iQ4gVct1OB-b6X364WIFIsJFVbVzn7BMBs1sm8",
                "device_id": "ak:device:0196419b-0000-7000-8000-000000000001",
                "state": "active",
                "push_key": "provider-secret-never-persisted-in-retry",
                "platform": "apns",
                "app_id": "org.arkret.fixture",
                "visible_notification_opted_in": false
            }))
            .unwrap();
        store
            .apply(source.clone(), gateway.clone(), request.clone())
            .await
            .unwrap();

        assert_eq!(
            drain_one_handoff_retry(
                store.clone(),
                source.clone(),
                request.registration_id().as_str(),
                1
            )
            .await,
            (1, 0),
            "an active exact-tenant handoff retry must reach the provider"
        );

        let other_source = arkret_wire::DidCoreId::new(format!(
            "ak:did_core:web:other-{}.example",
            uuid::Uuid::new_v4().simple()
        ))
        .unwrap();
        assert_eq!(
            drain_one_handoff_retry(
                store.clone(),
                other_source,
                request.registration_id().as_str(),
                0
            )
            .await,
            (0, 1),
            "a different source Station must not resolve the provider route"
        );

        let revoked: PushRegistrationHandoffRequestBody =
            serde_json::from_value(serde_json::json!({
                "registration_id": request.registration_id(),
                "push_target_id": request.push_target_id(),
                "device_id": request.device_id(),
                "state": "revoked"
            }))
            .unwrap();
        store.apply(source.clone(), gateway, revoked).await.unwrap();
        assert_eq!(
            drain_one_handoff_retry(store, source, request.registration_id().as_str(), 0).await,
            (0, 1),
            "a revoked route must be rejected before provider dispatch"
        );
    }

    #[tokio::test]
    async fn provider_rejection_durably_tombstones_handoff_before_dead_letter() {
        let postgres_url = std::env::var("FLORIA_HANDOFF_TEST_DATABASE_URL")
            .expect("FLORIA_HANDOFF_TEST_DATABASE_URL is required for this PostgreSQL test");
        let (store, gateway, _) = isolated_handoff_store(&postgres_url).await;
        let source = arkret_wire::DidCoreId::new(format!(
            "ak:did_core:web:retry-reject-{}.example",
            uuid::Uuid::new_v4().simple()
        ))
        .unwrap();
        let request = active_handoff_request(
            format!("registration_{}", uuid::Uuid::new_v4().simple()),
            "provider-invalid-retry-secret",
            None,
        );
        store
            .apply(source.clone(), gateway, request.clone())
            .await
            .unwrap();

        let queue = Arc::new(RetryQueue::memory(RetryQueueConfig::default()));
        let mut job = RetryEnvelope::new(
            "handoff-provider-rejection",
            "org.arkret.fixture",
            source.clone(),
            test_notification(),
            Duration::ZERO,
            "push provider temporary failure",
        );
        job.registration_id = request.registration_id().as_str().to_owned();
        queue.enqueue(job);
        let calls = Arc::new(AtomicUsize::new(0));
        let (shutdown_tx, handle) = spawn_handoff_retry_worker(
            queue.clone(),
            store.clone(),
            Arc::new(RejectingPushkin {
                calls: calls.clone(),
                started: None,
                release: None,
            }),
        );
        tokio::time::timeout(Duration::from_secs(2), async {
            while queue.dead_letter_snapshot(10).len() != 1 {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .expect("provider rejection did not reach the dead letter");
        shutdown_tx.send(true).unwrap();
        handle.await.unwrap();

        assert_eq!(calls.load(Ordering::SeqCst), 1);
        assert!(
            store
                .resolve(
                    &source,
                    request.push_target_id(),
                    request.device_id(),
                    "https://gateway.example/",
                )
                .await
                .unwrap()
                .is_none(),
            "the dead letter must not become visible until the provider-invalid route is tombstoned"
        );
    }

    #[tokio::test]
    async fn stale_retry_rejection_cannot_tombstone_a_successor_registration() {
        let postgres_url = std::env::var("FLORIA_HANDOFF_TEST_DATABASE_URL")
            .expect("FLORIA_HANDOFF_TEST_DATABASE_URL is required for this PostgreSQL test");
        let (store, gateway, _) = isolated_handoff_store(&postgres_url).await;
        let source = arkret_wire::DidCoreId::new(format!(
            "ak:did_core:web:retry-stale-{}.example",
            uuid::Uuid::new_v4().simple()
        ))
        .unwrap();
        let predecessor = active_handoff_request(
            format!("registration_{}", uuid::Uuid::new_v4().simple()),
            "stale-provider-secret",
            None,
        );
        store
            .apply(source.clone(), gateway.clone(), predecessor.clone())
            .await
            .unwrap();

        let queue = Arc::new(RetryQueue::memory(RetryQueueConfig::default()));
        let mut job = RetryEnvelope::new(
            "handoff-stale-rejection",
            "org.arkret.fixture",
            source.clone(),
            test_notification(),
            Duration::ZERO,
            "push provider temporary failure",
        );
        job.registration_id = predecessor.registration_id().as_str().to_owned();
        queue.enqueue(job);
        let started = Arc::new(tokio::sync::Semaphore::new(0));
        let release = Arc::new(tokio::sync::Notify::new());
        let calls = Arc::new(AtomicUsize::new(0));
        let (shutdown_tx, handle) = spawn_handoff_retry_worker(
            queue.clone(),
            store.clone(),
            Arc::new(RejectingPushkin {
                calls: calls.clone(),
                started: Some(started.clone()),
                release: Some(release.clone()),
            }),
        );
        tokio::time::timeout(Duration::from_secs(2), started.acquire())
            .await
            .expect("provider dispatch did not start")
            .unwrap()
            .forget();

        let successor = active_handoff_request(
            format!("registration_{}", uuid::Uuid::new_v4().simple()),
            "successor-provider-secret",
            Some(predecessor.registration_id()),
        );
        store
            .apply(source.clone(), gateway, successor.clone())
            .await
            .unwrap();
        release.notify_one();
        tokio::time::timeout(Duration::from_secs(2), async {
            while queue.dead_letter_snapshot(10).len() != 1 {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .expect("stale provider rejection did not settle");
        shutdown_tx.send(true).unwrap();
        handle.await.unwrap();

        let current = store
            .resolve(
                &source,
                successor.push_target_id(),
                successor.device_id(),
                "https://gateway.example/",
            )
            .await
            .unwrap()
            .expect("successor must remain active");
        assert_eq!(
            current.registration_id.as_str(),
            successor.registration_id().as_str()
        );
        assert_eq!(current.push_key.as_str(), "successor-provider-secret");
        assert_eq!(calls.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn tombstone_storage_failure_requeues_instead_of_dead_lettering() {
        let postgres_url = std::env::var("FLORIA_HANDOFF_TEST_DATABASE_URL")
            .expect("FLORIA_HANDOFF_TEST_DATABASE_URL is required for this PostgreSQL test");
        let (store, gateway, table) = isolated_handoff_store(&postgres_url).await;
        let source = arkret_wire::DidCoreId::new(format!(
            "ak:did_core:web:retry-storage-{}.example",
            uuid::Uuid::new_v4().simple()
        ))
        .unwrap();
        let request = active_handoff_request(
            format!("registration_{}", uuid::Uuid::new_v4().simple()),
            "storage-failure-provider-secret",
            None,
        );
        store
            .apply(source.clone(), gateway, request.clone())
            .await
            .unwrap();

        let queue = Arc::new(RetryQueue::memory(RetryQueueConfig {
            default_backoff: Duration::from_secs(60),
            max_backoff: Duration::from_secs(60),
            ..RetryQueueConfig::default()
        }));
        let mut job = RetryEnvelope::new(
            "handoff-storage-failure",
            "org.arkret.fixture",
            source,
            test_notification(),
            Duration::ZERO,
            "push provider temporary failure",
        );
        job.registration_id = request.registration_id().as_str().to_owned();
        queue.enqueue(job);
        let started = Arc::new(tokio::sync::Semaphore::new(0));
        let release = Arc::new(tokio::sync::Notify::new());
        let calls = Arc::new(AtomicUsize::new(0));
        let (shutdown_tx, handle) = spawn_handoff_retry_worker(
            queue.clone(),
            store,
            Arc::new(RejectingPushkin {
                calls: calls.clone(),
                started: Some(started.clone()),
                release: Some(release.clone()),
            }),
        );
        tokio::time::timeout(Duration::from_secs(2), started.acquire())
            .await
            .expect("provider dispatch did not start")
            .unwrap()
            .forget();
        let postgres_url_for_drop = postgres_url.clone();
        tokio::task::spawn_blocking(move || {
            let mut client = postgres::Client::connect(&postgres_url_for_drop, postgres::NoTls)
                .expect("connect test PostgreSQL");
            client
                .batch_execute(&format!("DROP TABLE {table}"))
                .expect("drop isolated handoff table");
        })
        .await
        .unwrap();
        release.notify_one();
        tokio::time::timeout(Duration::from_secs(2), async {
            while queue.pending_len() != 1 {
                assert!(queue.dead_letter_snapshot(10).is_empty());
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .expect("failed tombstone was not requeued");
        shutdown_tx.send(true).unwrap();
        handle.await.unwrap();

        assert_eq!(calls.load(Ordering::SeqCst), 1);
        assert_eq!(queue.pending_len(), 1);
        assert!(queue.dead_letter_snapshot(10).is_empty());
        let pending = queue.mem().jobs[0].clone();
        let recovered: RetryEnvelope =
            serde_json::from_slice(&serde_json::to_vec(&pending).unwrap()).unwrap();
        assert!(recovered.pending_invalidation);
    }

    #[tokio::test]
    async fn postgres_concurrent_admission_and_stable_overload_receipts() {
        use arkret_push::{
            PushGatewaySubmissionOutcome as Outcome, PushNotifyReasonCode as Reason,
        };
        let url = std::env::var("FLORIA_REGISTRATION_TEST_DATABASE_URL").unwrap();
        let namespace = uuid::Uuid::new_v4().to_string();
        let cipher = RetryQueueCipher::new(b"test-key");
        let job = RetryEnvelope::new(
            "req",
            "test",
            arkret_wire::DidCoreId::new("ak:did_core:web:station.example").unwrap(),
            test_notification(),
            Duration::ZERO,
            "",
        );
        let bytes = cipher
            .encrypt(&serde_json::to_vec(&job).unwrap())
            .unwrap()
            .len() as u64
            + RETRY_HEADROOM as u64;
        let open = |max_pending_jobs, max_pending_bytes| {
            RetryQueue::postgres(
                RetryQueueConfig {
                    max_pending_jobs,
                    max_pending_bytes,
                    ..Default::default()
                },
                url.clone(),
                namespace.clone(),
                cipher.clone(),
            )
        };
        let a = Arc::new(open(1, bytes * 2).await.unwrap());
        let b = Arc::new(open(1, bytes * 2).await.unwrap());
        let limited = Arc::new(open(2, bytes - 1).await.unwrap());
        let exact = Arc::new(open(2, bytes).await.unwrap());
        let id = job.notification.devices[0].device_id.clone();
        let invalid = Outcome::rejected(
            serde_json::from_value(serde_json::json!(
                "ak:device:0196419b-0000-7000-8000-000000000002"
            ))
            .unwrap(),
            Reason::PushTargetUnknown,
            None,
        );
        let response = PushNotifyHttpResponse::new(
            "req",
            job.notification.push_target_id.clone().unwrap(),
            vec![Outcome::accepted(id.clone()), invalid.clone()],
        );
        let plan = || Some((response.clone(), vec![job.clone()]));
        let key = |k: &str| Submission {
            key: k.into(),
            key_hash: k.into(),
            fingerprint: "body".into(),
        };
        let x = key("x");
        let y = key("y");
        let (left, right) = tokio::join!(a.decide(&x, plan()), b.decide(&y, plan()));
        let (Decision::Committed(l), Decision::Committed(r)) = (left.unwrap(), right.unwrap())
        else {
            panic!("first submissions must both commit")
        };
        let (loser, denied, winner) = if l == response {
            (&y, r, l)
        } else {
            (&x, l, r)
        };
        assert_eq!(winner, response);
        assert_eq!(
            denied.body.outcomes,
            vec![
                Outcome::rejected(id, Reason::RateLimited, Some(30_000)),
                invalid
            ]
        );
        assert_eq!(
            a.run(|pg| pg.maintain(1024)).await.unwrap(),
            (1, bytes as i64)
        );
        let claim = a.claim().await.unwrap().unwrap();
        assert!(a.settle(claim, Action::Delivered).await.unwrap());
        assert!(matches!(a.decide(loser,plan()).await.unwrap(),Decision::Replay(r) if r==denied));
        assert!(matches!(
            a.decide(
                &Submission {
                    fingerprint: "different".into(),
                    ..loser.clone()
                },
                plan()
            )
            .await
            .unwrap(),
            Decision::Conflict
        ));
        assert!(
            matches!(limited.decide(&key("too-large"),plan()).await.unwrap(),Decision::Committed(r) if r==denied)
        );
        assert!(
            matches!(exact.decide(&key("retry"),plan()).await.unwrap(),Decision::Committed(r) if r==response)
        );
        assert_eq!(
            a.run(|pg| pg.maintain(1024)).await.unwrap(),
            (1, bytes as i64)
        );
        let claim = b.claim().await.unwrap().unwrap();
        assert!(b.settle(claim, Action::Delivered).await.unwrap());
        assert_eq!(a.run(|pg| pg.maintain(1024)).await.unwrap(), (0, 0));
    }

    #[tokio::test]
    async fn postgres_atomic_takeover_replay_and_lease_recovery() {
        let url = std::env::var("FLORIA_REGISTRATION_TEST_DATABASE_URL").unwrap();
        let namespace = uuid::Uuid::new_v4().to_string();
        let open = || {
            RetryQueue::postgres(
                Default::default(),
                url.clone(),
                namespace.clone(),
                RetryQueueCipher::new(b"test-key"),
            )
        };
        let a = Arc::new(open().await.unwrap());
        let b = Arc::new(open().await.unwrap());
        let s = Submission {
            key: "key".into(),
            key_hash: "hash".into(),
            fingerprint: "body".into(),
        };
        let job = RetryEnvelope::new(
            "req",
            "test",
            arkret_wire::DidCoreId::new("ak:did_core:web:station.example").unwrap(),
            test_notification(),
            Duration::ZERO,
            "",
        );
        let mut second = job.clone();
        second.notification.devices[0].device_id = serde_json::from_value(serde_json::json!(
            "ak:device:0196419b-0000-7000-8000-000000000002"
        ))
        .unwrap();
        let response = PushNotifyHttpResponse::new(
            "req",
            job.notification.push_target_id.clone().unwrap(),
            [&job, &second]
                .map(|j| {
                    arkret_push::PushGatewaySubmissionOutcome::accepted(
                        j.notification.devices[0].device_id.clone(),
                    )
                })
                .to_vec(),
        );
        // Fail the second INSERT. No receipt or partial first job may survive.
        assert!(
            a.decide(&s, Some((response.clone(), vec![job.clone(), job.clone()])))
                .await
                .is_err()
        );
        assert!(matches!(b.decide(&s, None).await.unwrap(), Decision::Miss));
        assert_eq!(b.run(|pg| pg.maintain(1024)).await.unwrap(), (0, 0));
        assert!(b.claim().await.unwrap().is_none());
        let plan = || Some((response.clone(), vec![job.clone(), second.clone()]));
        let (x, y) = tokio::join!(a.decide(&s, plan()), b.decide(&s, plan()));
        match (x.unwrap(), y.unwrap()) {
            (Decision::Committed(first), Decision::Replay(r))
            | (Decision::Replay(r), Decision::Committed(first)) => {
                assert_eq!(first, response);
                assert_eq!(r, response)
            }
            other => panic!("{other:?}"),
        }
        let conflict = Submission {
            fingerprint: "another".into(),
            ..s.clone()
        };
        assert!(matches!(
            b.decide(&conflict, plan()).await.unwrap(),
            Decision::Conflict
        ));
        let (depth, bytes) = a.run(|pg| pg.maintain(1024)).await.unwrap();
        assert_eq!(depth, 2);
        assert!(bytes > 0);
        // Exercise the regular admission and replay paths, including more than
        // two batches of receipts without jobs. The live pair must survive.
        let receipt = |i: u32| Submission {
            key: format!("receipt-{i}"),
            key_hash: format!("hash-{i}"),
            fingerprint: "body".into(),
        };
        for i in 0..600 {
            assert!(matches!(
                a.decide(&receipt(i), Some((response.clone(), vec![])))
                    .await
                    .unwrap(),
                Decision::Committed(_)
            ));
        }
        assert_eq!(a.run(|pg| pg.maintain(1024)).await.unwrap(), (depth, bytes));
        assert!(matches!(
            a.decide(&receipt(0), None).await.unwrap(),
            Decision::Replay(_)
        ));
        assert_eq!(
            a.run(Store::prune_expired_for_test).await.unwrap(),
            (depth, bytes)
        );
        for i in [0, 255, 256, 512, 599] {
            assert!(matches!(
                a.decide(&receipt(i), None).await.unwrap(),
                Decision::Miss
            ));
        }
        assert!(matches!(
            a.decide(&s, None).await.unwrap(),
            Decision::Replay(_)
        ));
        let first = a.claim().await.unwrap().unwrap();
        let mut stale = a.claim().await.unwrap().unwrap();
        stale.job.attempts = 3;
        stale.job.last_error = "provider result unknown".into();
        a.checkpoint(&stale).await.unwrap();
        assert!(b.claim().await.unwrap().is_none());
        assert!(a.settle(first, Action::Delivered).await.unwrap());
        let usage = a.run(|pg| pg.maintain(1024)).await.unwrap();
        assert_eq!(usage.0, 1);
        drop(a);
        drop(b);
        let c = Arc::new(open().await.unwrap());
        assert!(matches!(c.decide(&s,None).await.unwrap(),Decision::Replay(r) if r==response));
        c.run(|pg| pg.expire_for_test(false)).await.unwrap();
        let recovered = c.claim().await.unwrap().unwrap();
        assert_eq!(stale.id, recovered.id);
        assert_eq!(recovered.job.attempts, 3);
        assert_eq!(recovered.job.last_error, "provider result unknown");
        assert!(c.checkpoint(&stale).await.is_err());
        assert!(!c.settle(stale, Action::Delivered).await.unwrap());
        assert!(
            c.settle(recovered, Action::Wait(Duration::ZERO))
                .await
                .unwrap()
        );
        assert_eq!(c.run(|pg| pg.maintain(1024)).await.unwrap(), usage);
        let last = c.claim().await.unwrap().unwrap();
        assert!(c.settle(last, Action::Dead).await.unwrap());
        assert_eq!(c.dead_letter_snapshot_async(2).await.unwrap().len(), 1);
        assert_eq!(c.run(|pg| pg.maintain(1024)).await.unwrap(), (0, 0));
        let other = Submission {
            key: "key-2".into(),
            ..s.clone()
        };
        c.decide(&other, plan()).await.unwrap();
        c.run(|pg| pg.expire_for_test(true)).await.unwrap();
        assert!(c.claim().await.unwrap().is_none());
        assert!(c.claim().await.unwrap().is_none());
        assert_eq!(c.run(|pg| pg.maintain(1024)).await.unwrap(), (0, 0));
        c.run(|pg| pg.check_quarantine_and_cleanup()).await.unwrap();
    }

    #[test]
    fn ambiguous_dispatches_exhaust_the_same_budget_as_temporary_failures() {
        let queue = RetryQueue::memory(RetryQueueConfig {
            max_attempt_count: 2,
            ..RetryQueueConfig::default()
        });
        assert!(matches!(retry_failure(&queue, 1, None), Action::Wait(_)));
        assert!(matches!(retry_failure(&queue, 2, None), Action::Dead));
    }

    #[test]
    fn next_retry_at_caps_at_max_backoff() {
        let queue = RetryQueue::memory(RetryQueueConfig {
            default_backoff: Duration::from_secs(1),
            max_backoff: Duration::from_secs(60),
            ..RetryQueueConfig::default()
        });
        // arkret-retry applies the spec-default 0–20% additive jitter on top
        // of the saturated 60s base.
        let backoff = queue.next_retry_at(20);
        assert!(
            backoff >= Duration::from_millis(60_000) && backoff <= Duration::from_millis(72_000),
            "backoff {backoff:?} outside expected jitter window"
        );
    }
}
