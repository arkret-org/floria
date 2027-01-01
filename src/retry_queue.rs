//! Atomic gateway receipts and leased, single-device delivery.
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use arkret_push::PushNotificationEnvelope;

use crate::models::{NotificationContext, NotificationExt, PushNotifyHttpResponse};
mod store;
use anyhow::{Context, Result};
use arkret_retry::{Jitter, RetryPolicy};
use rand::RngExt;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use store::Store;
pub(crate) use store::{Decision, Submission};
use zeroize::Zeroizing;

use crate::aead_envelope::Envelope;
use crate::postgres_support::PostgresPool;

/// AAD tag bound into every encrypted retry-queue envelope so a
/// payload moved between key prefixes / queues can't be replayed
/// against the wrong scope.
const RETRY_QUEUE_AAD: &[u8] = b"floria:retry_queue:v1";
// Reserve space for the longest redacted error and growth of the retry
// timestamp and attempt count, including base64 expansion.
const RETRY_HEADROOM: i64 = 128;

/// Wraps an AEAD key for encrypting on-disk retry envelopes. The wire
/// shape is `base64(nonce || ciphertext)`; the key material is hashed
/// with SHA-256 so the caller can pass any byte string.
#[derive(Clone)]
pub struct RetryQueueCipher {
    cipher: Envelope,
}

impl std::fmt::Debug for RetryQueueCipher {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RetryQueueCipher").finish_non_exhaustive()
    }
}

impl RetryQueueCipher {
    pub fn new(key_material: &[u8]) -> Self {
        Self {
            cipher: Envelope::new(Zeroizing::new(Sha256::digest(key_material).into())),
        }
    }
    fn encrypt(&self, plaintext: &[u8]) -> Result<String> {
        self.cipher.seal(plaintext, RETRY_QUEUE_AAD)
    }
    fn open(&self, wire: &str) -> Result<Zeroizing<Vec<u8>>> {
        self.cipher.open(wire, RETRY_QUEUE_AAD)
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
                    outcome.push_registration_handle.clone(),
                    PushNotifyReasonCode::RateLimited,
                    Some(delay),
                );
            }
        }
    }
}

// Keep the common delivery path allocation-free.
#[allow(clippy::large_enum_variant)]
enum ClaimOutcome {
    Claimed(Claim),
    Empty,
    Quarantined,
    LeaseLost,
}

#[derive(Clone)]
struct Claim {
    deadline: tokio::time::Instant,
    permit: Option<ProviderPermit>,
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
const CLAIM_LEASE: Duration = Duration::from_secs(120);
const SETTLEMENT_MARGIN: Duration = Duration::from_secs(10);

#[cfg(test)]
#[derive(Default)]
struct DispatchCounters {
    idle_polls: std::sync::atomic::AtomicU64,
    claims: std::sync::atomic::AtomicU64,
    deferrals: std::sync::atomic::AtomicU64,
    permit_wait_us: std::sync::atomic::AtomicU64,
    maintenance: std::sync::atomic::AtomicU64,
}

pub struct RetryQueue {
    #[cfg(test)]
    counters: DispatchCounters,
    unavailable: std::sync::atomic::AtomicUsize,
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
        Ok(Self {
            config,
            #[cfg(test)]
            counters: Default::default(),
            unavailable: Default::default(),
            backend: Backend::Postgres(Store::new(&url, gateway, cipher).await?),
        })
    }
    #[cfg(test)]
    pub fn memory(config: RetryQueueConfig) -> Self {
        Self {
            config,
            #[cfg(test)]
            counters: Default::default(),
            unavailable: Default::default(),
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
    pub(crate) async fn quarantined(&self, limit: usize) -> Result<Vec<serde_json::Value>> {
        self.run(async move |pg| pg.quarantined(limit as i64).await)
            .await
    }

    pub(crate) fn workers_healthy(&self) -> bool {
        self.unavailable.load(std::sync::atomic::Ordering::Relaxed) == 0
    }

    pub async fn ready(&self) -> Result<(), String> {
        if !self.workers_healthy() {
            return Err("notify worker unavailable".into());
        }
        match &self.backend {
            Backend::Postgres(pg) => pg.ready().await.map_err(|e| e.to_string()),
            #[cfg(test)]
            Backend::Memory(_) => Ok(()),
        }
    }
    async fn run<'a, T, F: Future<Output = Result<T>> + Send>(
        &'a self,
        f: impl FnOnce(&'a Store) -> F + Send,
    ) -> Result<T> {
        match &self.backend {
            Backend::Postgres(pg) => f(pg).await,
            #[cfg(test)]
            Backend::Memory(_) => anyhow::bail!("expected persistent queue"),
        }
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
                let len = serde_json::to_vec(job)?.len() + crate::aead_envelope::NONCE_LEN + 16;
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
        self.run(async move |pg| pg.decide(&s, plan, &config).await)
            .await
    }
    pub(crate) async fn status(
        self: &Arc<Self>,
        hash: String,
    ) -> Result<Option<PushNotifyHttpResponse>> {
        self.run(async move |pg| pg.status(&hash).await).await
    }
    pub async fn dead_letter_snapshot_async(
        self: &Arc<Self>,
        limit: usize,
    ) -> Result<Vec<RetryEnvelope>> {
        #[cfg(test)]
        if let Backend::Memory(_) = &self.backend {
            return Ok(self.dead_letter_snapshot(limit));
        }
        self.run(async move |pg| pg.dead(limit as i64).await).await
    }
    async fn claim(self: &Arc<Self>) -> Result<ClaimOutcome> {
        #[cfg(test)]
        if let Backend::Memory(m) = &self.backend {
            let mut m = m.lock().unwrap();
            return Ok(m
                .jobs
                .iter()
                .position(|j| j.retry_at_unix_ms <= now_unix_ms())
                .map_or(ClaimOutcome::Empty, |i| {
                    ClaimOutcome::Claimed(Claim {
                        deadline: tokio::time::Instant::now() + CLAIM_LEASE,
                        permit: None,
                        id: 0,
                        lease: 0,
                        job: m.jobs.remove(i),
                    })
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
                self.run(async move |pg| pg.save_claim(&snapshot, None).await),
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
        self.run(async move |pg| pg.save_claim(&claim, Some(action)).await)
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

#[derive(Clone, Copy)]
pub struct RetryWorkerConfig {
    pub poll_interval: Duration,
    pub batch_item_count: usize,
    pub dispatch_concurrency: usize,
}

pub async fn run_worker(
    queue: Arc<RetryQueue>,
    state: Arc<crate::AppState>,
    config: RetryWorkerConfig,
    shutdown: tokio::sync::watch::Receiver<bool>,
) {
    if queue.backend_name() == "postgres" {
        let mut workers = tokio::task::JoinSet::new();
        let count = config.dispatch_concurrency.clamp(1, 8);
        for index in 0..=count {
            let maintenance = index == count;
            let role = if maintenance {
                "maintenance"
            } else {
                "dispatch"
            };
            let queue = queue.clone();
            let state = state.clone();
            let shutdown = shutdown.clone();
            workers.spawn(async move {
                supervise(&queue, role, shutdown, |mut stop| {
                    let queue = queue.clone();
                    let state = state.clone();
                    async move {
                        if maintenance {
                            tokio::select! {_=maintain_queue(queue)=>{},_=stop.changed()=>{}}
                        } else {
                            process_jobs(queue, state, config, stop).await;
                        }
                    }
                })
                .await
            });
        }
        while let Some(result) = workers.join_next().await {
            if !matches!(result, Ok(true)) {
                // main treats any unexpected worker return as fatal and drains listeners.
                return;
            }
        }
    } else {
        process_jobs(queue, state, config, shutdown).await;
    }
}

async fn supervise<F: Future<Output = ()> + Send + 'static>(
    queue: &RetryQueue,
    role: &'static str,
    mut shutdown: tokio::sync::watch::Receiver<bool>,
    mut start: impl FnMut(tokio::sync::watch::Receiver<bool>) -> F,
) -> bool {
    use std::sync::atomic::Ordering::Relaxed;
    let mut failures = 0;
    let mut lane = tokio::task::JoinSet::new();
    let _configured = crate::metrics::worker_slot(role, "configured");
    while !*shutdown.borrow() && shutdown.has_changed().is_ok() {
        let started = Instant::now();
        let running = crate::metrics::worker_slot(role, "running");
        lane.spawn(start(shutdown.clone()));
        let result = lane.join_next().await;
        drop(running);
        if *shutdown.borrow() || shutdown.has_changed().is_err() {
            return true;
        }
        if started.elapsed() >= Duration::from_secs(60) {
            failures = 0;
        }
        failures += 1;
        queue.unavailable.fetch_add(1, Relaxed);
        tracing::error!(
            role,
            failures,
            panicked = matches!(result, Some(Err(_))),
            "notify worker exited unexpectedly"
        );
        crate::metrics::worker_exit(role);
        if failures >= 5 {
            return false;
        }
        tokio::select! {
            _=tokio::time::sleep(Duration::from_millis(100 << (failures-1)))=>{},
            _=shutdown.changed()=>return true,
        }
        queue.unavailable.fetch_sub(1, Relaxed);
    }
    true
}

async fn maintain_queue(queue: Arc<RetryQueue>) {
    let capacity = queue.config.dead_letter_capacity as i64;
    loop {
        #[cfg(test)]
        queue
            .counters
            .maintenance
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let delay = match queue.run(async move |pg| pg.maintain(capacity).await).await {
            Ok(batch) => {
                crate::metrics::set_retry_queue_usage(batch.usage.0, batch.usage.1);
                if batch.backlog {
                    Duration::from_millis(50)
                } else {
                    Duration::from_secs(30)
                }
            }
            Err(error) => {
                tracing::warn!(%error, "notify maintenance failed");
                Duration::from_secs(30)
            }
        };
        tokio::time::sleep(delay).await;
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
        let mut quarantined = 0;
        let budget = config.batch_item_count.max(1);
        for _ in 0..budget {
            if *shutdown.borrow() {
                return;
            }
            let mut claim = match queue.claim().await {
                Ok(ClaimOutcome::Claimed(c)) => c,
                Ok(ClaimOutcome::Empty) => {
                    #[cfg(test)]
                    queue
                        .counters
                        .idle_polls
                        .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                    break;
                }
                Ok(ClaimOutcome::LeaseLost) => break,
                Ok(ClaimOutcome::Quarantined) => {
                    processed += 1;
                    quarantined += 1;
                    continue;
                }
                Err(error) => {
                    tracing::error!(%error,"notify claim failed");
                    break;
                }
            };
            #[cfg(test)]
            queue
                .counters
                .claims
                .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            // Claim one at a time so a slow provider cannot exhaust another device's lease.
            let mut observation = DeliveryObservation::default();
            let cutoff = claim.deadline - SETTLEMENT_MARGIN;
            let action = match tokio::time::timeout_at(
                cutoff,
                deliver(
                    &queue,
                    &state,
                    &mut claim,
                    &mut registration,
                    &mut observation,
                ),
            )
            .await
            {
                Err(_) => {
                    tracing::warn!(id = claim.id, "delivery lease budget exhausted");
                    // Never overwrite a pending or ambiguous durable checkpoint.
                    continue;
                }
                Ok(Ok(action)) => action,
                Ok(Err(error)) => {
                    tracing::warn!(%error, id = claim.id, "could not checkpoint delivery");
                    break;
                }
            };
            let id = claim.id;
            let provider = claim.job.pushkin.clone();
            let delivered =
                matches!(action, Action::Delivered).then(|| claim.job.notification.clone());
            match tokio::time::timeout_at(claim.deadline, queue.settle(claim, action))
                .await
                .unwrap_or_else(|_| Err(anyhow::anyhow!("settlement deadline exceeded")))
            {
                Ok(true) => {
                    processed += 1;
                    #[cfg(test)]
                    if matches!(action, Action::Wait(_)) {
                        queue
                            .counters
                            .deferrals
                            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                    }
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
            // Keep the slot until the durable provider permit is released.
            drop(observation);
            // A registration outage affects the whole worker, not one device.
            if let Some(delay) = registration.pause.take() {
                tokio::select! {
                    _=tokio::time::sleep(delay)=>continue 'worker,
                    _=shutdown.changed()=>return,
                }
            }
        }
        let pause = if processed < budget {
            config.poll_interval
        } else if quarantined > 0 {
            // Leave a bounded recovery window for bad key/configuration incidents.
            tracing::warn!(quarantined, budget, "notify quarantine batch throttled");
            Duration::from_millis(50)
        } else {
            tokio::task::yield_now().await;
            continue;
        };
        tokio::select! {_=tokio::time::sleep(pause)=>{},_=shutdown.changed()=>break}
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

// A burst for one registration otherwise sends every worker through the
// same locked registration row and provider budget. Queue locally before
// resolving the current route. PostgreSQL still arbitrates across replicas.
type RegistrationKey = (arkret_wire::DidCoreId, arkret_push::PushRegistrationId);

#[derive(Default)]
struct RegistrationSlots(
    std::sync::Mutex<
        std::collections::HashMap<RegistrationKey, std::sync::Weak<tokio::sync::Semaphore>>,
    >,
);

impl RegistrationSlots {
    fn for_key(&self, key: RegistrationKey) -> Arc<tokio::sync::Semaphore> {
        let mut slots = self.0.lock().unwrap();
        if let Some(active) = slots.get(&key).and_then(std::sync::Weak::upgrade) {
            return active;
        }
        // Only live and waiting claims keep a semaphore alive.
        slots.retain(|_, slot| slot.strong_count() != 0);
        let active = Arc::new(tokio::sync::Semaphore::new(2));
        slots.insert(key, Arc::downgrade(&active));
        active
    }
}

#[derive(Default)]
struct DeliveryObservation {
    registration_slot: Option<tokio::sync::OwnedSemaphorePermit>,
    dispatched: bool,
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
    match &queue.backend {
        Backend::Postgres(pg) if !job.pending_invalidation => {
            let slot = pg.registrations.for_key((
                job.source_id.clone(),
                requested.push_registration_handle.clone(),
            ));
            // A slow provider must leave other registrations schedulable.
            // Deferral consumes neither a provider permit nor an attempt.
            #[cfg(test)]
            let waiting = Instant::now();
            let permit =
                tokio::time::timeout(Duration::from_millis(250), slot.acquire_owned()).await;
            #[cfg(test)]
            queue.counters.permit_wait_us.fetch_add(
                waiting.elapsed().as_micros() as u64,
                std::sync::atomic::Ordering::Relaxed,
            );
            let Ok(permit) = permit else {
                return Ok(Action::Wait(Duration::from_secs(1)));
            };
            observation.registration_slot = Some(permit?);
        }
        _ => {}
    }
    let lookup =
        state.resolve_registration(&job.source_id, target, &requested.push_registration_handle);
    let device = match tokio::time::timeout(Duration::from_secs(30), lookup).await {
        Ok(Ok(Some(d)))
            if d.push_registration_handle == requested.push_registration_handle
                && &d.push_target_id == target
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
    // Resolve the current registration before reserving a provider lane. The
    // configured adapter name identifies the endpoint, including custom adapters.
    if let Some(pg) = match &queue.backend {
        Backend::Postgres(pg) => Some(pg),
        #[cfg(test)]
        Backend::Memory(_) => None,
    } {
        let route = Sha256::digest(serde_json::to_vec(&(
            &job.source_id,
            &job.pushkin,
            app_id,
            pushkin.endpoint_origin(&device),
            notification
                .realm_route_token()
                .or_else(|| notification.realm_id()),
            notification.scope_route_token(),
        ))?)
        .to_vec();
        if let Some(delay) = pg.reserve(&route, claim.id, claim.lease).await? {
            metrics::circuit_breaker_deferred(&job.pushkin);
            return Ok(Action::Wait(delay));
        }
        claim.permit = Some(ProviderPermit {
            route,
            failure: false,
            floor: Duration::ZERO,
        });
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
    observation.dispatched = true;
    // Bound each stage separately within the two-minute claim. An
    // ambiguous dispatch consumes the same attempt budget as an error.
    let cutoff = claim.deadline - SETTLEMENT_MARGIN;
    let now = tokio::time::Instant::now();
    anyhow::ensure!(now < cutoff, "provider lease exhausted");
    let result = tokio::time::timeout_at(
        cutoff.min(now + Duration::from_secs(55)),
        pushkin.dispatch_notification(notification, &device, &context),
    )
    .await;
    observation.unknown = result.is_err();
    let result =
        result.unwrap_or_else(|_| Err(DispatchError::temporary("provider result unknown", None)));
    if let Some(permit) = &mut claim.permit {
        permit.failure = matches!(&result, Err(DispatchError::Temporary { .. }));
        permit.floor = result
            .as_ref()
            .err()
            .and_then(DispatchError::retry_after)
            .filter(|d| *d <= MAX_DELAY)
            .unwrap_or_default();
    }
    let action = match result {
        Ok(crate::pushkin::DispatchOutcome::Accepted) => Action::Delivered,
        Ok(crate::pushkin::DispatchOutcome::InvalidRegistration) => {
            if state.registration_handoff.is_some() {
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

// Delays outside the supported time domain are terminal. Never wrap or retry early.
const MAX_DELAY: Duration = Duration::from_secs(365 * 24 * 3600 * 100);

#[derive(Clone)]
struct ProviderPermit {
    route: Vec<u8>,
    failure: bool,
    floor: Duration,
}

fn retry_failure(queue: &RetryQueue, attempts: u32, retry_after: Option<Duration>) -> Action {
    if attempts >= queue.config.max_attempt_count || retry_after.is_some_and(|d| d > MAX_DELAY) {
        Action::Dead
    } else {
        Action::Wait(
            retry_after
                .unwrap_or_default()
                .max(queue.next_retry_at(attempts.saturating_sub(1))),
        )
    }
}

async fn persist_rejection(
    queue: &RetryQueue,
    state: &crate::AppState,
    job: &mut RetryEnvelope,
    device: &crate::registrations::GatewayRegistration,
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
            } else if observation.dispatched || observation.rejected {
                "provider_failure"
            } else {
                "registration_unknown"
            },
        ),
        Action::Wait(_) => metrics::notify_retry_enqueued(provider),
        Action::Delivered => {}
    }
    if observation.dispatched {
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
    }
}
#[cfg(test)]
mod tests;
