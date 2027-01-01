mod capacity_probe;
use std::collections::HashMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use arkret_push::{PushNotificationEnvelope, PushRegistrationHandoffRequestBody};

use super::*;
use crate::registrations::GatewayRegistration;

async fn claim_job(queue: &Arc<RetryQueue>) -> Claim {
    let ClaimOutcome::Claimed(claim) = queue.claim().await.unwrap() else {
        panic!("expected a ready job");
    };
    claim
}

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
        _device: &GatewayRegistration,
        _context: &crate::models::NotificationContext,
    ) -> Result<crate::pushkin::DispatchOutcome, crate::error::DispatchError> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        Ok(crate::pushkin::DispatchOutcome::Accepted)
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
        _device: &GatewayRegistration,
        _context: &crate::models::NotificationContext,
    ) -> Result<crate::pushkin::DispatchOutcome, crate::error::DispatchError> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        if let Some(started) = &self.started {
            started.add_permits(1);
        }
        if let Some(release) = &self.release {
            release.notified().await;
        }
        Ok(crate::pushkin::DispatchOutcome::InvalidRegistration)
    }
}

fn test_notification() -> arkret_push::PushNotificationEnvelope {
    serde_json::from_value(serde_json::json!({"push_target_id":"ak:pseudonym:push:kosc9iQ4gVct1OB-b6X364WIFIsJFVbVzn7BMBs1sm8", "wakeup_kind":"message", "devices":[{"push_registration_handle":"registration_0196419b000070008000000000000001"}]})).unwrap()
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
    let config = crate::config::RegistrationHandoffConfig {
        postgres_url: Some(postgres_url.to_owned()),
        table: table.clone(),
        encryption_key_hex: Some(hex::encode([11_u8; 32])),
        receipt_signing_key_seed_hex: Some(hex::encode([7_u8; 32])),
        receipt_verification_method: Some("did:web:gateway.example#receipt".to_owned()),
    };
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
    push_registration_handle: impl serde::Serialize,
    push_key: &str,
    supersedes_push_registration_handle: Option<&arkret_push::PushRegistrationId>,
) -> PushRegistrationHandoffRequestBody {
    serde_json::from_value(serde_json::json!({
        "push_registration_handle": push_registration_handle,
        "push_target_id": "ak:pseudonym:push:kosc9iQ4gVct1OB-b6X364WIFIsJFVbVzn7BMBs1sm8",
        "state": "active",
        "push_key": push_key,
        "platform": "apns",
        "app_id": "org.arkret.fixture",
        "visible_notification_opted_in": false,
        "supersedes_push_registration_handle": supersedes_push_registration_handle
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
                dispatch_concurrency: 1,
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
    push_registration_handle: &str,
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
    job.notification.devices[0].push_registration_handle =
        arkret_push::PushRegistrationId::new(push_registration_handle).unwrap();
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
                dispatch_concurrency: 1,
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
    let config = crate::config::RegistrationHandoffConfig {
        postgres_url: Some(postgres_url),
        encryption_key_hex: Some(hex::encode([11_u8; 32])),
        receipt_signing_key_seed_hex: Some(hex::encode([7_u8; 32])),
        receipt_verification_method: Some("did:web:gateway.example#receipt".to_owned()),
        ..Default::default()
    };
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
    let request: PushRegistrationHandoffRequestBody = serde_json::from_value(serde_json::json!({
        "push_registration_handle": format!("registration_{}", uuid::Uuid::new_v4().simple()),
        "push_target_id": "ak:pseudonym:push:kosc9iQ4gVct1OB-b6X364WIFIsJFVbVzn7BMBs1sm8",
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
            request.push_registration_handle().as_str(),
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
            request.push_registration_handle().as_str(),
            0
        )
        .await,
        (0, 1),
        "a different source Station must not resolve the provider route"
    );

    let revoked: PushRegistrationHandoffRequestBody = serde_json::from_value(serde_json::json!({
        "push_registration_handle": request.push_registration_handle(),
        "push_target_id": request.push_target_id(),
        "state": "revoked"
    }))
    .unwrap();
    store.apply(source.clone(), gateway, revoked).await.unwrap();
    assert_eq!(
        drain_one_handoff_retry(
            store,
            source,
            request.push_registration_handle().as_str(),
            0
        )
        .await,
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
    job.notification.devices[0].push_registration_handle =
        request.push_registration_handle().clone();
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
                request.push_registration_handle(),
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
    job.notification.devices[0].push_registration_handle =
        predecessor.push_registration_handle().clone();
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
        Some(predecessor.push_registration_handle()),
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
            successor.push_registration_handle(),
            "https://gateway.example/",
        )
        .await
        .unwrap()
        .expect("successor must remain active");
    assert_eq!(
        current.push_registration_handle.as_str(),
        successor.push_registration_handle().as_str()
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
    job.notification.devices[0].push_registration_handle =
        request.push_registration_handle().clone();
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
    crate::postgres_support::PostgresPool::new(&postgres_url, "drop test handoff table")
        .unwrap()
        .acquire()
        .await
        .unwrap()
        .with_client(async |client| {
            client.batch_execute(&format!("DROP TABLE {table}")).await?;
            Ok(())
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
    use arkret_push::{PushGatewaySubmissionOutcome as Outcome, PushNotifyReasonCode as Reason};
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
    let id = job.notification.devices[0].push_registration_handle.clone();
    let invalid = Outcome::rejected(
        serde_json::from_value(serde_json::json!(
            "registration_0196419b000070008000000000000002"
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
    let (Decision::Committed(l), Decision::Committed(r)) = (left.unwrap(), right.unwrap()) else {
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
        a.run(async |pg| pg.maintain(1024).await.map(|batch| batch.usage))
            .await
            .unwrap(),
        (1, bytes as i64)
    );
    let claim = claim_job(&a).await;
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
        a.run(async |pg| pg.maintain(1024).await.map(|batch| batch.usage))
            .await
            .unwrap(),
        (1, bytes as i64)
    );
    let claim = claim_job(&b).await;
    assert!(b.settle(claim, Action::Delivered).await.unwrap());
    assert_eq!(
        a.run(async |pg| pg.maintain(1024).await.map(|batch| batch.usage))
            .await
            .unwrap(),
        (0, 0)
    );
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
    second.notification.devices[0].push_registration_handle = serde_json::from_value(
        serde_json::json!("registration_0196419b000070008000000000000002"),
    )
    .unwrap();
    let response = PushNotifyHttpResponse::new(
        "req",
        job.notification.push_target_id.clone().unwrap(),
        [&job, &second]
            .map(|j| {
                arkret_push::PushGatewaySubmissionOutcome::accepted(
                    j.notification.devices[0].push_registration_handle.clone(),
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
    assert_eq!(
        b.run(async |pg| pg.maintain(1024).await.map(|batch| batch.usage))
            .await
            .unwrap(),
        (0, 0)
    );
    assert!(matches!(b.claim().await.unwrap(), ClaimOutcome::Empty));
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
    let mut retry = response.clone();
    retry.request_id = "retry".to_owned();
    let replay = b.decide(&s, Some((retry, vec![]))).await.unwrap();
    assert!(matches!(replay, Decision::Replay(r) if r == response));
    let conflict = Submission {
        fingerprint: "another".into(),
        ..s.clone()
    };
    assert!(matches!(
        b.decide(&conflict, plan()).await.unwrap(),
        Decision::Conflict
    ));
    let (depth, bytes) = a
        .run(async |pg| pg.maintain(1024).await.map(|batch| batch.usage))
        .await
        .unwrap();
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
    assert_eq!(
        a.run(async |pg| pg.maintain(1024).await.map(|batch| batch.usage))
            .await
            .unwrap(),
        (depth, bytes)
    );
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
    let first = claim_job(&a).await;
    let mut stale = claim_job(&a).await;
    stale.job.attempts = 3;
    stale.job.last_error = "provider result unknown".into();
    a.checkpoint(&stale).await.unwrap();
    assert!(matches!(b.claim().await.unwrap(), ClaimOutcome::Empty));
    assert!(a.settle(first, Action::Delivered).await.unwrap());
    let usage = a
        .run(async |pg| pg.maintain(1024).await.map(|batch| batch.usage))
        .await
        .unwrap();
    assert_eq!(usage.0, 1);
    drop(a);
    drop(b);
    let c = Arc::new(open().await.unwrap());
    assert!(matches!(c.decide(&s,None).await.unwrap(),Decision::Replay(r) if r==response));
    c.run(async |pg| pg.expire_for_test(false).await)
        .await
        .unwrap();
    let recovered = claim_job(&c).await;
    assert_eq!(stale.id, recovered.id);
    assert_eq!(recovered.job.attempts, 3);
    assert_eq!(recovered.job.last_error, "provider result unknown");
    let (id, lease) = (stale.id, stale.lease);
    assert!(
        !c.run(async move |pg| pg.stale_quarantine(id, lease).await)
            .await
            .unwrap()
    );
    assert!(c.checkpoint(&stale).await.is_err());
    assert!(!c.settle(stale, Action::Delivered).await.unwrap());
    assert!(
        c.settle(recovered, Action::Wait(Duration::ZERO))
            .await
            .unwrap()
    );
    assert_eq!(
        c.run(async |pg| pg.maintain(1024).await.map(|batch| batch.usage))
            .await
            .unwrap(),
        usage
    );
    let last = claim_job(&c).await;
    assert!(c.settle(last, Action::Dead).await.unwrap());
    assert_eq!(c.dead_letter_snapshot_async(2).await.unwrap().len(), 1);
    assert_eq!(
        c.run(async |pg| pg.maintain(1024).await.map(|batch| batch.usage))
            .await
            .unwrap(),
        (0, 0)
    );
    let other = Submission {
        key: "key-2".into(),
        ..s.clone()
    };
    c.decide(&other, plan()).await.unwrap();
    c.run(async |pg| pg.expire_for_test(true).await)
        .await
        .unwrap();
    for _ in 0..2 {
        assert!(matches!(
            c.claim().await.unwrap(),
            ClaimOutcome::Quarantined
        ));
    }
    assert!(matches!(c.claim().await.unwrap(), ClaimOutcome::Empty));
    assert_eq!(
        c.run(async |pg| pg.maintain(1024).await.map(|batch| batch.usage))
            .await
            .unwrap(),
        (0, 0)
    );
    let quarantined = c.quarantined(10).await.unwrap();
    assert_eq!(quarantined.len(), 2);
    assert!(
        quarantined
            .iter()
            .all(|row| row.as_object().unwrap().len() == 3 && row["payload_bytes"] == 6)
    );
    assert!(matches!(
        c.decide(&other, None).await.unwrap(),
        Decision::Replay(_)
    ));
    let (one, two) = tokio::join!(
        c.run(Store::prune_expired_for_test),
        c.run(Store::prune_expired_for_test)
    );
    assert_eq!(one.unwrap(), (0, 0));
    assert_eq!(two.unwrap(), (0, 0));
    assert!(c.quarantined(10).await.unwrap().is_empty());
    assert!(matches!(
        c.decide(&other, None).await.unwrap(),
        Decision::Miss
    ));
    c.run(async |pg| pg.maintain(0).await).await.unwrap();
    assert!(c.dead_letter_snapshot_async(1).await.unwrap().is_empty());
    c.run(Store::prune_expired_for_test).await.unwrap();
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

#[tokio::test]
async fn registration_slots_isolate_bursts_and_release_idle_keys() {
    let slots = RegistrationSlots::default();
    let source = arkret_wire::DidCoreId::new("ak:did_core:web:probe.example").unwrap();
    let key = (
        source,
        test_notification().devices[0]
            .push_registration_handle
            .clone(),
    );
    let first = slots.for_key(key.clone()).try_acquire_owned().unwrap();
    let second = slots.for_key(key.clone()).try_acquire_owned().unwrap();
    assert!(slots.for_key(key.clone()).try_acquire_owned().is_err());

    let other = (
        arkret_wire::DidCoreId::new("ak:did_core:web:other.example").unwrap(),
        key.1.clone(),
    );
    let independent = slots.for_key(other.clone()).try_acquire_owned().unwrap();
    let waiting = slots.for_key(key.clone()).acquire_owned();
    tokio::pin!(waiting);
    tokio::select! {
        biased;
        _ = &mut waiting => panic!("third claim admitted before release"),
        _ = tokio::task::yield_now() => {}
    }
    drop(first);
    let third = waiting.await.unwrap();
    assert!(slots.for_key(key).try_acquire_owned().is_err());
    drop((third, second, independent));
    let _active = slots.for_key(other);
    assert_eq!(slots.0.lock().unwrap().len(), 1);
}

#[tokio::test]
async fn supervision_replaces_a_crashed_lane_and_escalates_repeated_exits() {
    let queue = Arc::new(RetryQueue::memory(Default::default()));
    let (tx, rx) = tokio::sync::watch::channel(false);
    let mut lanes = tokio::task::JoinSet::new();
    let (ready, mut running) = tokio::sync::mpsc::channel(8);
    for index in 0..8 {
        let queue = queue.clone();
        let rx = rx.clone();
        let ready = ready.clone();
        lanes.spawn(async move {
            let mut first = true;
            supervise(&queue, "dispatch", rx, |mut stop| {
                let crash = std::mem::take(&mut first) && index == 0;
                let ready = ready.clone();
                async move {
                    assert!(!crash, "injected exit");
                    ready.send(index).await.unwrap();
                    let _ = stop.changed().await;
                }
            })
            .await
        });
    }
    let mut seen = std::collections::HashSet::new();
    for _ in 0..8 {
        seen.insert(
            tokio::time::timeout(Duration::from_secs(5), running.recv())
                .await
                .unwrap()
                .unwrap(),
        );
    }
    assert_eq!(seen.len(), 8);
    assert!(queue.workers_healthy());
    tx.send(true).unwrap();
    while let Some(result) = lanes.join_next().await {
        assert!(result.unwrap());
    }
    let (_tx, rx) = tokio::sync::watch::channel(false);
    assert!(!supervise(&queue, "maintenance", rx, |_| async {}).await);
    assert!(queue.ready().await.is_err());
}

#[tokio::test]
async fn provider_future_is_cancelled_before_the_settlement_margin() {
    let url = std::env::var("FLORIA_HANDOFF_TEST_DATABASE_URL").unwrap();
    let (store, gateway, _) = isolated_handoff_store(&url).await;
    let source = arkret_wire::DidCoreId::new("ak:did_core:web:station.example").unwrap();
    let notification = test_notification();
    let request = active_handoff_request(
        &notification.devices[0].push_registration_handle,
        "slow-route",
        None,
    );
    store.apply(source.clone(), gateway, request).await.unwrap();
    let calls = Arc::new(AtomicUsize::new(0));
    let provider = Arc::new(RejectingPushkin {
        calls: calls.clone(),
        started: None,
        release: Some(Arc::new(tokio::sync::Notify::new())),
    });
    let mut state = crate::AppState::new(Arc::new(crate::pushkin::PushkinRegistry::new(
        HashMap::from([(
            "org.arkret.fixture".to_owned(),
            provider as Arc<dyn crate::pushkin::Pushkin>,
        )]),
    )));
    state.registration_handoff = Some(store);
    let queue = Arc::new(RetryQueue::memory(Default::default()));
    let mut claim = Claim {
        id: 1,
        lease: 1,
        permit: None,
        deadline: tokio::time::Instant::now() + SETTLEMENT_MARGIN + Duration::from_secs(1),
        job: RetryEnvelope::new(
            "slow",
            "org.arkret.fixture",
            source,
            notification,
            Duration::ZERO,
            "",
        )
        .with_attempt(0),
    };
    let mut observation = DeliveryObservation::default();
    let action = tokio::time::timeout(
        Duration::from_secs(4),
        deliver(
            &queue,
            &state,
            &mut claim,
            &mut RegistrationBackoff::default(),
            &mut observation,
        ),
    )
    .await
    .unwrap()
    .unwrap();
    assert!(matches!(action, Action::Wait(_)));
    assert!(observation.unknown);
    assert_eq!(calls.load(Ordering::SeqCst), 1);
    assert_eq!(claim.job.attempts, 1);
    assert!(claim.deadline > tokio::time::Instant::now());
}
