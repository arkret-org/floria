// Run explicitly with --ignored --nocapture and a local, dedicated test database.
// Only the initial load uses bulk SQL. Every delivery goes through run_worker.
use base64::Engine as _;
use tokio_postgres::Client;

use super::*;

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "loads 110000 encrypted jobs into FLORIA_REGISTRATION_TEST_DATABASE_URL"]
async fn postgres_single_registration_outage_and_drain() -> Result<()> {
    run_cases(
        &[10_000, 100_000],
        Workload::default(),
        4,
        RetryWorkerConfig {
            poll_interval: Duration::from_millis(10),
            batch_item_count: 32,
            dispatch_concurrency: 8,
        },
    )
    .await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "requires isolated FLORIA_REGISTRATION_TEST_DATABASE_URL"]
async fn postgres_dispatch_controls() -> Result<()> {
    let defaults = crate::config::NotifyRetryQueueConfig::default();
    let baseline = RetryWorkerConfig {
        poll_interval: Duration::from_millis(defaults.poll_interval_ms),
        batch_item_count: defaults.batch_item_count as usize,
        dispatch_concurrency: defaults.dispatch_concurrency as usize,
    };
    for config in [
        baseline,
        RetryWorkerConfig {
            dispatch_concurrency: 2,
            ..baseline
        },
        RetryWorkerConfig {
            batch_item_count: 8,
            ..baseline
        },
        RetryWorkerConfig {
            poll_interval: Duration::from_millis(100),
            ..baseline
        },
    ] {
        run_cases(&[256], Workload::default(), 1, config).await?;
    }
    Ok(())
}

#[derive(Debug, Clone, Copy, Default)]
enum Distribution {
    #[default]
    Single,
    Uniform,
    Hot,
}

#[derive(Debug, Clone, Copy, Default)]
struct Workload {
    distribution: Distribution,
    independent_stores: bool,
    slow_first: bool,
    corrupt_prefix: u32,
    steady: bool,
}

impl Workload {
    fn registration(self, i: u32) -> usize {
        match self.distribution {
            Distribution::Single => 0,
            Distribution::Uniform => i as usize % 1000,
            Distribution::Hot if i % 10 == 9 => (i as usize / 10) % 999 + 1,
            Distribution::Hot => 0,
        }
    }
}

#[derive(Default)]
struct ProbeProvider {
    calls: std::sync::Mutex<HashMap<String, Vec<(String, Instant)>>>,
    slow_first: bool,
}

#[async_trait::async_trait]
impl crate::pushkin::Pushkin for ProbeProvider {
    fn name(&self) -> &str {
        "org.arkret.fixture"
    }

    fn handles_app_id(&self, app_id: &str) -> bool {
        app_id == self.name()
    }

    async fn dispatch_notification(
        &self,
        _notification: &PushNotificationEnvelope,
        device: &GatewayRegistration,
        context: &crate::models::NotificationContext,
    ) -> Result<crate::pushkin::DispatchOutcome, crate::error::DispatchError> {
        let handle = device.push_registration_handle.as_str();
        if self.slow_first && handle == "registration_capacity_probe_0" {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        self.calls
            .lock()
            .unwrap()
            .entry(context.request_id.clone())
            .or_default()
            .push((handle.to_owned(), Instant::now()));
        Ok(crate::pushkin::DispatchOutcome::Accepted)
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "exercises multiple registration distributions and independent PostgreSQL stores"]
async fn postgres_registration_distribution_probe() -> Result<()> {
    for (steady, slow_first) in [(true, false), (false, false), (false, true)] {
        for independent_stores in [false, true] {
            for distribution in [
                Distribution::Single,
                Distribution::Uniform,
                Distribution::Hot,
            ] {
                run_cases(
                    &[1000],
                    Workload {
                        distribution,
                        independent_stores,
                        slow_first,
                        steady,
                        ..Default::default()
                    },
                    4,
                    RetryWorkerConfig {
                        poll_interval: Duration::from_millis(10),
                        batch_item_count: 32,
                        dispatch_concurrency: 8,
                    },
                )
                .await?;
            }
        }
    }
    Ok(())
}

#[tokio::test]
async fn corrupt_jobs_do_not_force_idle_poll_before_healthy_job() -> Result<()> {
    for dispatch_concurrency in [1, 8] {
        for corrupt_prefix in [2, 35] {
            tokio::time::timeout(
                Duration::from_secs(10),
                run_cases(
                    &[corrupt_prefix + 1],
                    Workload {
                        corrupt_prefix,
                        ..Default::default()
                    },
                    1,
                    RetryWorkerConfig {
                        poll_interval: Duration::from_secs(60),
                        batch_item_count: 32,
                        dispatch_concurrency,
                    },
                ),
            )
            .await??;
        }
    }
    Ok(())
}

async fn run_cases(
    sizes: &[u32],
    workload: Workload,
    worker_count: usize,
    worker_config: RetryWorkerConfig,
) -> Result<()> {
    let url = std::env::var("FLORIA_REGISTRATION_TEST_DATABASE_URL")?;
    let (mut db, connection) = tokio_postgres::connect(&url, tokio_postgres::NoTls).await?;
    tokio::spawn(connection);
    for &size in sizes {
        let schema = format!("probe_{}", uuid::Uuid::new_v4().simple());
        let mut scoped = reqwest::Url::parse(&url)?;
        scoped
            .query_pairs_mut()
            .append_pair("options", &format!("-csearch_path={schema}"));
        db.batch_execute(&format!(
            "CREATE SCHEMA {schema}; SET search_path TO {schema}"
        ))
        .await?;
        let result = exercise(
            &mut db,
            scoped.as_str(),
            size,
            workload,
            worker_count,
            worker_config,
        )
        .await;
        db.batch_execute(&format!("DROP SCHEMA {schema} CASCADE"))
            .await?;
        result?;
    }
    Ok(())
}

// Simulate one independent notify request per device wakeup. Keep the actual
// receipt, ciphertext, retry reserve and indexes in the storage measurement.
async fn load(
    db: &mut Client,
    size: u32,
    job: &mut RetryEnvelope,
    cipher: &RetryQueueCipher,
    workload: Workload,
    devices: &[(arkret_push::PushRegistrationId, arkret_wire::PushTargetId)],
) -> Result<HashMap<String, (String, Duration)>> {
    let mut expected = HashMap::new();
    for start in (0..size).step_by(1000) {
        let mut payloads = Vec::new();
        let mut receipts = Vec::new();
        let mut handles = Vec::new();
        for i in start..(start + 1000).min(size) {
            let (device, target) = &devices[workload.registration(i)];
            job.notification.push_target_id = Some(target.clone());
            job.notification.devices[0].push_registration_handle = device.clone();
            job.request_id = uuid::Uuid::new_v4().to_string();
            if i >= workload.corrupt_prefix {
                let offset = if workload.steady {
                    Duration::from_millis(u64::from(i) * 5)
                } else {
                    Duration::ZERO
                };
                expected.insert(job.request_id.clone(), (device.as_str().to_owned(), offset));
            }
            handles.push(device.as_str());
            let response = PushNotifyHttpResponse::new(
                &job.request_id,
                job.notification.push_target_id.clone().unwrap(),
                vec![arkret_push::PushGatewaySubmissionOutcome::accepted(
                    device.clone(),
                )],
            );
            payloads.push(cipher.encrypt(&serde_json::to_vec(job)?)?);
            receipts.push(serde_json::to_string(&response)?);
        }
        let tx = db.transaction().await?;
        tx.execute(
            "INSERT INTO floria_notify_receipts(gateway,request_key,key_hash,fingerprint,response)
             SELECT 'probe', k, k, k, receipt FROM
                (SELECT repeat(md5(receipt),2) k, receipt FROM unnest($1::text[]) receipt) r",
            &[&receipts],
        )
        .await?;
        tx.execute(
            "WITH added AS (
                INSERT INTO floria_notify_jobs(gateway,request_key,push_registration_handle,payload,reserved_bytes)
                SELECT 'probe',repeat(md5(receipt),2),handle,payload,octet_length(payload)+128
                FROM unnest($1::text[], $2::text[], $3::text[]) AS u(handle,receipt,payload)
                RETURNING reserved_bytes
             )
             UPDATE floria_notify_usage SET pending_jobs=pending_jobs+(SELECT count(*) FROM added),
                 pending_bytes=pending_bytes+(SELECT sum(reserved_bytes) FROM added)
             WHERE gateway='probe'",
            &[&handles, &receipts, &payloads],
        )
        .await?;
        tx.commit().await?;
    }
    Ok(expected)
}

async fn storage_bytes(db: &Client) -> Result<i64> {
    Ok(db
        .query_one(
            "SELECT pg_total_relation_size('floria_notify_jobs')
              + pg_total_relation_size('floria_notify_receipts')
              + pg_total_relation_size('floria_notify_usage')",
            &[],
        )
        .await?
        .get(0))
}

async fn usage(db: &Client) -> Result<(i64, i64)> {
    let row = db.query_one(
        "SELECT pending_jobs::bigint,pending_bytes FROM floria_notify_usage WHERE gateway='probe'",
        &[],
    ).await?;
    Ok((row.get(0), row.get(1)))
}

async fn reconcile(db: &Client, expected: u32) -> Result<i64> {
    let row = db
        .query_one(
            "SELECT count(*),coalesce(sum(reserved_bytes),0)::bigint,
                coalesce(sum(octet_length(payload)),0)::bigint
         FROM floria_notify_jobs WHERE gateway='probe'",
            &[],
        )
        .await?;
    let totals = (row.get::<_, i64>(0), row.get::<_, i64>(1));
    anyhow::ensure!(
        totals.0 == i64::from(expected) && totals == usage(db).await?,
        "unexpected job totals {totals:?}, expected {expected} pending"
    );
    Ok(row.get(2))
}

async fn sample(db: &Client, queue: &Arc<RetryQueue>, size: u32) -> Result<()> {
    let expected = usage(db).await?;
    let mut samples = [[0_u128; 11]; 3];
    for i in 0..11 {
        let start = Instant::now();
        let depth: i64 = db.query_one(
            "SELECT count(*) FROM floria_notify_jobs WHERE gateway='probe' AND terminal IS NULL",
            &[],
        ).await?.get(0);
        samples[0][i] = start.elapsed().as_micros();
        let start = Instant::now();
        let counters = usage(db).await?;
        samples[1][i] = start.elapsed().as_micros();
        let start = Instant::now();
        let capacity = queue.config.dead_letter_capacity as i64;
        let maintained = queue
            .run(async move |pg| pg.maintain(capacity).await.map(|batch| batch.usage))
            .await?;
        samples[2][i] = start.elapsed().as_micros();
        anyhow::ensure!(depth == expected.0 && counters == expected && maintained == expected);
    }
    for (name, mut times) in ["scan", "counters", "maintenance"].into_iter().zip(samples) {
        times.sort_unstable();
        println!(
            "size={size} {name} samples=11 median_us={} max_us={}",
            times[5], times[10]
        );
    }
    Ok(())
}

async fn exercise(
    db: &mut Client,
    url: &str,
    size: u32,
    workload: Workload,
    worker_count: usize,
    worker_config: RetryWorkerConfig,
) -> Result<()> {
    let cipher = RetryQueueCipher::new(b"capacity-probe");
    let config = RetryQueueConfig {
        max_pending_jobs: size,
        default_backoff: Duration::from_millis(150),
        max_backoff: Duration::from_secs(2),
        ..Default::default()
    };
    let queue = Arc::new(
        RetryQueue::postgres(
            config.clone(),
            url.to_owned(),
            "probe".into(),
            cipher.clone(),
        )
        .await?,
    );
    let (store, gateway, table) = isolated_handoff_store(url).await;
    let source = arkret_wire::DidCoreId::new("ak:did_core:web:probe.example")?;
    let mut devices = Vec::new();
    for i in 0..=(0..size).map(|i| workload.registration(i)).max().unwrap() {
        let mut request = active_handoff_request(
            format!("registration_capacity_probe_{i}"),
            &format!("offline-probe-{i}"),
            None,
        );
        // Each active registration owns a distinct target at this Station.
        let PushRegistrationHandoffRequestBody::Active { push_target_id, .. } = &mut request else {
            unreachable!()
        };
        *push_target_id = arkret_wire::PushTargetId::new(format!(
            "ak:pseudonym:push:{}",
            base64::engine::general_purpose::URL_SAFE_NO_PAD
                .encode(Sha256::digest(i.to_be_bytes()))
        ))?;
        devices.push((
            request.push_registration_handle().clone(),
            request.push_target_id().clone(),
        ));
        store
            .apply(source.clone(), gateway.clone(), request)
            .await?;
    }
    let mut job = RetryEnvelope::new(
        "",
        "org.arkret.fixture",
        source.clone(),
        test_notification(),
        Duration::ZERO,
        "",
    )
    .with_attempt(0);
    let provider = Arc::new(ProbeProvider {
        slow_first: workload.slow_first,
        ..Default::default()
    });
    let registry = crate::pushkin::PushkinRegistry::new(HashMap::from([(
        job.pushkin.clone(),
        provider.clone() as Arc<dyn crate::pushkin::Pushkin>,
    )]));
    let mut state = crate::AppState::new(Arc::new(registry));
    state.registration_handoff = Some(store);
    state.public_base_url = "https://gateway.example/".into();
    let state = Arc::new(state);
    let baseline = storage_bytes(db).await?;
    let start = Instant::now();
    let expected = load(db, size, &mut job, &cipher, workload, &devices).await?;
    println!("workload={workload:?}");
    let load_ms = start.elapsed().as_millis();
    let payload = reconcile(db, size).await?;
    let reserved = usage(db).await?.1;
    anyhow::ensure!(reserved == payload + i64::from(size) * 128);
    println!(
        "size={size} batch={} workers={worker_count} lanes={} poll_ms={} sql_load_ms={load_ms} payload_bytes={payload} reserved_bytes={reserved} storage_growth_bytes={}",
        worker_config.batch_item_count,
        worker_config.dispatch_concurrency,
        worker_config.poll_interval.as_millis(),
        storage_bytes(db).await? - baseline
    );
    sample(db, &queue, size).await?;

    // Only the registration table becomes unavailable. Durable jobs, leases
    // and receipts remain accessible to the workers during the outage.
    let outage = !workload.steady && workload.corrupt_prefix == 0;
    if outage {
        db.batch_execute(&format!("ALTER TABLE {table} RENAME TO paused"))
            .await?;
    } else if workload.corrupt_prefix != 0 {
        db.execute(
            "UPDATE floria_notify_jobs SET payload='broken',due=now()-interval '1 day',lease=1
          WHERE id IN (SELECT id FROM floria_notify_jobs ORDER BY id LIMIT $1)",
            &[&i64::from(workload.corrupt_prefix)],
        )
        .await?;
        // The old holder still has the current token but no time left.
        let first: i64 = db
            .query_one("SELECT min(id) FROM floria_notify_jobs", &[])
            .await?
            .get(0);
        anyhow::ensure!(
            !queue
                .run(async move |pg| pg.stale_quarantine(first, 1).await)
                .await?
        );
        anyhow::ensure!(usage(db).await? == (i64::from(size), reserved));
    }
    let mut stores = vec![queue.clone()];
    if workload.independent_stores {
        for _ in 1..worker_count {
            stores.push(Arc::new(
                RetryQueue::postgres(
                    config.clone(),
                    url.to_owned(),
                    "probe".into(),
                    cipher.clone(),
                )
                .await?,
            ));
        }
    }
    let (shutdown, rx) = tokio::sync::watch::channel(false);
    let mut workers = tokio::task::JoinSet::new();
    let started = Instant::now();
    if workload.steady {
        // Due times emulate a steady 200 jobs/s, independently of SQL loading.
        db.execute("UPDATE floria_notify_jobs SET due=statement_timestamp()+(id-1)*interval '5 milliseconds'", &[]).await?;
    }
    for i in 0..worker_count {
        workers.spawn(run_worker(
            stores[i % stores.len()].clone(),
            state.clone(),
            worker_config,
            rx.clone(),
        ));
    }
    let restored = if outage {
        let paused = Instant::now();
        loop {
            tokio::time::sleep(Duration::from_millis(100)).await;
            let waiting: i64 = db
                .query_one(
                    "SELECT count(*) FROM floria_notify_jobs WHERE gateway='probe' AND lease>0
             AND terminal IS NULL AND due<clock_timestamp()+interval '30 seconds'",
                    &[],
                )
                .await?
                .get(0);
            if waiting > 0 {
                anyhow::ensure!(provider.calls.lock().unwrap().is_empty());
                reconcile(db, size).await?;
                println!(
                    "size={size} outage_ms={} rescheduled={waiting} provider_calls=0",
                    paused.elapsed().as_millis()
                );
                break;
            }
            anyhow::ensure!(
                paused.elapsed() < Duration::from_secs(15),
                "registration outage was not observed"
            );
        }
        db.batch_execute(&format!("ALTER TABLE paused RENAME TO {table}"))
            .await?;
        Instant::now()
    } else {
        started
    };
    let mut progress = 0;
    let mut last_report = restored;
    loop {
        tokio::time::sleep(Duration::from_millis(100)).await;
        let (pending, bytes) = usage(db).await?;
        let done = i64::from(size) - pending;
        if done - progress >= i64::from(size / 10)
            || pending == 0
            || last_report.elapsed() >= Duration::from_secs(10)
        {
            let elapsed = restored.elapsed();
            println!(
                "size={size} elapsed_ms={} done={done} pending={pending} pending_bytes={bytes} jobs_per_s={:.1}",
                elapsed.as_millis(),
                done as f64 / elapsed.as_secs_f64()
            );
            progress = done;
            last_report = Instant::now();
        }
        if pending == 0 {
            break;
        }
        anyhow::ensure!(
            restored.elapsed() < Duration::from_secs(900),
            "queue did not drain"
        );
    }
    let drain_seconds = restored.elapsed().as_secs_f64();
    if workload.corrupt_prefix != 0 {
        // Each lane should reach the empty queue, then sleep. The enclosing
        // test times out well before another poll interval can elapse.
        let lanes = worker_config.dispatch_concurrency as u64;
        while queue.counters.idle_polls.load(Ordering::Relaxed) < lanes {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
        anyhow::ensure!(queue.counters.idle_polls.load(Ordering::Relaxed) == lanes);
    }
    shutdown.send(true)?;
    while let Some(result) = workers.join_next().await {
        result?;
    }
    let successes = expected.len();
    {
        let calls = provider.calls.lock().unwrap();
        let duplicates: usize = calls.values().map(|events| events.len() - 1).sum();
        let claims: u64 = stores
            .iter()
            .map(|q| q.counters.claims.load(Ordering::Relaxed))
            .sum();
        let deferred: u64 = stores
            .iter()
            .map(|q| q.counters.deferrals.load(Ordering::Relaxed))
            .sum();
        let wait: u64 = stores
            .iter()
            .map(|q| q.counters.permit_wait_us.load(Ordering::Relaxed))
            .sum();
        let maintenance: u64 = stores
            .iter()
            .map(|q| q.counters.maintenance.load(Ordering::Relaxed))
            .sum();
        println!(
            "claims={claims} successes={successes} deferrals={deferred} permit_wait_us={wait} maintenance={maintenance} duplicates={duplicates}"
        );
        anyhow::ensure!(successes == (size - workload.corrupt_prefix) as usize);
        anyhow::ensure!(duplicates == 0 && calls.len() == successes);
        let mut first = Vec::new();
        let mut others = Vec::new();
        for (request_id, (handle, offset)) in expected {
            let (observed, at) = &calls[&request_id][0];
            anyhow::ensure!(observed == &handle);
            let group = if handle == devices[0].0.as_str() {
                &mut first
            } else {
                &mut others
            };
            group.push(
                at.duration_since(restored)
                    .saturating_sub(offset)
                    .as_micros(),
            );
        }
        for (group, mut elapsed) in [("first", first), ("others", others)] {
            if elapsed.is_empty() {
                continue;
            }
            elapsed.sort_unstable();
            let n = elapsed.len();
            println!(
                "group={group} successes={n} drain_per_s={:.1} p95_us={} p99_us={}",
                n as f64 / drain_seconds,
                elapsed[(n * 95).div_ceil(100) - 1],
                elapsed[(n * 99).div_ceil(100) - 1]
            );
        }
    }
    if workload.corrupt_prefix == 0 {
        reconcile(db, 0).await?;
    } else {
        anyhow::ensure!(usage(db).await? == (0, 0));
        anyhow::ensure!(
            queue.quarantined(size as usize).await?.len() == workload.corrupt_prefix as usize
        );
        anyhow::ensure!(matches!(queue.claim().await?, ClaimOutcome::Empty));
    }
    let receipts: i64 = db
        .query_one(
            "SELECT count(*) FROM floria_notify_receipts WHERE gateway='probe'",
            &[],
        )
        .await?
        .get(0);
    anyhow::ensure!(receipts == i64::from(size));
    println!(
        "size={size} pending=0 pending_bytes=0 provider_calls={successes} receipts={receipts} retained_storage_bytes={}",
        storage_bytes(db).await?
    );
    Ok(())
}
