// Run explicitly with --ignored --nocapture and a local, dedicated test database.
// Only the initial load uses bulk SQL. Every delivery goes through run_worker.
use tokio_postgres::Client;

use super::*;

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "loads 110000 encrypted jobs into FLORIA_REGISTRATION_TEST_DATABASE_URL"]
async fn postgres_capacity_probe() -> Result<()> {
    run_cases(
        &[10_000, 100_000],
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
        run_cases(&[256], 1, config).await?;
    }
    Ok(())
}

async fn run_cases(
    sizes: &[u32],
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
        let result = exercise(&mut db, scoped.as_str(), size, worker_count, worker_config).await;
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
) -> Result<()> {
    let device = &job.notification.devices[0].push_registration_handle;
    let mut response = PushNotifyHttpResponse::new(
        &job.request_id,
        job.notification.push_target_id.clone().unwrap(),
        vec![arkret_push::PushGatewaySubmissionOutcome::accepted(
            device.clone(),
        )],
    );
    for start in (0..size).step_by(1000) {
        let mut payloads = Vec::new();
        let mut receipts = Vec::new();
        for _ in start..(start + 1000).min(size) {
            job.request_id = uuid::Uuid::new_v4().to_string();
            response.request_id.clone_from(&job.request_id);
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
                SELECT 'probe',repeat(md5(receipt),2),$1,payload,octet_length(payload)+128
                FROM unnest($2::text[], $3::text[]) AS u(receipt,payload)
                RETURNING reserved_bytes
             )
             UPDATE floria_notify_usage SET pending_jobs=pending_jobs+(SELECT count(*) FROM added),
                 pending_bytes=pending_bytes+(SELECT sum(reserved_bytes) FROM added)
             WHERE gateway='probe'",
            &[&device.as_str(), &receipts, &payloads],
        )
        .await?;
        tx.commit().await?;
    }
    Ok(())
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
        RetryQueue::postgres(config, url.to_owned(), "probe".into(), cipher.clone()).await?,
    );
    let (store, gateway, table) = isolated_handoff_store(url).await;
    let source = arkret_wire::DidCoreId::new("ak:did_core:web:probe.example")?;
    let request = active_handoff_request("registration_capacity_probe", "offline-probe", None);
    let mut job = RetryEnvelope::new(
        "",
        "org.arkret.fixture",
        source.clone(),
        test_notification(),
        Duration::ZERO,
        "",
    )
    .with_attempt(0);
    job.notification.devices[0].push_registration_handle =
        request.push_registration_handle().clone();
    store.apply(source, gateway, request).await?;
    let calls = Arc::new(AtomicUsize::new(0));
    let provider = Arc::new(CountingPushkin {
        calls: calls.clone(),
    });
    let registry = crate::pushkin::PushkinRegistry::new(HashMap::from([(
        job.pushkin.clone(),
        provider as Arc<dyn crate::pushkin::Pushkin>,
    )]));
    let mut state = crate::AppState::new(Arc::new(registry));
    state.registration_handoff = Some(store);
    state.public_base_url = "https://gateway.example/".into();
    let state = Arc::new(state);
    let baseline = storage_bytes(db).await?;
    let start = Instant::now();
    load(db, size, &mut job, &cipher).await?;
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
    db.batch_execute(&format!("ALTER TABLE {table} RENAME TO paused"))
        .await?;
    let (shutdown, rx) = tokio::sync::watch::channel(false);
    let mut workers = tokio::task::JoinSet::new();
    for _ in 0..worker_count {
        workers.spawn(run_worker(
            queue.clone(),
            state.clone(),
            worker_config,
            rx.clone(),
        ));
    }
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
            anyhow::ensure!(calls.load(Ordering::SeqCst) == 0);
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
    let restored = Instant::now();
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
            let sampling = Instant::now();
            let capacity = queue.config.dead_letter_capacity as i64;
            let (depth, _) = queue
                .run(async move |pg| pg.maintain(capacity).await.map(|batch| batch.usage))
                .await?;
            let sample_us = sampling.elapsed().as_micros();
            anyhow::ensure!(depth <= pending);
            println!(
                "size={size} elapsed_ms={} done={done} pending={pending} pending_bytes={bytes} jobs_per_s={:.1} maintenance_us={sample_us}",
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
    shutdown.send(true)?;
    while let Some(result) = workers.join_next().await {
        result?;
    }
    anyhow::ensure!(calls.load(Ordering::SeqCst) == size as usize);
    reconcile(db, 0).await?;
    let receipts: i64 = db
        .query_one(
            "SELECT count(*) FROM floria_notify_receipts WHERE gateway='probe'",
            &[],
        )
        .await?
        .get(0);
    anyhow::ensure!(receipts == i64::from(size));
    println!(
        "size={size} pending=0 pending_bytes=0 provider_calls={size} receipts={receipts} retained_storage_bytes={}",
        storage_bytes(db).await?
    );
    Ok(())
}
