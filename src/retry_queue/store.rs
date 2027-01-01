use super::*;

#[derive(Clone)]
pub(crate) struct Submission {
    pub key: String,
    pub key_hash: String,
    pub fingerprint: String,
}

#[derive(Debug)]
pub(crate) enum Decision {
    Miss,
    Committed(PushNotifyHttpResponse),
    Replay(PushNotifyHttpResponse),
    Conflict,
}

pub(super) struct Maintenance {
    pub usage: (i64, i64),
    pub backlog: bool,
}

pub(super) struct Store {
    pool: PostgresPool,
    gateway: String,
    cipher: RetryQueueCipher,
    pub(super) registrations: RegistrationSlots,
}

impl Store {
    pub(super) async fn new(url: &str, gateway: String, cipher: RetryQueueCipher) -> Result<Self> {
        let pool = PostgresPool::new(url, "notify takeover")?;
        pool.acquire()
            .await?
            .with_client(async |client| {
                let tx = client.transaction().await?;
                tx.batch_execute("SELECT pg_advisory_xact_lock(hashtext('floria_notify_schema'))")
                    .await?;
                tx.batch_execute(include_str!("schema.sql")).await?;
                tx.prepare("SELECT push_registration_handle FROM floria_notify_jobs LIMIT 0")
                    .await
                    .context(
                        "legacy notify queue: drain old jobs and provision a fresh queue before cutover",
                    )?;
                tx.execute(
                    "INSERT INTO floria_notify_usage (gateway) VALUES ($1) ON CONFLICT DO NOTHING",
                    &[&gateway],
                )
                .await?;
                tx.commit().await?;
                Ok(())
            })
            .await?;
        Ok(Self {
            pool,
            gateway,
            cipher,
            registrations: RegistrationSlots::default(),
        })
    }

    pub(super) async fn ready(&self) -> Result<()> {
        self.pool.acquire().await?.with_client(async |client| {
            client
                .batch_execute("SELECT reserved_bytes FROM floria_notify_receipts, floria_notify_jobs, floria_notify_usage LIMIT 0")
                .await?;
            Ok(())
        }).await
    }

    // The unique insert serializes competing gateways. A losing transaction
    // reads the winner's committed receipt, even if the first HTTP reply was lost.
    pub(super) async fn decide(
        &self,
        submission: &Submission,
        plan: Option<(PushNotifyHttpResponse, Vec<RetryEnvelope>)>,
        config: &RetryQueueConfig,
    ) -> Result<Decision> {
        self.pool.acquire().await?.with_client(async |client| {
            let tx = client.transaction().await?;
            let key = &submission.key;
            let lookup_only = plan.is_none();
            if let Some((mut response, jobs)) = plan {
                tx.batch_execute("SET LOCAL synchronous_commit = on").await?;
                let inserted = tx.execute(
                    "INSERT INTO floria_notify_receipts(gateway, request_key, key_hash, fingerprint, response)
                     VALUES ($1,$2,$3,$4,$5) ON CONFLICT DO NOTHING",
                    &[&self.gateway, key, &submission.key_hash, &submission.fingerprint, &serde_json::to_string(&response)?],
                ).await?;
                if inserted == 1 {
                    if !self.admit(&tx, key, jobs, config).await? {
                        config.reject_overflow(&mut response);
                        tx.execute(
                            "UPDATE floria_notify_receipts SET response=$3 WHERE gateway=$1 AND request_key=$2",
                            &[&self.gateway, key, &serde_json::to_string(&response)?],
                        ).await?;
                    }
                    tx.commit().await?;
                    return Ok(Decision::Committed(response));
                }
            }
            let result = tx.query_opt(
                "SELECT fingerprint,response FROM floria_notify_receipts WHERE gateway=$1 AND request_key=$2",
                &[&self.gateway, key],
            ).await?;
            match result {
                Some(row) if row.get::<_, &str>(0) == submission.fingerprint => {
                    Ok(Decision::Replay(serde_json::from_str(row.get(1))?))
                }
                Some(_) => Ok(Decision::Conflict),
                None if lookup_only => Ok(Decision::Miss),
                None => anyhow::bail!("concurrent receipt expired during replay"),
            }
        }).await
    }

    async fn admit(
        &self,
        tx: &tokio_postgres::Transaction<'_>,
        key: &str,
        jobs: Vec<RetryEnvelope>,
        config: &RetryQueueConfig,
    ) -> Result<bool> {
        if jobs.is_empty() {
            return Ok(true);
        }
        let count = i64::try_from(jobs.len())?;
        let max_jobs = i64::from(config.max_pending_jobs);
        let max_bytes = i64::try_from(config.max_pending_bytes)?;
        if count > max_jobs {
            return Ok(false);
        }
        let mut bytes = 0i64;
        let mut devices = Vec::with_capacity(jobs.len());
        let mut payloads = Vec::with_capacity(jobs.len());
        let mut buckets = Vec::with_capacity(jobs.len());
        for job in jobs {
            let payload = self.cipher.encrypt(&serde_json::to_vec(&job)?)?;
            let cost = i64::try_from(payload.len())? + RETRY_HEADROOM;
            if cost > max_bytes - bytes {
                return Ok(false);
            }
            bytes += cost;
            devices.push(
                job.notification.devices[0]
                    .push_registration_handle
                    .to_string(),
            );
            payloads.push(payload);
            buckets.push(i64::try_from(job.bucket_seconds)?);
        }
        // Serialize only the final reservation and bulk insert, never the
        // encryption work. A failed insert rolls back both counters and receipt.
        let reserved = tx.execute(
            "UPDATE floria_notify_usage SET pending_jobs=pending_jobs+$2, pending_bytes=pending_bytes+$3
             WHERE gateway=$1 AND pending_jobs <= $4::bigint - $2::bigint AND pending_bytes <= $5::bigint - $3::bigint",
            &[&self.gateway, &count, &bytes, &max_jobs, &max_bytes],
        ).await?;
        if reserved == 0 {
            return Ok(false);
        }
        tx.execute(
            "INSERT INTO floria_notify_jobs(gateway,request_key,push_registration_handle,payload,reserved_bytes,due)
             SELECT $1,$2,device,payload,octet_length(payload)+$6::bigint,
                 CASE WHEN bucket>0 THEN to_timestamp(ceil(extract(epoch FROM clock_timestamp())/bucket)*bucket)
                      ELSE clock_timestamp() END
             FROM unnest($3::text[], $4::text[], $5::bigint[]) AS job(device,payload,bucket)",
            &[&self.gateway, &key, &devices, &payloads, &buckets, &RETRY_HEADROOM],
        ).await?;
        Ok(true)
    }

    pub(super) async fn status(&self, key_hash: &str) -> Result<Option<PushNotifyHttpResponse>> {
        self.pool.acquire().await?.with_client(async |client| {
            let rows=client.query("SELECT response FROM floria_notify_receipts WHERE gateway=$1 AND key_hash=$2 LIMIT 2",
                &[&self.gateway,&key_hash]).await?;
            // An unscoped operator key can be ambiguous across tenants.
            match rows.as_slice() {
                [row]=>Ok(Some(serde_json::from_str(row.get(0))?)),
                _=>Ok(None)
            }
        }).await
    }

    pub(super) async fn maintain(&self, capacity: i64) -> Result<Maintenance> {
        self.maintain_with_retention(capacity, Duration::from_secs(24 * 60 * 60))
            .await
    }

    async fn maintain_with_retention(
        &self,
        capacity: i64,
        retention: Duration,
    ) -> Result<Maintenance> {
        let seconds = retention.as_secs_f64();
        self.pool.acquire().await?.with_client(async |client|{
            let idle=client.execute("DELETE FROM floria_provider_budget WHERE gateway=$1 AND route IN (
                SELECT route FROM floria_provider_budget WHERE gateway=$1 AND touched < now()-interval '1 hour'
                AND blocked_until <= now() ORDER BY touched LIMIT 512 FOR UPDATE SKIP LOCKED)", &[&self.gateway]).await?;
            // Separate short transactions. Skip rows another gateway worker
            // is pruning and never remove receipts that still own a job.
            let started=Instant::now();
            let mut backlog=idle==512;
            for _ in 0..16 {
                let dead = client.execute("DELETE FROM floria_notify_jobs WHERE id IN (
                    SELECT j.id FROM floria_notify_jobs j WHERE j.gateway=$1 AND j.terminal='dead'
                    AND (j.due,j.id) <= (SELECT due,id FROM floria_notify_jobs WHERE gateway=$1 AND terminal='dead'
                        ORDER BY due DESC,id DESC OFFSET $2 LIMIT 1)
                    ORDER BY j.due,j.id LIMIT 256 FOR UPDATE SKIP LOCKED)", &[&self.gateway,&capacity]).await?;
                let corrupt=client.execute("DELETE FROM floria_notify_jobs WHERE id IN (
                    SELECT id FROM floria_notify_jobs WHERE gateway=$1 AND terminal='corrupt'
                    AND due < now()-$2::float8*interval '1 second'
                    ORDER BY due,id LIMIT 256 FOR UPDATE SKIP LOCKED)",&[&self.gateway,&seconds]).await?;
                let receipts = client.execute("DELETE FROM floria_notify_receipts WHERE gateway=$1 AND request_key IN
                    (SELECT r.request_key FROM floria_notify_receipts r WHERE r.gateway=$1 AND created_at < now()-$2::float8*interval '1 second'
                     AND NOT EXISTS (SELECT 1 FROM floria_notify_jobs j WHERE j.gateway=r.gateway AND j.request_key=r.request_key)
                     ORDER BY created_at,request_key LIMIT 256 FOR UPDATE SKIP LOCKED)", &[&self.gateway, &seconds]).await?;
                let full=dead==256 || corrupt==256 || receipts==256;
                backlog=idle==512 || full;
                if !full || started.elapsed()>=Duration::from_millis(250) {
                    break;
                }
            }
            let row = client.query_one(
                "SELECT pending_jobs,pending_bytes FROM floria_notify_usage WHERE gateway=$1",
                &[&self.gateway],
            ).await?;
            let stats=client.query_one("SELECT count(*), coalesce(sum(octet_length(payload)),0)::bigint,
                coalesce(extract(epoch FROM now()-min(due)),0)::bigint FROM floria_notify_jobs
                WHERE gateway=$1 AND terminal='corrupt'", &[&self.gateway]).await?;
            crate::metrics::quarantine_usage(stats.get(0),stats.get(1),stats.get(2));
            Ok(Maintenance{usage:(row.get(0), row.get(1)),backlog})
        }).await
    }

    pub(super) async fn claim(&self) -> Result<ClaimOutcome> {
        self.pool.acquire().await?.with_client(async |client| {
            // Start before the round trip so transit time only shortens our local budget.
            let deadline=tokio::time::Instant::now()+CLAIM_LEASE;
            let Some(row)=client.query_opt("UPDATE floria_notify_jobs SET lease=lease+1, due=clock_timestamp()+$2::float8*interval '1 second'
                WHERE id=(SELECT id FROM floria_notify_jobs WHERE gateway=$1 AND terminal IS NULL AND due<=now()
                    ORDER BY due,id FOR UPDATE SKIP LOCKED LIMIT 1)
                RETURNING id,lease,payload",&[&self.gateway,&CLAIM_LEASE.as_secs_f64()]).await? else {return Ok(ClaimOutcome::Empty)};
            let id:i64=row.get(0);
            let lease:i64=row.get(1);
            match self.decode(row.get(2)) {
                Ok(job)=>Ok(ClaimOutcome::Claimed(Claim{id,lease,job,permit:None,deadline})),
                Err(_) => {
                    if self.quarantine(client,id,lease).await? {
                        tracing::error!(id,"quarantined unreadable notify job");
                        Ok(ClaimOutcome::Quarantined)
                    } else {
                        tracing::warn!(id,"expired quarantine claim");
                        Ok(ClaimOutcome::LeaseLost)
                    }
                }
            }
        }).await
    }

    pub(super) async fn quarantine(
        &self,
        client: &tokio_postgres::Client,
        id: i64,
        lease: i64,
    ) -> Result<bool> {
        let changed = client
            .execute(
                "UPDATE floria_notify_jobs SET terminal='corrupt',due=clock_timestamp()
            WHERE gateway=$1 AND id=$2 AND lease=$3 AND terminal IS NULL AND due>clock_timestamp()",
                &[&self.gateway, &id, &lease],
            )
            .await?;
        Ok(changed == 1)
    }

    pub(super) async fn quarantined(&self, limit: i64) -> Result<Vec<serde_json::Value>> {
        self.pool.acquire().await?.with_client(async |client|{
            let rows=client.query("SELECT id,octet_length(payload),extract(epoch FROM due)::bigint
                FROM floria_notify_jobs WHERE gateway=$1 AND terminal='corrupt' ORDER BY due DESC,id DESC LIMIT $2",
                &[&self.gateway,&limit]).await?;
            Ok(rows.iter().map(|row|serde_json::json!({"id":row.get::<_,i64>(0),
                "payload_bytes":row.get::<_,i32>(1),"quarantined_at_unix":row.get::<_,i64>(2)})).collect())
        }).await
    }

    // Serialize admissions per route only. Permits expire with the owning job,
    // so a crash cannot wedge the provider or consume the next attempt.
    pub(super) async fn reserve(
        &self,
        route: &[u8],
        id: i64,
        lease: i64,
    ) -> Result<Option<Duration>> {
        self.pool.acquire().await?.with_client(async |client| {
            let tx=client.transaction().await?;
            let row=tx.query_one("INSERT INTO floria_provider_budget (gateway,route) VALUES ($1,$2)
                ON CONFLICT (gateway,route) DO UPDATE SET touched=clock_timestamp()
                RETURNING failures, EXTRACT(EPOCH FROM (GREATEST(blocked_until,now())-now()))::float8",
                &[&self.gateway,&route]).await?;
            let failures:i32=row.get(0);
            let delay:f64=row.get(1);
            if delay>0.0 {return Ok(Some(Duration::from_secs_f64(delay)))}
            tx.execute("DELETE FROM floria_provider_permits WHERE gateway=$1 AND route=$2 AND expires<=clock_timestamp()",
                &[&self.gateway,&route]).await?;
            let active:i64=tx.query_one("SELECT count(*) FROM floria_provider_permits WHERE gateway=$1 AND route=$2",
                &[&self.gateway,&route]).await?.get(0);
            // Only one half-open probe. Keep other providers schedulable under load.
            if active>=2 || (failures>=5 && active>0) {return Ok(Some(Duration::from_secs(1)))}
            let admitted=tx.execute("INSERT INTO floria_provider_permits (gateway,route,job,lease,expires)
                SELECT gateway,$2,id,lease,due FROM floria_notify_jobs WHERE gateway=$1 AND id=$3 AND lease=$4
                AND terminal IS NULL AND due > clock_timestamp()+interval '65 seconds'",
                &[&self.gateway,&route,&id,&lease]).await?;
            anyhow::ensure!(admitted==1,"insufficient provider lease");
            tx.commit().await?;
            Ok(None)
        }).await
    }

    fn decode(&self, raw: &str) -> Result<RetryEnvelope> {
        Ok(serde_json::from_slice(&self.cipher.open(raw)?)?)
    }

    pub(super) async fn save_claim(&self, claim: &Claim, action: Option<Action>) -> Result<bool> {
        self.pool.acquire().await?.with_client(async |client|{
            let tx=client.transaction().await?;
            let params:&[&(dyn tokio_postgres::types::ToSql+Sync)]=&[&claim.id,&claim.lease,&self.gateway];
            let changed=match action {
                Some(Action::Delivered)=>tx.execute("DELETE FROM floria_notify_jobs WHERE id=$1 AND lease=$2 AND gateway=$3
                    AND terminal IS NULL AND due>clock_timestamp()",params).await?,
                _=>{
                    let terminal=matches!(action,Some(Action::Dead)).then_some("dead");
                    // None checkpoints the attempt while retaining the current lease.
                    let delay = match action {
                        None => None,
                        Some(Action::Wait(d)) => Some(d.as_secs_f64()),
                        Some(_) => Some(0.0),
                    };
                    let payload=self.cipher.encrypt(&serde_json::to_vec(&claim.job)?)?;
                    tx.execute("UPDATE floria_notify_jobs SET payload=$4,terminal=$5,due=COALESCE(clock_timestamp()+$6::float8*interval '1 second',due)
                        WHERE id=$1 AND lease=$2 AND gateway=$3 AND terminal IS NULL AND due>clock_timestamp()",
                        &[&claim.id,&claim.lease,&self.gateway,&payload,&terminal,&delay]).await?
                }
            };
            if changed!=1 {return Ok(false)}
            if action.is_some() && let Some(permit)=&claim.permit {
                let delay=permit.floor.as_secs_f64();
                // Do not let a late success cancel a cooldown started by a sibling.
                let updated=tx.execute("UPDATE floria_provider_budget SET touched=clock_timestamp(),
                    failures=CASE WHEN $3 THEN LEAST(5,failures+1) WHEN blocked_until>now() THEN failures ELSE 0 END,
                    blocked_until=CASE WHEN $3 THEN GREATEST(blocked_until,clock_timestamp()+
                      GREATEST($4::float8,CASE WHEN failures>=4 THEN 30 ELSE 0 END)*interval '1 second')
                      ELSE blocked_until END WHERE gateway=$1 AND route=$2",
                    &[&self.gateway,&permit.route,&permit.failure,&delay]).await?;
                let released=tx.execute("DELETE FROM floria_provider_permits WHERE gateway=$1 AND route=$2 AND job=$3 AND lease=$4",
                    &[&self.gateway,&permit.route,&claim.id,&claim.lease]).await?;
                anyhow::ensure!(updated==1 && released==1,"provider lease lost");
            }
            tx.commit().await?;
            Ok(true)
        }).await
    }

    pub(super) async fn dead(&self, limit: i64) -> Result<Vec<RetryEnvelope>> {
        self.pool.acquire().await?.with_client(async |client|{
            client.query("SELECT payload FROM floria_notify_jobs WHERE gateway=$1 AND terminal='dead' ORDER BY due DESC,id DESC LIMIT $2",
                &[&self.gateway,&limit]).await?.iter().map(|row|self.decode(row.get(0))).collect()
        }).await
    }
}

#[cfg(test)]
impl Store {
    pub(super) async fn prune_expired_for_test(&self) -> Result<(i64, i64)> {
        loop {
            let batch = self.maintain_with_retention(1024, Duration::ZERO).await?;
            if !batch.backlog {
                return Ok(batch.usage);
            }
        }
    }

    pub(super) async fn expire_for_test(&self, corrupt: bool) -> Result<()> {
        self.pool.acquire().await?.with_client(async |c|{
            c.execute("UPDATE floria_notify_jobs SET due=now()-interval '1 second',payload=CASE WHEN $2 THEN 'broken' ELSE payload END WHERE gateway=$1 AND terminal IS NULL",&[&self.gateway,&corrupt]).await?;
            Ok(())
        }).await
    }
    pub(super) async fn stale_quarantine(&self, id: i64, lease: i64) -> Result<bool> {
        self.pool
            .acquire()
            .await?
            .with_client(async |client| self.quarantine(client, id, lease).await)
            .await
    }
}

#[cfg(test)]
#[tokio::test]
async fn full_pruning_batches_continue_without_waiting_on_locked_rows() -> Result<()> {
    let url = std::env::var("FLORIA_REGISTRATION_TEST_DATABASE_URL")?;
    // Other tests provision triggers on startup. Keep the deliberately held
    // row lock independent of those table-level DDL locks.
    let (client, connection) = tokio_postgres::connect(&url, tokio_postgres::NoTls).await?;
    tokio::spawn(connection);
    let schema = format!("prune_{}", uuid::Uuid::new_v4().simple());
    let mut scoped = reqwest::Url::parse(&url)?;
    scoped
        .query_pairs_mut()
        .append_pair("options", &format!("-csearch_path={schema}"));
    client
        .batch_execute(&format!("CREATE SCHEMA {schema}"))
        .await?;
    let result = exercise_pruning(scoped.as_str()).await;
    client
        .batch_execute(&format!("DROP SCHEMA {schema} CASCADE"))
        .await?;
    result
}

#[cfg(test)]
async fn exercise_pruning(url: &str) -> Result<()> {
    let gateway = uuid::Uuid::new_v4().to_string();
    let open = || Store::new(url, gateway.clone(), RetryQueueCipher::new(b"prune"));
    let first = open().await?;
    let second = open().await?;
    first.pool.acquire().await?.with_client(async |client|{
        client.execute("INSERT INTO floria_notify_receipts(gateway,request_key,key_hash,fingerprint,response,created_at)
            SELECT $1, n::text,'hash','fp','{}',now()-interval '25 hours' FROM generate_series(1,5000) AS n",&[&gateway]).await?;
        client.execute("INSERT INTO floria_notify_jobs(gateway,request_key,push_registration_handle,payload,reserved_bytes,terminal)
            SELECT $1,n::text,'target','unreadable',10,'dead' FROM generate_series(1,2) AS n",&[&gateway]).await?;
        let tx=client.transaction().await?;
        tx.query_one("SELECT id FROM floria_notify_jobs WHERE gateway=$1 AND request_key='1' FOR UPDATE",&[&gateway]).await?;
        let batch=tokio::time::timeout(Duration::from_secs(5),second.maintain(0)).await??;
        assert!(batch.backlog);
        let count:i64=tx.query_one("SELECT count(*) FROM floria_notify_jobs WHERE gateway=$1",&[&gateway]).await?.get(0);
        assert_eq!(count,1);
        tx.rollback().await?;
        Ok(())
    }).await?;
    let (a, b) = tokio::join!(first.maintain(0), second.maintain(0));
    a?;
    b?;
    while first.maintain(0).await?.backlog {}
    first
        .pool
        .acquire()
        .await?
        .with_client(async |client| {
            let count: i64 = client
                .query_one(
                    "SELECT count(*) FROM floria_notify_receipts WHERE gateway=$1",
                    &[&gateway],
                )
                .await?
                .get(0);
            assert_eq!(count, 0);
            Ok(())
        })
        .await
}
