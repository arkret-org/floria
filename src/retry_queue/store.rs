use super::*;

#[derive(Clone)]
pub(crate) struct Submission {
    pub key: String,
    pub key_hash: String,
    pub fingerprint: String,
}

#[derive(Debug)]
pub(crate) enum Decision {
    New,
    Replay(PushNotifyHttpResponse),
    Conflict,
}

pub(super) struct Store {
    pool: PostgresPool,
    gateway: String,
    cipher: RetryQueueCipher,
}

impl Store {
    pub(super) fn new(url: &str, gateway: String, cipher: RetryQueueCipher) -> Result<Self> {
        let pool = PostgresPool::new(url, "notify takeover")?;
        pool.with_client(async |client| {
            let tx = client.transaction().await?;
            tx.batch_execute("SELECT pg_advisory_xact_lock(hashtext('floria_notify_schema'))")
                .await?;
            tx.batch_execute(include_str!("schema.sql")).await?;
            tx.commit().await?;
            Ok(())
        })?;
        Ok(Self {
            pool,
            gateway,
            cipher,
        })
    }

    pub(super) fn ready(&self) -> Result<()> {
        self.pool.with_client(async |client| {
            client
                .batch_execute("SELECT 1 FROM floria_notify_receipts, floria_notify_jobs LIMIT 0")
                .await?;
            Ok(())
        })
    }

    // The unique insert serializes competing gateways. A losing transaction
    // reads the winner's committed receipt, even if the first HTTP reply was lost.
    pub(super) fn decide(
        &self,
        submission: &Submission,
        plan: Option<(&PushNotifyHttpResponse, &[RetryEnvelope])>,
    ) -> Result<Decision> {
        self.pool.with_client(async |client| {
            let tx=client.transaction().await?;
            let key=&submission.key;
            if let Some((response,jobs))=plan {
                tx.batch_execute("SET LOCAL synchronous_commit = on").await?;
                let inserted=tx.execute("INSERT INTO floria_notify_receipts(gateway, request_key, key_hash, fingerprint, response)
                    VALUES ($1,$2,$3,$4,$5) ON CONFLICT DO NOTHING",
                    &[&self.gateway,key,&submission.key_hash,&submission.fingerprint,&serde_json::to_string(response)?]).await?;
                if inserted==1 {
                    for job in jobs {
                        let device=job.notification.devices[0].device_id.as_str();
                        let payload=self.cipher.encrypt(&serde_json::to_vec(job)?)?;
                        tx.execute("INSERT INTO floria_notify_jobs(gateway, request_key, device_id, payload,due)
                            VALUES ($1,$2,$3,$4,CASE WHEN $5::bigint>0 THEN to_timestamp(ceil(extract(epoch FROM clock_timestamp())/$5)*$5) ELSE clock_timestamp() END)", &[&self.gateway,key,&device,&payload,&(job.bucket_seconds as i64)]).await?;
                    }
                    tx.commit().await?;
                    return Ok(Decision::New)
                }
            }
            let result=tx.query_opt("SELECT fingerprint,response FROM floria_notify_receipts WHERE gateway=$1 AND request_key=$2",
                &[&self.gateway,key]).await?;
            match result {
                Some(row) if row.get::<_,&str>(0)==submission.fingerprint => Ok(Decision::Replay(serde_json::from_str(row.get(1))?)),
                Some(_)=>Ok(Decision::Conflict),
                None if plan.is_none()=>Ok(Decision::New),
                None=>anyhow::bail!("concurrent receipt expired during replay"),
            }
        })
    }

    pub(super) fn status(&self, key_hash: &str) -> Result<Option<PushNotifyHttpResponse>> {
        self.pool.with_client(async |client| {
            let rows=client.query("SELECT response FROM floria_notify_receipts WHERE gateway=$1 AND key_hash=$2 LIMIT 2",
                &[&self.gateway,&key_hash]).await?;
            // An unscoped operator key can be ambiguous across tenants.
            match rows.as_slice() {
                [row]=>Ok(Some(serde_json::from_str(row.get(0))?)),
                _=>Ok(None)
            }
        })
    }

    pub(super) fn maintain(&self, capacity: i64) -> Result<i64> {
        self.pool.with_client(async |client|{
            client.execute("DELETE FROM floria_notify_jobs WHERE id IN (SELECT id FROM floria_notify_jobs
                WHERE gateway=$1 AND terminal='dead' ORDER BY due DESC,id DESC OFFSET $2 LIMIT 256)",&[&self.gateway,&capacity]).await?;
            client.execute("DELETE FROM floria_notify_receipts WHERE gateway=$1 AND request_key IN
                (SELECT r.request_key FROM floria_notify_receipts r WHERE r.gateway=$1 AND created_at < now()-interval '24 hours'
                 AND NOT EXISTS (SELECT 1 FROM floria_notify_jobs j WHERE j.gateway=r.gateway AND j.request_key=r.request_key)
                 ORDER BY created_at LIMIT 256)",&[&self.gateway]).await?;
            Ok(client.query_one("SELECT count(*) FROM floria_notify_jobs WHERE gateway=$1 AND terminal IS NULL",&[&self.gateway]).await?.get(0))
        })
    }

    pub(super) fn claim(&self) -> Result<Option<Claim>> {
        self.pool.with_client(async |client| {
            let Some(row)=client.query_opt("UPDATE floria_notify_jobs SET lease=lease+1, due=clock_timestamp()+interval '2 minutes'
                WHERE id=(SELECT id FROM floria_notify_jobs WHERE gateway=$1 AND terminal IS NULL AND due<=now()
                    ORDER BY due,id FOR UPDATE SKIP LOCKED LIMIT 1)
                RETURNING id,lease,payload",&[&self.gateway]).await? else {return Ok(None)};
            let id:i64=row.get(0);
            let lease:i64=row.get(1);
            match self.decode(row.get(2)) {
                Ok(job)=>Ok(Some(Claim{id,lease,job})),
                Err(_) => {
                    client.execute("UPDATE floria_notify_jobs SET terminal='corrupt' WHERE id=$1 AND lease=$2 AND due>clock_timestamp()",
                        &[&id,&lease]).await?;
                    tracing::error!(id,"quarantined unreadable notify job");
                    Ok(None)
                }
            }
        })
    }

    fn decode(&self, raw: &str) -> Result<RetryEnvelope> {
        Ok(serde_json::from_slice(&self.cipher.open(raw)?)?)
    }

    pub(super) fn settle(&self, claim: &Claim, action: Action) -> Result<bool> {
        self.pool.with_client(async |client|{
            let params:&[&(dyn tokio_postgres::types::ToSql+Sync)]=&[&claim.id,&claim.lease,&self.gateway];
            let changed=match action {
                Action::Delivered=>client.execute("DELETE FROM floria_notify_jobs WHERE id=$1 AND lease=$2 AND gateway=$3
                    AND terminal IS NULL AND due>clock_timestamp()",params).await?,
                _=>{
                    let terminal=matches!(action,Action::Dead).then_some("dead");
                    let delay=match action {Action::Wait(d)=>d.as_secs_f64(), _=>0.0};
                    let payload=self.cipher.encrypt(&serde_json::to_vec(&claim.job)?)?;
                    client.execute("UPDATE floria_notify_jobs SET payload=$4,terminal=$5,due=clock_timestamp()+$6::float8*interval '1 second'
                        WHERE id=$1 AND lease=$2 AND gateway=$3 AND terminal IS NULL AND due>clock_timestamp()",
                        &[&claim.id,&claim.lease,&self.gateway,&payload,&terminal,&delay]).await?
                }
            };
            Ok(changed==1)
        })
    }

    pub(super) fn dead(&self, limit: i64) -> Result<Vec<RetryEnvelope>> {
        self.pool.with_client(async |client|{
            client.query("SELECT payload FROM floria_notify_jobs WHERE gateway=$1 AND terminal='dead' ORDER BY due DESC,id DESC LIMIT $2",
                &[&self.gateway,&limit]).await?.iter().map(|row|self.decode(row.get(0))).collect()
        })
    }
}

#[cfg(test)]
impl Store {
    pub(super) fn expire_for_test(&self, corrupt: bool) -> Result<()> {
        self.pool.with_client(async |c|{
            c.execute("UPDATE floria_notify_jobs SET due=now()-interval '1 second',payload=CASE WHEN $2 THEN 'broken' ELSE payload END WHERE gateway=$1 AND terminal IS NULL",&[&self.gateway,&corrupt]).await?;
            Ok(())
        })
    }
    pub(super) fn check_quarantine_and_cleanup(&self) -> Result<()> {
        self.pool.with_client(async |c|{
            let count:i64=c.query_one("SELECT count(*) FROM floria_notify_jobs WHERE gateway=$1 AND terminal='corrupt'",&[&self.gateway]).await?.get(0);
            assert_eq!(count,2);
            c.execute("DELETE FROM floria_notify_receipts WHERE gateway=$1",&[&self.gateway]).await?;
            Ok(())
        })
    }
}
