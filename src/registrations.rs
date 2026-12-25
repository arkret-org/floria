//! Read-only access to authenticated Station registrations in a shared deployment.
use std::collections::BTreeMap;

use anyhow::{Context, Result, bail};
use arkret_push::{PushRegistrationId, PushRegistrationRecord};
use arkret_wire::{DidCoreId, PushTargetId};
use serde::Deserialize;

use crate::postgres_support::PostgresPool;

/// Minimal provider-facing route, also used for shared-deployment lookups.
#[derive(Clone, Debug, serde::Deserialize)]
pub struct GatewayRegistration {
    pub push_registration_handle: PushRegistrationId,
    pub push_target_id: PushTargetId,
    pub push_key: arkret_push::PushKey,
    pub app_id: Option<String>,
    pub visible_notification_opt_in: bool,
}

#[cfg_attr(test, derive(PartialEq))]
#[derive(Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RegistrationSourceConfig {
    pub postgres_url: String,
}

impl std::fmt::Debug for RegistrationSourceConfig {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("RegistrationSourceConfig")
            .finish_non_exhaustive()
    }
}

#[derive(Clone, Default)]
pub struct RegistrationDirectory {
    sources: BTreeMap<DidCoreId, PostgresPool>,
}

impl RegistrationDirectory {
    pub fn new(config: &BTreeMap<DidCoreId, RegistrationSourceConfig>) -> Result<Self> {
        let sources = config
            .iter()
            .map(|(source, config)| {
                Ok((
                    source.clone(),
                    PostgresPool::new(
                        &config.postgres_url,
                        format!("push registrations for {source}"),
                    )?,
                ))
            })
            .collect::<Result<_>>()?;
        Ok(Self { sources })
    }

    pub async fn resolve(
        &self,
        source: &DidCoreId,
        target: &PushTargetId,
        installation: &PushRegistrationId,
        gateway: &str,
    ) -> Result<Option<GatewayRegistration>> {
        Ok(self
            .resolve_many(source, target, std::slice::from_ref(installation), gateway)
            .await?
            .pop()
            .flatten())
    }

    pub(crate) async fn resolve_many(
        &self,
        source: &DidCoreId,
        target: &PushTargetId,
        installations: &[PushRegistrationId],
        gateway: &str,
    ) -> Result<Vec<Option<GatewayRegistration>>> {
        let ids: Vec<&str> = installations.iter().map(|id| id.as_str()).collect();
        let Some(pool) = self.sources.get(source).cloned() else {
            return Ok(vec![None; installations.len()]);
        };
        let source = source.clone();
        let target = target.clone();
        let gateway = gateway.to_owned();
        pool.acquire().await?.with_client(async |client| {
            // The configured database is inside the Station's trusted deployment
            // boundary. This query never creates or repairs registrations.
            let transaction = client.build_transaction().read_only(true).start().await?;
            let rows = transaction.query("SELECT payload::text,id FROM public.push_devices WHERE payload->'account_id'->>'station_id' = $1 AND id = ANY($2::text[]) AND push_gateway = $3", &[&source.as_str(), &ids, &gateway]).await?;
            let at = arkret_canonical::Timestamp::now();
            let mut selected = std::collections::BTreeMap::new();
            for row in rows {
                let registration: PushRegistrationRecord = serde_json::from_str(row.get::<_, &str>(0)).context("invalid durable push registration")?;
                let column_id = row.get::<_, &str>(1);
                registration.account_id.validate().context("invalid registration AccountId")?;
                if registration.account_id.station_id != source || registration.push_registration_handle.as_str() != column_id || registration.push_gateway != gateway {
                    bail!("registration identity columns disagree with authenticated payload");
                }
                if !registration.accepts_target(&target, at) { continue; }
                let installation = PushRegistrationId::new(column_id).map_err(anyhow::Error::msg)?;
                let route = GatewayRegistration {
                    push_registration_handle: installation.clone(),
                    push_target_id: target.clone(),
                    push_key: registration.push_key,
                    app_id: registration.app_id,
                    visible_notification_opt_in: registration.visible_notification_opt_in,
                };
                if selected.insert(installation, route).is_some() { bail!("ambiguous registration for push target and installation"); }
            }
            transaction.commit().await?;
            Ok(installations.iter().map(|id| selected.get(id).cloned()).collect())
        }).await
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn postgres_registration_identity_rotation_and_removal() {
        let url = std::env::var("FLORIA_REGISTRATION_TEST_DATABASE_URL").expect(
            "set FLORIA_REGISTRATION_TEST_DATABASE_URL to an isolated Coland-initialized database",
        );
        let source = DidCoreId::new(format!(
            "ak:did_core:web:station-{}.example",
            uuid::Uuid::new_v4().simple()
        ))
        .unwrap();
        let other_source = DidCoreId::new("ak:did_core:web:other-station.example").unwrap();
        let configs = BTreeMap::from([
            (
                source.clone(),
                RegistrationSourceConfig {
                    postgres_url: url.clone(),
                },
            ),
            (
                other_source.clone(),
                RegistrationSourceConfig {
                    postgres_url: url.clone(),
                },
            ),
        ]);
        let directory = RegistrationDirectory::new(&configs).unwrap();
        let pool = PostgresPool::new(&url, "registration regression").unwrap();
        let mut record: PushRegistrationRecord = serde_json::from_value(serde_json::json!({
            "push_registration_handle":format!("registration_{}", uuid::Uuid::new_v4().simple()),
            "account_id":{"station_id":source, "principal_id":"ak:did_core:web:alice.example"},
            "device_id":"ak:device:0196419b-0000-7000-8000-000000000001",
            "push_gateway":"https://push.example/", "push_key":"old-token", "platform":null,
            "app_id":"app", "visible_notification_opt_in":false, "push_route":"app",
            "push_target_id":"ak:pseudonym:push:kosc9iQ4gVct1OB-b6X364WIFIsJFVbVzn7BMBs1sm8",
            "salt_epoch_id":"epoch", "expires_at":null, "retained_push_targets":[]
        }))
        .unwrap();
        let save = |record: &PushRegistrationRecord| {
            let payload = serde_json::to_string(record).unwrap();
            let authorization = serde_json::to_string(&serde_json::json!({
                "principal_id": record.account_id.principal_id.as_str(),
                "station_id": record.account_id.station_id.as_str(),
                "device_id": record.device_id.as_str(),
                "authorization_ref": {
                    "event_id": "ak:event:ATExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTEx",
                    "commit_id": "ak:stream_commit:ATIyMjIyMjIyMjIyMjIyMjIyMjIyMjIyMjIyMjIyMjIy",
                    "stream_ref": {
                        "kind": "realm",
                        "realm_id": "ak:realm:ATMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMz"
                    },
                    "stream_position": 0
                }
            }))
            .unwrap();
            test_support::database(async || {
                pool.acquire().await.unwrap().with_client(async |client| {
                    client.execute(
                        "INSERT INTO public.push_devices(id,actor_id,device_id,push_gateway,push_key,app_id,payload,device_authorization) \
                         VALUES($1,$2,$3,$4,$5,$6,$7::text::jsonb,$8::text::jsonb) \
                         ON CONFLICT(id) DO UPDATE SET push_key=EXCLUDED.push_key,payload=EXCLUDED.payload",
                        &[
                            &record.push_registration_handle.as_str(),
                            &record.account_id.principal_id.as_str(),
                            &record.device_id.as_str(),
                            &record.push_gateway,
                            &record.push_key.as_str(),
                            &record.app_id,
                            &payload,
                            &authorization,
                        ],
                    ).await?;
                    Ok(())
                }).await.unwrap()
            });
        };
        save(&record);
        let resolved = directory
            .resolve(
                &source,
                &record.push_target_id,
                &PushRegistrationId::new(record.push_registration_handle.as_str()).unwrap(),
                &record.push_gateway,
            )
            .await
            .unwrap()
            .unwrap();
        assert_eq!(resolved.push_key.as_str(), "old-token");
        assert!(!resolved.visible_notification_opt_in);
        assert!(
            directory
                .resolve(
                    &other_source,
                    &record.push_target_id,
                    &PushRegistrationId::new(record.push_registration_handle.as_str()).unwrap(),
                    &record.push_gateway
                )
                .await
                .unwrap()
                .is_none()
        );
        let other_device =
            PushRegistrationId::new("registration_0196419b000070008000000000000002").unwrap();
        assert!(
            directory
                .resolve(
                    &source,
                    &record.push_target_id,
                    &other_device,
                    &record.push_gateway
                )
                .await
                .unwrap()
                .is_none()
        );
        assert!(
            directory
                .resolve(
                    &source,
                    &record.push_target_id,
                    &PushRegistrationId::new(record.push_registration_handle.as_str()).unwrap(),
                    "https://other-gateway.example/"
                )
                .await
                .unwrap()
                .is_none()
        );
        // A zero-length key violates the registered wire bound. Notify
        // carries no replacement token and cannot repair this registration.
        test_support::database(async || {
            pool.acquire().await.unwrap().with_client(async |client| {
                client.execute(
                    "UPDATE public.push_devices SET payload=jsonb_set(payload,'{push_key}','\"\"'::jsonb) WHERE id=$1",
                    &[&record.push_registration_handle.as_str()],
                ).await?;
                Ok(())
            }).await.unwrap()
        });
        assert!(
            directory
                .resolve(
                    &source,
                    &record.push_target_id,
                    &PushRegistrationId::new(record.push_registration_handle.as_str()).unwrap(),
                    &record.push_gateway
                )
                .await
                .is_err()
        );
        save(&record);
        record.push_key = arkret_push::PushKey::new("rotated-token").unwrap();
        record.visible_notification_opt_in = true;
        save(&record);
        let rotated = directory
            .resolve(
                &source,
                &record.push_target_id,
                &PushRegistrationId::new(record.push_registration_handle.as_str()).unwrap(),
                &record.push_gateway,
            )
            .await
            .unwrap()
            .unwrap();
        assert_eq!(rotated.push_key.as_str(), "rotated-token");
        assert!(rotated.visible_notification_opt_in);
        record.expires_at =
            Some(arkret_canonical::Timestamp::now() - jiff::SignedDuration::from_secs(1));
        save(&record);
        assert!(
            directory
                .resolve(
                    &source,
                    &record.push_target_id,
                    &PushRegistrationId::new(record.push_registration_handle.as_str()).unwrap(),
                    &record.push_gateway
                )
                .await
                .unwrap()
                .is_none()
        );
        test_support::database(async || {
            pool.acquire()
                .await
                .unwrap()
                .with_client(async |client| {
                    client
                        .execute(
                            "DELETE FROM public.push_devices WHERE id=$1",
                            &[&record.push_registration_handle.as_str()],
                        )
                        .await?;
                    Ok(())
                })
                .await
                .unwrap()
        });
        assert!(
            directory
                .resolve(
                    &source,
                    &record.push_target_id,
                    &PushRegistrationId::new(record.push_registration_handle.as_str()).unwrap(),
                    &record.push_gateway
                )
                .await
                .unwrap()
                .is_none()
        );
    }
}

#[cfg(test)]
pub(crate) mod test_support {
    use super::*;
    /// Bridge synchronous fixture builders to the asynchronous storage contract.
    pub(crate) fn database<T: Send>(work: impl AsyncFnOnce() -> T + Send) -> T {
        std::thread::scope(|scope| {
            scope
                .spawn(move || {
                    tokio::runtime::Builder::new_current_thread()
                        .enable_all()
                        .build()
                        .unwrap()
                        .block_on(work())
                })
                .join()
                .expect("database fixture panicked")
        })
    }

    pub(crate) const SOURCE: &str = "ak:did_core:web:sync.example.com";
    pub(crate) const GATEWAY: &str = "http://127.0.0.1:5000/";
    fn database_url() -> String {
        std::env::var("FLORIA_REGISTRATION_TEST_DATABASE_URL").expect("set FLORIA_REGISTRATION_TEST_DATABASE_URL to a Coland-initialized isolated test database")
    }
    pub(crate) fn directory() -> RegistrationDirectory {
        RegistrationDirectory::new(&BTreeMap::from([(
            DidCoreId::new(SOURCE).unwrap(),
            RegistrationSourceConfig {
                postgres_url: database_url(),
            },
        )]))
        .unwrap()
    }
    pub(crate) fn device(app_id: &str, push_key: &str, device_id: &str) -> serde_json::Value {
        device_at_gateway(app_id, push_key, device_id, GATEWAY)
    }
    pub(crate) fn device_at_gateway(
        app_id: &str,
        push_key: &str,
        device_id: &str,
        gateway: &str,
    ) -> serde_json::Value {
        let record: PushRegistrationRecord = serde_json::from_value(serde_json::json!({
            "push_registration_handle":format!("registration_{}", device_id.rsplit(':').next().unwrap()),
            "account_id":{"principal_id":"ak:did_core:web:fixture.example", "station_id":SOURCE},
            "device_id":device_id, "push_gateway":gateway, "push_key":push_key, "platform":null,
            "app_id":app_id, "visible_notification_opt_in":true, "push_route":app_id,
            "push_target_id":"ak:pseudonym:push:kosc9iQ4gVct1OB-b6X364WIFIsJFVbVzn7BMBs1sm8",
            "salt_epoch_id":"epoch", "expires_at":null, "retained_push_targets":[]
        }))
        .unwrap();
        let authorization = serde_json::to_string(&serde_json::json!({
            "principal_id": record.account_id.principal_id.as_str(),
            "station_id": record.account_id.station_id.as_str(),
            "device_id": record.device_id.as_str(),
            "authorization_ref": {
                "event_id": "ak:event:ATExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTEx",
                "commit_id": "ak:stream_commit:ATIyMjIyMjIyMjIyMjIyMjIyMjIyMjIyMjIyMjIyMjIy",
                "stream_ref": {
                    "kind": "realm",
                    "realm_id": "ak:realm:ATMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMz"
                },
                "stream_position": 0
            }
        }))
        .unwrap();
        let payload = serde_json::to_string(&record).unwrap();
        database(async || {
            PostgresPool::new(&database_url(), "push fixture registration").unwrap()
                .acquire().await.unwrap().with_client(async |client| {
                    client.execute(
                        "INSERT INTO public.push_devices(id,actor_id,device_id,push_gateway,push_key,app_id,payload,device_authorization) \
                         VALUES($1,$2,$3,$4,$5,$6,$7::text::jsonb,$8::text::jsonb) \
                         ON CONFLICT(id) DO UPDATE SET actor_id=EXCLUDED.actor_id,device_id=EXCLUDED.device_id,push_gateway=EXCLUDED.push_gateway,push_key=EXCLUDED.push_key,app_id=EXCLUDED.app_id,payload=EXCLUDED.payload",
                        &[
                            &record.push_registration_handle.as_str(),
                            &record.account_id.principal_id.as_str(),
                            &record.device_id.as_str(),
                            &record.push_gateway,
                            &record.push_key.as_str(),
                            &record.app_id,
                            &payload,
                            &authorization,
                        ],
                    ).await?;
                    Ok(())
                }).await.unwrap()
        });
        serde_json::json!({"push_registration_handle":record.push_registration_handle})
    }
}
