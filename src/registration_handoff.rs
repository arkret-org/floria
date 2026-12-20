//! Durable Station-to-public-Gateway push registration handoff.

use std::fmt::Write as _;
use std::sync::Arc;

use anyhow::{Context, Result, bail};
use arkret_push::{
    PushRegistrationHandoffRequestBody, PushRegistrationHandoffResponseBody,
    PushRegistrationHandoffState, PushRegistrationInstallationReceipt, PushRegistrationRecord,
};
use arkret_wire::{Audience, DidCoreId, DidUrl, Hash, PayloadProof};
use base64::Engine as _;
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{ChaCha20Poly1305, Key, Nonce};
use hkdf::Hkdf;
use rand::RngExt as _;
use serde::{Deserialize, Serialize};
use sha2::Sha256;

use crate::config::RegistrationHandoffConfig;
use crate::postgres_support::{PostgresPool, SqlTableName};

const ROUTE_AAD_PREFIX: &[u8] = b"floria:push-registration-route:v1\0";
const NONCE_LEN: usize = 12;

#[derive(Debug, thiserror::Error)]
pub enum ApplyRegistrationError {
    #[error("registration handoff conflicts with durable state")]
    Conflict,
    #[error("registration handoff storage failed: {0}")]
    Storage(#[from] anyhow::Error),
}

#[derive(Clone)]
pub struct RegistrationHandoffStore {
    pool: PostgresPool,
    table: SqlTableName,
    gateway_id: DidCoreId,
    verification_method: DidUrl,
    signing_key: Arc<ed25519_dalek::SigningKey>,
    encryption_master_key: [u8; 32],
}

impl std::fmt::Debug for RegistrationHandoffStore {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("RegistrationHandoffStore")
            .field("table", &self.table)
            .field("gateway_id", &self.gateway_id)
            .field("verification_method", &self.verification_method)
            .finish_non_exhaustive()
    }
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct EncryptedProviderRoute {
    push_key: arkret_push::PushKey,
    platform: Option<String>,
    app_id: Option<String>,
    visible_notification_opt_in: bool,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        with = "arkret_canonical::serde_helpers::optional_canonical_timestamp"
    )]
    expires_at: Option<arkret_canonical::Timestamp>,
}

struct ExistingRegistration {
    request_digest: String,
    state: String,
    push_target_id: String,
    device_id: String,
    receipt_json: String,
    revocation_receipt_json: Option<String>,
    successor_registration_id: Option<String>,
}

impl RegistrationHandoffStore {
    pub async fn from_config(
        config: &RegistrationHandoffConfig,
        gateway_id: DidCoreId,
    ) -> Result<Option<Self>> {
        if !config.enabled() {
            return Ok(None);
        }
        config.validate(Some(&gateway_id))?;
        let verification_method = DidUrl::new(
            config
                .receipt_verification_method
                .clone()
                .expect("validated handoff verification method"),
        )
        .map_err(anyhow::Error::msg)?;
        let store = Self {
            pool: PostgresPool::new(
                config.postgres_url().expect("enabled handoff URL"),
                "public push registration handoff store",
            )?,
            table: SqlTableName::parse(config.table(), "http.registration_handoff.table")?,
            gateway_id,
            verification_method,
            signing_key: Arc::new(ed25519_dalek::SigningKey::from_bytes(
                &config.receipt_signing_seed()?,
            )),
            encryption_master_key: config.encryption_key()?,
        };
        store.ensure_schema().await?;
        Ok(Some(store))
    }

    #[cfg(test)]
    pub(crate) fn lazy_for_test(gateway_id: DidCoreId) -> Self {
        Self {
            pool: PostgresPool::new(
                "postgres://floria:test@127.0.0.1:1/floria",
                "test registration handoff store",
            )
            .expect("lazy test postgres pool"),
            table: SqlTableName::parse(
                "floria_push_registration_handoffs",
                "http.registration_handoff.table",
            )
            .expect("valid default handoff table"),
            gateway_id,
            verification_method: DidUrl::new("did:web:push.example.com#handoff")
                .expect("valid test handoff verification method"),
            signing_key: Arc::new(ed25519_dalek::SigningKey::from_bytes(&[7_u8; 32])),
            encryption_master_key: [9_u8; 32],
        }
    }

    async fn ensure_schema(&self) -> Result<()> {
        use sha2::Digest as _;
        let index = hex::encode(sha2::Sha256::digest(self.table.as_sql().as_bytes()));
        let statement = format!(
            "CREATE TABLE IF NOT EXISTS {table} (\
                source_station_id TEXT NOT NULL,\
                registration_id TEXT NOT NULL,\
                request_digest TEXT NOT NULL,\
                state TEXT NOT NULL CHECK (state IN ('active', 'revoked')),\
                push_target_id TEXT NOT NULL,\
                device_id TEXT NOT NULL,\
                route_ciphertext TEXT NULL,\
                receipt_json TEXT NOT NULL,\
                revocation_receipt_json TEXT NULL,\
                successor_registration_id TEXT NULL,\
                stored_at TEXT NOT NULL,\
                PRIMARY KEY (source_station_id, registration_id)\
            ); CREATE INDEX IF NOT EXISTS floria_active_{index} ON {table} (source_station_id,push_target_id,device_id,registration_id) WHERE state='active';",
            index = &index[..24],
            table = self.table.as_sql(),
        );
        self.pool
            .acquire()
            .await?
            .with_client(async |client| {
                let transaction = client.transaction().await?;
                // IF NOT EXISTS does not serialize concurrent catalog insertion.
                let schema_lock =
                    format!("floria.registration_handoff.schema:{}", self.table.as_sql());
                transaction
                    .query_one(
                        "SELECT pg_advisory_xact_lock(hashtextextended($1, 0))",
                        &[&schema_lock],
                    )
                    .await?;
                transaction
                    .batch_execute(&statement)
                    .await
                    .context("failed to initialize registration handoff table")?;
                transaction.commit().await?;
                Ok(())
            })
            .await
    }

    pub async fn apply(
        &self,
        source: DidCoreId,
        destination: DidCoreId,
        request: PushRegistrationHandoffRequestBody,
    ) -> Result<PushRegistrationHandoffResponseBody, ApplyRegistrationError> {
        if destination != self.gateway_id {
            return Err(ApplyRegistrationError::Conflict);
        }
        request.validate().map_err(|error| {
            ApplyRegistrationError::Storage(anyhow::anyhow!("invalid handoff request: {error}"))
        })?;
        self.apply_transaction(&source, &request).await
    }

    /// Permanently suppress a provider route that the provider has rejected.
    ///
    /// The Station may subsequently submit the canonical revoked handoff to
    /// obtain its signed receipt.  Until then the retained active receipt is
    /// only historical evidence: the ciphertext is gone and an active replay
    /// cannot restore it.
    pub async fn terminalize_provider_invalidation(
        &self,
        source: &DidCoreId,
        registration: &PushRegistrationRecord,
    ) -> Result<()> {
        self.invalidate_route(
            source,
            registration.registration_id.as_str(),
            &registration.push_target_id,
            &registration.device_id,
        )
        .await
    }

    pub async fn resolve(
        &self,
        source: &DidCoreId,
        target: &arkret_wire::PushTargetId,
        device: &arkret_wire::DeviceId,
        gateway_url: &str,
    ) -> Result<Option<PushRegistrationRecord>> {
        Ok(self
            .resolve_many(source, target, std::slice::from_ref(device), gateway_url)
            .await?
            .pop()
            .flatten())
    }

    pub(crate) async fn resolve_many(
        &self,
        source: &DidCoreId,
        target: &arkret_wire::PushTargetId,
        devices: &[arkret_wire::DeviceId],
        gateway_url: &str,
    ) -> Result<Vec<Option<PushRegistrationRecord>>> {
        let ids: Vec<&str> = devices.iter().map(|id| id.as_str()).collect();

        crate::postgres_support::retry_serializable(|| async {
            self.pool.acquire().await?.with_client(async |client| {
                let mut transaction = client
                    .build_transaction()
                    .isolation_level(tokio_postgres::IsolationLevel::Serializable)
                    .start().await?;
                let rows = transaction.query(
                    &format!(
                        "SELECT registration_id,route_ciphertext,device_id FROM {table} WHERE source_station_id=$1 AND state='active' AND push_target_id=$2 AND device_id=ANY($3::text[]) AND successor_registration_id IS NULL ORDER BY device_id,registration_id FOR UPDATE",
                        table = self.table.as_sql(),
                    ),
                    &[&source.as_str(), &target.as_str(), &ids],
                ).await?;
                let at = arkret_canonical::Timestamp::now();
                let mut selected = std::collections::BTreeMap::new();
                for row in rows {
                    let device = &arkret_wire::DeviceId::new(row.get::<_, String>(2))?;
                    let registration_id: String = row.get(0);
                    let ciphertext: Option<String> = row.get(1);
                    let ciphertext = ciphertext
                        .ok_or_else(|| anyhow::anyhow!("active handoff has no provider route"))?;
                    let route = self.open_route(source, &registration_id, &ciphertext)?;
                    if route.expires_at.is_some_and(|expires_at| at >= expires_at) {
                        tombstone_route(
                            &mut transaction,
                            self.table.as_sql(),
                            source,
                            &registration_id,
                            target,
                            device,
                            at,
                        ).await?;
                        continue;
                    }
                    let registration = PushRegistrationRecord {
                        registration_id: arkret_wire::OpaqueLocalId::new(registration_id)
                            .map_err(anyhow::Error::msg)?,
                        // This transient adapter value exists only because provider
                        // drivers currently consume the shared-deployment record.
                        // It is never persisted and carries no user Account authority.
                        account_id: arkret_wire::AccountId::new(source.clone(), source.clone()),
                        device_id: device.clone(),
                        push_gateway: gateway_url.to_owned(),
                        push_key: route.push_key,
                        platform: route.platform,
                        app_id: route.app_id.clone(),
                        visible_notification_opt_in: route.visible_notification_opt_in,
                        push_route_id: route.app_id.unwrap_or_default(),
                        push_target_id: target.clone(),
                        salt_epoch_id: "public-gateway-handoff-v1".to_owned(),
                        expires_at: route.expires_at,
                        retained_push_targets: Vec::new(),
                    };
                    if selected.insert(registration.device_id.clone(),registration).is_some() {
                        bail!("ambiguous active handoff for push target/device");
                    }
                }
                transaction.commit().await?;
                Ok(devices.iter().map(|id|selected.get(id).cloned()).collect())
            }).await
        }).await
    }

    async fn invalidate_route(
        &self,
        source: &DidCoreId,
        registration_id: &str,
        target: &arkret_wire::PushTargetId,
        device: &arkret_wire::DeviceId,
    ) -> Result<()> {
        crate::postgres_support::retry_serializable(|| async {
            self.pool
                .acquire()
                .await?
                .with_client(async |client| {
                    let mut transaction = client
                        .build_transaction()
                        .isolation_level(tokio_postgres::IsolationLevel::Serializable)
                        .start()
                        .await?;
                    tombstone_route(
                        &mut transaction,
                        self.table.as_sql(),
                        source,
                        registration_id,
                        target,
                        device,
                        arkret_canonical::Timestamp::now(),
                    )
                    .await?;
                    transaction.commit().await?;
                    Ok(())
                })
                .await
        })
        .await
    }

    async fn apply_transaction(
        &self,
        source: &DidCoreId,
        request: &PushRegistrationHandoffRequestBody,
    ) -> Result<PushRegistrationHandoffResponseBody, ApplyRegistrationError> {
        let request_digest = request.request_digest().map_err(|error| {
            ApplyRegistrationError::Storage(anyhow::anyhow!("failed to digest handoff: {error}"))
        })?;
        crate::postgres_support::retry_serializable(|| async {
            self.pool.acquire().await?.with_client(async |client| {
                let mut transaction = client
                    .build_transaction()
                    .isolation_level(tokio_postgres::IsolationLevel::Serializable)
                    .start().await?;
                let route_lock_key = advisory_lock_key(
                    "route",
                    [
                        source.as_str(),
                        request.push_target_id().as_str(),
                        request.device_id().as_str(),
                    ],
                );
                transaction.query_one(
                    "SELECT pg_advisory_xact_lock(hashtextextended($1, 0))",
                    &[&route_lock_key],
                ).await?;
                let mut lock_ids = vec![request.registration_id().as_str()];
                if let PushRegistrationHandoffRequestBody::Active {
                    supersedes_registration_id: Some(predecessor_id),
                    ..
                } = request
                {
                    lock_ids.push(predecessor_id.as_str());
                }
                lock_ids.sort_unstable();
                for registration_id in lock_ids {
                    let lock_key = advisory_lock_key(
                        "registration",
                        [source.as_str(), registration_id],
                    );
                    transaction.query_one(
                        "SELECT pg_advisory_xact_lock(hashtextextended($1, 0))",
                        &[&lock_key],
                    ).await?;
                }
                let existing = load_existing(
                    &mut transaction,
                    self.table.as_sql(),
                    source,
                    request.registration_id().as_str(),
                ).await?;
                if let Some(existing) = existing {
                    // A replay returns the original acknowledgement. It never changes
                    // the live route, even after revocation or replacement.
                    if existing.request_digest == request_digest.as_str() {
                        let receipt = serde_json::from_str(&existing.receipt_json)
                            .context("invalid durable registration receipt")?;
                        transaction.commit().await?;
                        return Ok(PushRegistrationHandoffResponseBody { receipt });
                    }
                    if !matches!(request, PushRegistrationHandoffRequestBody::Revoked { .. })
                        || existing.push_target_id != request.push_target_id().as_str()
                        || existing.device_id != request.device_id().as_str()
                        || existing.successor_registration_id.is_some()
                    {
                        bail!(ConflictMarker);
                    }
                    if let Some(saved) = existing.revocation_receipt_json {
                        let receipt: PushRegistrationInstallationReceipt =
                            serde_json::from_str(&saved).context("invalid durable revocation receipt")?;
                        if receipt.request_digest != request_digest {
                            bail!(ConflictMarker);
                        }
                        transaction.commit().await?;
                        return Ok(PushRegistrationHandoffResponseBody { receipt });
                    }
                    // Provider invalidation may already have removed the route.
                    // Acknowledge the matching terminal command exactly once.
                    let receipt = self.build_receipt(source, request, request_digest.clone())?;
                    let receipt_json = serde_json::to_string(&receipt)?;
                    transaction.execute(
                        &format!(
                            "UPDATE {table} SET state='revoked',route_ciphertext=NULL,revocation_receipt_json=$3,stored_at=$4 WHERE source_station_id=$1 AND registration_id=$2",
                            table = self.table.as_sql(),
                        ),
                        &[
                            &source.as_str(),
                            &request.registration_id().as_str(),
                            &receipt_json,
                            &arkret_canonical::format_timestamp_canonical(receipt.stored_at),
                        ],
                    ).await?;
                    transaction.commit().await?;
                    return Ok(PushRegistrationHandoffResponseBody { receipt });
                }

                let route_ciphertext = match request {
                    PushRegistrationHandoffRequestBody::Active {
                        push_key,
                        platform,
                        app_id,
                        visible_notification_opt_in,
                        expires_at,
                        supersedes_registration_id,
                        ..
                    } => {
                        let active_registration_ids = transaction
                            .query(
                                &format!(
                                    "SELECT registration_id FROM {table} WHERE source_station_id=$1 AND state='active' AND push_target_id=$2 AND device_id=$3 FOR UPDATE",
                                    table = self.table.as_sql(),
                                ),
                                &[
                                    &source.as_str(),
                                    &request.push_target_id().as_str(),
                                    &request.device_id().as_str(),
                                ],
                            ).await?
                            .into_iter()
                            .map(|row| row.get::<_, String>(0))
                            .collect::<Vec<_>>();
                        if let Some(predecessor_id) = supersedes_registration_id {
                            if active_registration_ids.iter().any(|id| id != predecessor_id.as_str())
                            {
                                bail!(ConflictMarker);
                            }
                            let predecessor = load_existing(
                                &mut transaction,
                                self.table.as_sql(),
                                source,
                                predecessor_id.as_str(),
                            ).await?
                            .ok_or(ConflictMarker)?;
                            if predecessor.state != PushRegistrationHandoffState::Active.as_str()
                                || predecessor.device_id != request.device_id().as_str()
                                || predecessor.successor_registration_id.is_some()
                            {
                                bail!(ConflictMarker);
                            }
                            transaction.execute(
                                &format!(
                                    "UPDATE {table} SET state='revoked',route_ciphertext=NULL,successor_registration_id=$3 WHERE source_station_id=$1 AND registration_id=$2",
                                    table = self.table.as_sql(),
                                ),
                                &[
                                    &source.as_str(),
                                    &predecessor_id.as_str(),
                                    &request.registration_id().as_str(),
                                ],
                            ).await?;
                        } else if !active_registration_ids.is_empty() {
                            bail!(ConflictMarker);
                        }
                        let route = EncryptedProviderRoute {
                            push_key: push_key.clone(),
                            platform: platform.clone(),
                            app_id: app_id.clone(),
                            visible_notification_opt_in: *visible_notification_opt_in,
                            expires_at: *expires_at,
                        };
                        Some(self.seal_route(source, request.registration_id().as_str(), &route)?)
                    }
                    PushRegistrationHandoffRequestBody::Revoked { .. } => bail!(ConflictMarker),
                };
                let receipt = self.build_receipt(source, request, request_digest.clone())?;
                let receipt_json = serde_json::to_string(&receipt)?;
                transaction.execute(
                    &format!(
                        "INSERT INTO {table} (source_station_id,registration_id,request_digest,state,push_target_id,device_id,route_ciphertext,receipt_json,stored_at) VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9)",
                        table = self.table.as_sql(),
                    ),
                    &[
                        &source.as_str(),
                        &request.registration_id().as_str(),
                        &request_digest.as_str(),
                        &request.state().as_str(),
                        &request.push_target_id().as_str(),
                        &request.device_id().as_str(),
                        &route_ciphertext,
                        &receipt_json,
                        &arkret_canonical::format_timestamp_canonical(receipt.stored_at),
                    ],
                ).await?;
                transaction.commit().await?;
                Ok(PushRegistrationHandoffResponseBody { receipt })
            }).await
        }).await
            .map_err(|error| {
                if error.downcast_ref::<ConflictMarker>().is_some() {
                    ApplyRegistrationError::Conflict
                } else {
                    ApplyRegistrationError::Storage(error)
                }
            })
    }

    fn build_receipt(
        &self,
        source: &DidCoreId,
        request: &PushRegistrationHandoffRequestBody,
        request_digest: Hash,
    ) -> Result<PushRegistrationInstallationReceipt> {
        let stored_at =
            arkret_canonical::normalize_timestamp_canonical(arkret_canonical::Timestamp::now());
        let mut receipt = PushRegistrationInstallationReceipt {
            registration_id: request.registration_id().clone(),
            push_target_id: request.push_target_id().clone(),
            device_id: request.device_id().clone(),
            state: request.state(),
            request_digest: request_digest.clone(),
            source_station_id: source.clone(),
            destination_gateway_id: self.gateway_id.clone(),
            stored_at,
            proof: PayloadProof {
                verification_method: self.verification_method.clone(),
                payload_digest: Some(request_digest),
                created_at: stored_at,
                domain: None,
                audience: Some(Audience::Single(source.as_str().to_owned())),
                proof_purpose: None,
                signature: None,
                jws: Some("eyJhbGciOiJFZDI1NTE5In0..placeholder".to_owned()),
            },
        };
        receipt.proof.payload_digest = Some(receipt.expected_payload_digest()?);
        receipt.proof.jws = Some(arkret_signatures::sign_ed25519_detached_jws(
            &self.signing_key,
            &receipt.proof_binding_bytes()?,
        )?);
        receipt.validate_for_handoff(request, source, &self.gateway_id)?;
        Ok(receipt)
    }

    fn seal_route(
        &self,
        source: &DidCoreId,
        registration_id: &str,
        route: &EncryptedProviderRoute,
    ) -> Result<String> {
        let cipher = self.tenant_cipher(source)?;
        let aad = route_aad(source, registration_id);
        let plaintext = arkret_canonical::canonical::canonical_json_bytes(route)?;
        let mut nonce_bytes = [0_u8; NONCE_LEN];
        rand::rng().fill(&mut nonce_bytes);
        #[allow(deprecated)]
        let nonce = Nonce::from_slice(&nonce_bytes);
        let ciphertext = cipher
            .encrypt(
                nonce,
                Payload {
                    msg: &plaintext,
                    aad: &aad,
                },
            )
            .map_err(|_| anyhow::anyhow!("provider route encryption failed"))?;
        let mut envelope = Vec::with_capacity(NONCE_LEN + ciphertext.len());
        envelope.extend_from_slice(&nonce_bytes);
        envelope.extend_from_slice(&ciphertext);
        Ok(base64::engine::general_purpose::STANDARD.encode(envelope))
    }

    fn open_route(
        &self,
        source: &DidCoreId,
        registration_id: &str,
        envelope: &str,
    ) -> Result<EncryptedProviderRoute> {
        let bytes = base64::engine::general_purpose::STANDARD
            .decode(envelope)
            .context("provider route envelope is not base64")?;
        if bytes.len() < NONCE_LEN {
            bail!("provider route envelope is shorter than its nonce");
        }
        let (nonce_bytes, ciphertext) = bytes.split_at(NONCE_LEN);
        #[allow(deprecated)]
        let nonce = Nonce::from_slice(nonce_bytes);
        let plaintext = self
            .tenant_cipher(source)?
            .decrypt(
                nonce,
                Payload {
                    msg: ciphertext,
                    aad: &route_aad(source, registration_id),
                },
            )
            .map_err(|_| anyhow::anyhow!("provider route decryption failed"))?;
        serde_json::from_slice(&plaintext).context("provider route plaintext is invalid")
    }

    fn tenant_cipher(&self, source: &DidCoreId) -> Result<ChaCha20Poly1305> {
        let hkdf = Hkdf::<Sha256>::new(
            Some(b"floria:push-registration-tenant:v1"),
            &self.encryption_master_key,
        );
        let mut key = [0_u8; 32];
        hkdf.expand(source.as_str().as_bytes(), &mut key)
            .map_err(|_| anyhow::anyhow!("failed to derive tenant registration key"))?;
        #[allow(deprecated)]
        Ok(ChaCha20Poly1305::new(Key::from_slice(&key)))
    }
}

fn route_aad(source: &DidCoreId, registration_id: &str) -> Vec<u8> {
    let mut aad = Vec::with_capacity(
        ROUTE_AAD_PREFIX.len() + source.as_str().len() + registration_id.len() + 1,
    );
    aad.extend_from_slice(ROUTE_AAD_PREFIX);
    aad.extend_from_slice(source.as_str().as_bytes());
    aad.push(0);
    aad.extend_from_slice(registration_id.as_bytes());
    aad
}

fn advisory_lock_key<'a>(namespace: &str, parts: impl IntoIterator<Item = &'a str>) -> String {
    let mut key = String::from(namespace);
    for part in parts {
        write!(&mut key, "|{}:{part}", part.len()).expect("writing to String cannot fail");
    }
    key
}

async fn load_existing(
    transaction: &mut tokio_postgres::Transaction<'_>,
    table: &str,
    source: &DidCoreId,
    registration_id: &str,
) -> Result<Option<ExistingRegistration>> {
    transaction
        .query_opt(
            &format!(
                "SELECT request_digest,state,push_target_id,device_id,receipt_json,successor_registration_id,revocation_receipt_json FROM {table} WHERE source_station_id=$1 AND registration_id=$2 FOR UPDATE"
            ),
            &[&source.as_str(), &registration_id],
        ).await?
        .map(|row| {
            Ok(ExistingRegistration {
                request_digest: row.get(0),
                state: row.get(1),
                push_target_id: row.get(2),
                device_id: row.get(3),
                receipt_json: row.get(4),
                successor_registration_id: row.get(5),
                revocation_receipt_json: row.get(6),
            })
        })
        .transpose()
}

async fn tombstone_route(
    transaction: &mut tokio_postgres::Transaction<'_>,
    table: &str,
    source: &DidCoreId,
    registration_id: &str,
    target: &arkret_wire::PushTargetId,
    device: &arkret_wire::DeviceId,
    at: arkret_canonical::Timestamp,
) -> Result<()> {
    transaction.execute(
        &format!(
            "UPDATE {table} SET state='revoked',route_ciphertext=NULL,stored_at=$5 WHERE source_station_id=$1 AND registration_id=$2 AND state='active' AND push_target_id=$3 AND device_id=$4 AND successor_registration_id IS NULL AND route_ciphertext IS NOT NULL"
        ),
        &[
            &source.as_str(),
            &registration_id,
            &target.as_str(),
            &device.as_str(),
            &arkret_canonical::format_timestamp_canonical(at),
        ],
    ).await?;
    Ok(())
}

#[derive(Debug, thiserror::Error)]
#[error("registration conflict")]
struct ConflictMarker;

#[cfg(test)]
mod tests;
