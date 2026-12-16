//! Replay-window nonce store for HTTP Message Signature.
//!
//! After a signature passes static verification (key id, algorithm,
//! covered components, created/expires window, body digest, ed25519
//! check) we record a fingerprint of signer, resolved key and nonce so a
//! replay arriving inside the `expires - created` window can be
//! rejected even though it is otherwise structurally valid.
//!
//! ## Backends
//!
//! - `Memory`: process-local; sufficient for single-instance deployments and CI; no cross-instance
//!   replay protection.
//! - `Redis`: shared across gateway replicas; uses `SET ... NX EX` so the first instance to claim a
//!   fingerprint wins; subsequent replays return a conflict.
//!
//! Unavailable or saturated storage rejects new deliveries until safe admission resumes.

use std::num::NonZeroUsize;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use anyhow::{Context, Result};
use lru::LruCache;

use crate::auth::redact_url_credentials;
use crate::redis_support::{RedisConnection, RedisPool};

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NonceCheck {
    Fresh,
    Replayed,
    /// Backend (Redis) is unreachable and the configured failure policy
    /// is `strict` — callers must treat this as a fail-closed signal
    /// (HTTP 503).
    BackendUnavailable,
}

/// Behaviour when the Redis backend is unreachable. `Strict` (the
/// default) is fail-closed: the gateway returns 503 from the calling site
/// rather than silently bypassing replay protection / rate limiting.
/// `Permissive` is the opt-in fail-open semantic for deployments that
/// accept silent bypass during a Redis outage.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum RedisFailurePolicy {
    #[default]
    Strict,
    Permissive,
}

impl RedisFailurePolicy {
    pub fn parse(value: &str) -> Self {
        match value.trim().to_ascii_lowercase().as_str() {
            "permissive" => Self::Permissive,
            // Default and any unrecognized value fail closed.
            _ => Self::Strict,
        }
    }

    pub fn is_strict(self) -> bool {
        matches!(self, Self::Strict)
    }
}

const DEFAULT_MEMORY_NONCE_MAX_ENTRIES: usize = 65_536;

#[derive(Debug)]
struct MemoryNonceStore {
    seen: Mutex<LruCache<String, Instant>>,
}

#[derive(Debug)]
struct RedisNonceStore {
    pool: RedisPool,
    target_label: String,
    key_prefix: String,
}

#[derive(Debug)]
enum NonceBackend {
    Memory(MemoryNonceStore),
    Redis(RedisNonceStore),
}

#[derive(Debug)]
pub struct NonceStore {
    ttl: Duration,
    backend: NonceBackend,
}

impl NonceStore {
    pub fn memory(ttl: Duration) -> Self {
        Self {
            ttl: ttl.max(Duration::from_secs(61)),
            backend: NonceBackend::Memory(MemoryNonceStore {
                seen: Mutex::new(LruCache::new(
                    NonZeroUsize::new(DEFAULT_MEMORY_NONCE_MAX_ENTRIES)
                        .expect("DEFAULT_MEMORY_NONCE_MAX_ENTRIES is non-zero"),
                )),
            }),
        }
    }

    pub fn redis_with_policy(
        ttl: Duration,
        redis_url: &str,
        key_prefix: impl Into<String>,
        failure_policy: RedisFailurePolicy,
    ) -> Result<Self> {
        anyhow::ensure!(
            failure_policy.is_strict(),
            "transport replay protection requires strict Redis admission"
        );
        let client = redis::Client::open(redis_url).with_context(|| {
            format!(
                "invalid notify_auth.nonce_store redis_url `{}`",
                redact_url_credentials(redis_url)
            )
        })?;
        let target_label = redact_url_credentials(redis_url);
        Ok(Self {
            ttl: ttl.max(Duration::from_secs(61)),
            backend: NonceBackend::Redis(RedisNonceStore {
                pool: RedisPool::from_client(client, target_label.clone())?,
                target_label,
                key_prefix: crate::config::trimmed_or(&key_prefix.into(), "floria").to_owned(),
            }),
        })
    }

    pub fn backend_name(&self) -> &'static str {
        match self.backend {
            NonceBackend::Memory(_) => "memory",
            NonceBackend::Redis(_) => "redis",
        }
    }

    pub fn ready(&self) -> Result<(), String> {
        match &self.backend {
            NonceBackend::Memory(_) => Ok(()),
            NonceBackend::Redis(backend) => backend.ready().map_err(|error| error.to_string()),
        }
    }

    /// Atomically claim `fingerprint`. Returns `Fresh` if no prior
    /// observation existed within the TTL, `Replayed` if a previous
    /// caller already claimed the slot.
    pub fn observe(&self, fingerprint: &str) -> NonceCheck {
        match &self.backend {
            NonceBackend::Memory(backend) => backend.observe(self.ttl, fingerprint),
            NonceBackend::Redis(backend) => backend.observe(self.ttl, fingerprint),
        }
    }

    /// Async-safe [`Self::observe`]: the in-memory backend runs inline
    /// (lock-bounded, non-blocking) while the Redis backend — which opens
    /// a blocking connection and runs a blocking `SET NX EX` — is
    /// offloaded to `spawn_blocking` so the /notify auth path never
    /// stalls a tokio worker thread (FLO-02-002).
    pub async fn observe_async(self: &Arc<Self>, fingerprint: &str) -> NonceCheck {
        match &self.backend {
            NonceBackend::Memory(backend) => backend.observe(self.ttl, fingerprint),
            NonceBackend::Redis(_) => {
                let this = Arc::clone(self);
                let fingerprint = fingerprint.to_owned();
                tokio::task::spawn_blocking(move || this.observe(&fingerprint))
                    .await
                    .unwrap_or(NonceCheck::BackendUnavailable)
            }
        }
    }
}

impl MemoryNonceStore {
    fn observe(&self, ttl: Duration, fingerprint: &str) -> NonceCheck {
        let now = Instant::now();
        let mut seen = self
            .seen
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if let Some(expires_at) = seen.peek(fingerprint)
            && *expires_at > now
        {
            return NonceCheck::Replayed;
        }
        if seen.len() == seen.cap().get() {
            // peek does not change insertion order and all entries have equal TTL.
            if seen.peek_lru().is_some_and(|(_, expires)| *expires > now) {
                return NonceCheck::BackendUnavailable;
            }
            seen.pop_lru();
        }
        seen.put(fingerprint.to_owned(), now + ttl);
        NonceCheck::Fresh
    }
}

impl RedisNonceStore {
    fn ready(&self) -> Result<()> {
        self.pool.ready()
    }

    fn observe(&self, ttl: Duration, fingerprint: &str) -> NonceCheck {
        let mut connection = match self.connection() {
            Ok(connection) => connection,
            Err(error) => {
                tracing::warn!(%error, backend = %self.target_label, "transport nonce store unavailable");
                return NonceCheck::BackendUnavailable;
            }
        };
        let key = self.key(fingerprint);
        let ttl_secs = ttl.as_secs().max(1);
        let result: redis::RedisResult<Option<String>> = redis::cmd("SET")
            .arg(&key)
            .arg("1")
            .arg("NX")
            .arg("EX")
            .arg(ttl_secs)
            .query(&mut connection);
        match result {
            Ok(Some(_)) => NonceCheck::Fresh,
            Ok(None) => NonceCheck::Replayed,
            Err(error) => {
                tracing::warn!(%error, backend = %self.target_label, "transport nonce store unavailable");
                NonceCheck::BackendUnavailable
            }
        }
    }

    fn connection(&self) -> Result<RedisConnection> {
        self.pool.connection()
    }

    fn key(&self, fingerprint: &str) -> String {
        format!("{}:auth:nonce:{{{fingerprint}}}", self.key_prefix)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_replayed_fingerprint() {
        let store = NonceStore::memory(Duration::from_secs(60));
        assert_eq!(store.observe("abc"), NonceCheck::Fresh);
        assert_eq!(store.observe("abc"), NonceCheck::Replayed);
    }

    #[test]
    fn allows_distinct_fingerprints() {
        let store = NonceStore::memory(Duration::from_secs(60));
        assert_eq!(store.observe("first"), NonceCheck::Fresh);
        assert_eq!(store.observe("second"), NonceCheck::Fresh);
    }

    #[test]
    fn zero_ttl_cannot_disable_replay_protection() {
        let store = NonceStore::memory(Duration::from_secs(0));
        assert_eq!(store.observe("abc"), NonceCheck::Fresh);
        assert_eq!(store.observe("abc"), NonceCheck::Replayed);
    }

    #[test]
    fn redis_backend_requires_valid_url() {
        let error = NonceStore::redis_with_policy(
            Duration::from_secs(60),
            "://bad-url",
            "floria",
            RedisFailurePolicy::Strict,
        )
        .unwrap_err()
        .to_string();
        assert!(error.contains("invalid notify_auth.nonce_store redis_url"));
    }
}
