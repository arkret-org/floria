use std::fs;
use std::time::Duration;

use anyhow::{Context, Result, bail};
use serde::Deserialize;

#[cfg_attr(test, derive(PartialEq))]
#[derive(Debug, Clone, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct NotifyRateLimitConfig {
    pub window_seconds: u64,
    pub per_origin_service: Option<u64>,
    pub per_app_id: Option<u64>,
    pub per_provider: Option<u64>,
    pub per_push_key_hash: Option<u64>,
    pub per_endpoint: Option<u64>,
    pub backend: String,
    pub redis_url: Option<String>,
    pub key_prefix: String,
    /// `strict` (default) — fail-closed: reject with 429 so callers back
    /// off when Redis is unreachable. `permissive` opts into fail-open
    /// (rate limiting silently disabled during a Redis outage).
    pub redis_failure_policy: String,
}

impl Default for NotifyRateLimitConfig {
    fn default() -> Self {
        Self {
            window_seconds: 60,
            per_origin_service: None,
            per_app_id: None,
            per_provider: None,
            per_push_key_hash: None,
            per_endpoint: None,
            backend: "memory".to_owned(),
            redis_url: None,
            key_prefix: "floria".to_owned(),
            redis_failure_policy: "strict".to_owned(),
        }
    }
}

impl NotifyRateLimitConfig {
    pub fn enabled(&self) -> bool {
        [
            self.per_origin_service,
            self.per_app_id,
            self.per_provider,
            self.per_push_key_hash,
            self.per_endpoint,
        ]
        .into_iter()
        .flatten()
        .any(|limit| limit > 0)
    }

    pub fn backend_kind(&self) -> &str {
        super::trimmed_or(&self.backend, "memory")
    }

    pub fn key_prefix(&self) -> &str {
        super::trimmed_or(&self.key_prefix, "floria")
    }

    pub fn failure_policy(&self) -> &str {
        super::trimmed_or(&self.redis_failure_policy, "strict")
    }

    pub fn validate(&self) -> Result<()> {
        match self.backend_kind() {
            "memory" => {}
            "redis" => {
                if self
                    .redis_url
                    .as_deref()
                    .map(str::trim)
                    .is_none_or(|value| value.is_empty())
                {
                    bail!("http.notify_rate_limits.redis_url is required when backend=redis");
                }
            }
            backend => {
                bail!(
                    "http.notify_rate_limits.backend must be one of: memory, redis; got `{backend}`"
                );
            }
        }
        match self.failure_policy() {
            "permissive" | "strict" => {}
            other => {
                bail!(
                    "http.notify_rate_limits.redis_failure_policy must be one of: permissive, strict; got `{other}`"
                );
            }
        }
        Ok(())
    }
}

#[cfg_attr(test, derive(PartialEq))]
#[derive(Debug, Clone, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct NotifyRetryQueueConfig {
    pub postgres_url: Option<String>,
    pub max_attempt_count: u32,
    pub default_backoff_seconds: u64,
    pub max_backoff_seconds: u64,
    /// Maximum live jobs per gateway, including leased and delayed work.
    pub max_pending_jobs: u32,
    /// Maximum reserved ciphertext bytes per gateway.
    pub max_pending_bytes: u64,
    pub dead_letter_capacity: u32,
    pub poll_interval_ms: u64,
    pub batch_item_count: u32,
    /// Concurrent one-job PostgreSQL leases per worker.
    pub dispatch_concurrency: u32,
    /// Encryption key for durable notification jobs.
    pub encryption_key: String,
    /// Path to a file containing the AEAD key material. Mutually
    /// exclusive with `encryption_key`. If both are unset, startup
    /// requires the registration handoff key to derive a queue key.
    pub encryption_key_file: Option<String>,
    /// Grace period (seconds) the main task waits for the retry worker
    /// to finish in-flight dispatches at shutdown. Default 30s.
    pub grace_period_secs: u64,
}

impl Default for NotifyRetryQueueConfig {
    fn default() -> Self {
        Self {
            postgres_url: None,
            max_attempt_count: 5,
            default_backoff_seconds: 30,
            max_backoff_seconds: 15 * 60,
            max_pending_jobs: 100_000,
            max_pending_bytes: 512 * 1024 * 1024,
            dead_letter_capacity: 1024,
            poll_interval_ms: 1_000,
            batch_item_count: 32,
            dispatch_concurrency: 8,
            encryption_key: String::new(),
            encryption_key_file: None,
            grace_period_secs: 30,
        }
    }
}

impl NotifyRetryQueueConfig {
    pub fn grace_period(&self) -> Duration {
        Duration::from_secs(self.grace_period_secs)
    }

    /// Load the AEAD key material from inline config or external file.
    /// Returns `None` to request the registration handoff key fallback.
    pub fn encryption_key_material(&self) -> Result<Option<Vec<u8>>> {
        let inline = self.encryption_key.trim();
        if !inline.is_empty() {
            return Ok(Some(inline.as_bytes().to_vec()));
        }
        if let Some(path) = self
            .encryption_key_file
            .as_deref()
            .map(str::trim)
            .filter(|value| !value.is_empty())
        {
            let bytes = fs::read(path).with_context(|| {
                format!("failed to read notify_retry_queue.encryption_key_file `{path}`")
            })?;
            if bytes.iter().all(u8::is_ascii_whitespace) {
                bail!("http.notify_retry_queue.encryption_key_file is empty");
            }
            return Ok(Some(bytes));
        }
        Ok(None)
    }

    pub fn validate(&self) -> Result<()> {
        if self.max_pending_jobs == 0 || !(1..=i64::MAX as u64).contains(&self.max_pending_bytes) {
            bail!(
                "notify_retry_queue requires positive max_pending_jobs and max_pending_bytes within PostgreSQL limits"
            )
        }
        if self.poll_interval_ms < 100 {
            bail!("http.notify_retry_queue.poll_interval_ms must be >= 100");
        }
        if !(1..=8).contains(&self.dispatch_concurrency) {
            bail!("http.notify_retry_queue.dispatch_concurrency must be in 1..=8");
        }
        if self.batch_item_count == 0 {
            bail!("http.notify_retry_queue.batch_item_count must be >= 1");
        }
        if self.grace_period_secs == 0 {
            bail!("http.notify_retry_queue.grace_period_secs must be >= 1");
        }
        if self.dead_letter_capacity == 0 {
            bail!("dead_letter_capacity must be positive")
        }
        if let Some(url) = self.postgres_url.as_deref() {
            crate::postgres_support::validate_postgres_url(
                url,
                "http.notify_retry_queue.postgres_url",
            )?;
        }
        if !self.encryption_key.is_empty() && self.encryption_key_file.is_some() {
            bail!("specify only one queue encryption key")
        }
        if self.max_attempt_count == 0 {
            bail!("http.notify_retry_queue.max_attempt_count must be >= 1");
        }
        if self.default_backoff_seconds == 0 {
            bail!("http.notify_retry_queue.default_backoff_seconds must be >= 1");
        }
        if self.max_backoff_seconds < self.default_backoff_seconds {
            bail!("http.notify_retry_queue.max_backoff_seconds must be >= default_backoff_seconds");
        }
        Ok(())
    }
}

#[cfg(test)]
#[test]
fn worker_limits_match_config_schema() {
    for dispatch_concurrency in [0, 1, 2, 8, 9] {
        let config = NotifyRetryQueueConfig {
            dispatch_concurrency,
            batch_item_count: 1,
            ..Default::default()
        };
        assert_eq!(
            config.validate().is_ok(),
            (1..=8).contains(&dispatch_concurrency)
        );
    }
    for ms in [0, 1, 49, 50, 75, 99, 100, 101] {
        let config = NotifyRetryQueueConfig {
            poll_interval_ms: ms,
            ..Default::default()
        };
        assert_eq!(config.validate().is_ok(), ms >= 100);
    }
    for (batch_item_count, grace_period_secs) in [(0, 1), (1, 0), (1, 1)] {
        let config = NotifyRetryQueueConfig {
            batch_item_count,
            grace_period_secs,
            ..Default::default()
        };
        assert_eq!(
            config.validate().is_ok(),
            batch_item_count > 0 && grace_period_secs > 0
        );
    }
    NotifyRetryQueueConfig::default().validate().unwrap();
}
