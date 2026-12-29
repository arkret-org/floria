use std::time::Duration;

use anyhow::{Context, Result};
use arkret_server::MemoryUniformWindowRateLimiter;

use crate::auth::redact_url_credentials;
use crate::config::NotifyRateLimitConfig;
use crate::nonce_store::RedisFailurePolicy;
use crate::redis_support::RedisPool;

#[derive(Debug, Clone)]
pub struct NotifyRateLimitCheck {
    pub scope: &'static str,
    pub subject: String,
    pub limit: u64,
    pub units: u64,
}

#[derive(Debug, Clone)]
pub struct NotifyRateLimitRejection {
    pub scope: &'static str,
    pub subject: String,
    pub limit: u64,
    pub retry_after: Duration,
}

struct MemoryRateLimiter {
    counters: MemoryUniformWindowRateLimiter<String>,
}

#[derive(Debug)]
struct RedisRateLimiter {
    pool: RedisPool,
    target_label: String,
    key_prefix: String,
    failure_policy: RedisFailurePolicy,
}

enum RateLimiterBackend {
    Memory(MemoryRateLimiter),
    Redis(RedisRateLimiter),
}

pub struct NotifyRateLimiter {
    config: NotifyRateLimitConfig,
    window: Duration,
    backend: RateLimiterBackend,
}

impl std::fmt::Debug for NotifyRateLimiter {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let backend = match &self.backend {
            RateLimiterBackend::Memory(_) => "memory",
            RateLimiterBackend::Redis(_) => "redis",
        };
        formatter
            .debug_struct("NotifyRateLimiter")
            .field("window", &self.window)
            .field("backend", &backend)
            .finish_non_exhaustive()
    }
}

impl NotifyRateLimiter {
    pub fn new(config: NotifyRateLimitConfig) -> Self {
        let window = Duration::from_secs(config.window_seconds.max(1));
        Self {
            window,
            config,
            backend: RateLimiterBackend::Memory(MemoryRateLimiter {
                counters: MemoryUniformWindowRateLimiter::new(
                    window,
                    MEMORY_RATE_LIMIT_MAX_ENTRIES,
                ),
            }),
        }
    }

    pub fn redis_with_policy(
        config: NotifyRateLimitConfig,
        redis_url: &str,
        key_prefix: impl Into<String>,
        failure_policy: RedisFailurePolicy,
    ) -> Result<Self> {
        let client = redis::Client::open(redis_url).with_context(|| {
            format!(
                "invalid notify_rate_limits redis_url `{}`",
                redact_url_credentials(redis_url)
            )
        })?;
        let target_label = redact_url_credentials(redis_url);
        Ok(Self {
            window: Duration::from_secs(config.window_seconds.max(1)),
            config,
            backend: RateLimiterBackend::Redis(RedisRateLimiter {
                pool: RedisPool::from_client(client, target_label.clone()),
                target_label,
                key_prefix: crate::config::trimmed_or(&key_prefix.into(), "floria").to_owned(),
                failure_policy,
            }),
        })
    }

    pub fn config(&self) -> &NotifyRateLimitConfig {
        &self.config
    }

    pub fn backend_name(&self) -> &'static str {
        match &self.backend {
            RateLimiterBackend::Memory(_) => "memory",
            RateLimiterBackend::Redis(_) => "redis",
        }
    }

    pub async fn ready(&self) -> Result<(), String> {
        match &self.backend {
            RateLimiterBackend::Memory(_) => Ok(()),
            RateLimiterBackend::Redis(backend) => backend
                .pool
                .ready()
                .await
                .map_err(|error| error.to_string()),
        }
    }

    pub async fn check_many_async(
        &self,
        checks: &[NotifyRateLimitCheck],
    ) -> Result<(), NotifyRateLimitRejection> {
        if checks.is_empty() {
            return Ok(());
        }
        match &self.backend {
            RateLimiterBackend::Memory(backend) => backend.check_many(checks),
            RateLimiterBackend::Redis(backend) => backend.check_many(self.window, checks).await,
        }
    }
}

impl MemoryRateLimiter {
    fn check_many(&self, checks: &[NotifyRateLimitCheck]) -> Result<(), NotifyRateLimitRejection> {
        self.counters
            .check_many(checks.iter().map(|check| {
                (
                    counter_key(check.scope, &check.subject),
                    check.units,
                    check.limit,
                )
            }))
            .map_err(|rejection| {
                let check = checks
                    .iter()
                    .find(|check| counter_key(check.scope, &check.subject) == rejection.key)
                    .expect("rejected key came from the supplied checks");
                NotifyRateLimitRejection {
                    scope: check.scope,
                    subject: check.subject.clone(),
                    limit: check.limit,
                    retry_after: rejection.retry_after.max(Duration::from_secs(1)),
                }
            })
    }
}

const MEMORY_RATE_LIMIT_MAX_ENTRIES: usize = 100_000;

/// Lua script that performs an all-or-nothing rate limit check across N
/// (key, limit, units) triples. ARGV is `[ttl_secs, limit_1, units_1, ...,
/// limit_n, units_n]`. Returns (index, TTL) with zero for success or a 1-based index of the
/// failing check; failed checks roll back any earlier increments so the
/// overall semantic matches the in-memory all-or-nothing path.
const RATE_LIMIT_LUA: &str = r#"
local ttl = tonumber(ARGV[1])
local n = #KEYS
for i = 1, n do
  local limit = tonumber(ARGV[2 + (i - 1) * 2])
  local units = tonumber(ARGV[3 + (i - 1) * 2])
  local val = redis.call('INCRBY', KEYS[i], units)
  if val == units then
    redis.call('EXPIRE', KEYS[i], ttl)
  end
  if val > limit then
    for j = 1, i do
      local rollback_units = tonumber(ARGV[3 + (j - 1) * 2])
      redis.call('DECRBY', KEYS[j], rollback_units)
    end
    return {i, redis.call("TTL",KEYS[i])}
  end
end
return {0, 0}
"#;

impl RedisRateLimiter {
    async fn check_many(
        &self,
        window: Duration,
        checks: &[NotifyRateLimitCheck],
    ) -> Result<(), NotifyRateLimitRejection> {
        let ttl_secs = window.as_secs().max(1);
        let keys = checks
            .iter()
            .map(|check| self.counter_key(check.scope, &check.subject))
            .collect::<Vec<_>>();

        let mut script = redis::cmd("EVAL");
        script.arg(RATE_LIMIT_LUA);
        script.arg(keys.len());
        for key in &keys {
            script.arg(key);
        }
        script.arg(ttl_secs);
        for check in checks {
            script.arg(check.limit);
            script.arg(check.units);
        }

        let (index, ttl) = match self.pool.query::<(i64, i64)>(&script).await {
            Ok((0, 0)) => return Ok(()),
            Ok((i, ttl)) if (1..=checks.len() as i64).contains(&i) => (i as usize - 1, ttl),
            result => {
                let strict = self.failure_policy.is_strict();
                crate::metrics::rate_limit_backend_failure();
                tracing::warn!(?result,strict,backend=%self.target_label,"Redis rate limit check failed");
                if !strict {
                    return Ok(());
                }
                (0, 0)
            }
        };
        let check = &checks[index];
        Err(NotifyRateLimitRejection {
            scope: check.scope,
            subject: check.subject.clone(),
            limit: check.limit,
            retry_after: if ttl > 0 {
                Duration::from_secs(ttl as u64)
            } else {
                window.max(Duration::from_secs(1))
            },
        })
    }

    fn counter_key(&self, scope: &str, subject: &str) -> String {
        format!("{}:rl:{scope}:{{{subject}}}", self.key_prefix)
    }
}

fn counter_key(scope: &str, subject: &str) -> String {
    format!("{scope}\0{subject}")
}

#[cfg(test)]
mod tests {
    use std::env;

    use super::*;

    fn config() -> NotifyRateLimitConfig {
        NotifyRateLimitConfig {
            window_seconds: 60,
            per_origin_service: Some(1),
            ..Default::default()
        }
    }

    #[tokio::test]
    async fn rejects_when_limit_is_exceeded() {
        let limiter = NotifyRateLimiter::new(config());
        let checks = vec![NotifyRateLimitCheck {
            scope: "origin_service",
            subject: "ak:did_core:web:sync.example.com".to_owned(),
            limit: 1,
            units: 1,
        }];

        assert!(limiter.check_many_async(&checks).await.is_ok());
        let rejection = limiter.check_many_async(&checks).await.unwrap_err();
        assert_eq!(rejection.scope, "origin_service");
        assert_eq!(rejection.subject, "ak:did_core:web:sync.example.com");
        assert_eq!(rejection.limit, 1);
        assert!(rejection.retry_after >= Duration::from_secs(1));
    }

    #[test]
    fn redis_backend_requires_valid_url() {
        let error = NotifyRateLimiter::redis_with_policy(
            config(),
            "://bad-url",
            "floria",
            RedisFailurePolicy::Strict,
        )
        .unwrap_err()
        .to_string();
        assert!(error.contains("invalid notify_rate_limits redis_url"));
    }

    #[tokio::test]
    async fn rolls_back_earlier_increments_when_a_later_check_fails() {
        // Memory all-or-nothing semantic: even if check #1 would have
        // accepted, when check #2 trips its limit, neither counter is
        // committed.
        let config = NotifyRateLimitConfig {
            window_seconds: 60,
            ..Default::default()
        };
        let limiter = NotifyRateLimiter::new(config);

        // Pre-saturate the second counter at limit=1.
        let saturate = vec![NotifyRateLimitCheck {
            scope: "endpoint",
            subject: "saturated".to_owned(),
            limit: 1,
            units: 1,
        }];
        assert!(limiter.check_many_async(&saturate).await.is_ok());

        // A combined batch should fail without consuming the new
        // origin_service budget.
        let combined = vec![
            NotifyRateLimitCheck {
                scope: "origin_service",
                subject: "ak:did_core:web:sync.example.com".to_owned(),
                limit: 1,
                units: 1,
            },
            NotifyRateLimitCheck {
                scope: "endpoint",
                subject: "saturated".to_owned(),
                limit: 1,
                units: 1,
            },
        ];
        assert!(limiter.check_many_async(&combined).await.is_err());

        // origin_service should still be free for a fresh single check.
        let probe = vec![NotifyRateLimitCheck {
            scope: "origin_service",
            subject: "ak:did_core:web:sync.example.com".to_owned(),
            limit: 1,
            units: 1,
        }];
        assert!(limiter.check_many_async(&probe).await.is_ok());
    }

    #[tokio::test]
    async fn distinct_subjects_cannot_displace_live_quotas_at_capacity() {
        let limiter = NotifyRateLimiter::new(config());
        let check = |index: usize| NotifyRateLimitCheck {
            scope: "endpoint",
            subject: index.to_string(),
            limit: 1,
            units: 1,
        };
        for index in 0..MEMORY_RATE_LIMIT_MAX_ENTRIES {
            limiter.check_many_async(&[check(index)]).await.unwrap();
        }
        assert!(
            limiter
                .check_many_async(&[check(MEMORY_RATE_LIMIT_MAX_ENTRIES)])
                .await
                .is_err()
        );
        assert!(limiter.check_many_async(&[check(0)]).await.is_err());
        assert_eq!(memory_counter_len(&limiter), MEMORY_RATE_LIMIT_MAX_ENTRIES);
    }

    #[tokio::test]
    #[ignore = "long-running wall-clock expiry test"]
    async fn soak_chaos_rate_limit_cleanup() {
        let notifications_per_minute = env_usize("FLORIA_SOAK_NOTIFICATIONS_PER_MINUTE", 10_000);
        let minutes = env_usize("FLORIA_SOAK_MINUTES", 30);
        let realtime = env::var("FLORIA_SOAK_REALTIME").ok().as_deref() == Some("1");
        let window = if realtime {
            Duration::from_secs(60)
        } else {
            Duration::from_secs(1)
        };

        let config = NotifyRateLimitConfig {
            window_seconds: window.as_secs(),
            ..Default::default()
        };
        let limiter = NotifyRateLimiter::new(config);

        for minute in 0..minutes {
            for index in 0..notifications_per_minute {
                let check = NotifyRateLimitCheck {
                    scope: "soak_notification",
                    subject: format!("minute-{minute}-device-{index}"),
                    limit: 1,
                    units: 1,
                };
                limiter
                    .check_many_async(&[check])
                    .await
                    .expect("soak rate-limit check should accept unique subjects");
            }

            let live_counters = memory_counter_len(&limiter);
            assert!(
                live_counters <= notifications_per_minute + 1,
                "rate-limit counters grew beyond one active window: {live_counters}"
            );

            tokio::time::sleep(window + Duration::from_millis(50)).await;
            let cleanup_probe = NotifyRateLimitCheck {
                scope: "soak_cleanup_probe",
                subject: format!("minute-{minute}"),
                limit: 1,
                units: 1,
            };
            limiter
                .check_many_async(&[cleanup_probe])
                .await
                .expect("cleanup probe should be accepted");
            assert_eq!(
                memory_counter_len(&limiter),
                1,
                "expired rate-limit counters should be retained only until the next check"
            );
        }
    }

    fn env_usize(name: &str, default: usize) -> usize {
        env::var(name)
            .ok()
            .and_then(|value| value.parse::<usize>().ok())
            .filter(|value| *value > 0)
            .unwrap_or(default)
    }

    fn memory_counter_len(limiter: &NotifyRateLimiter) -> usize {
        match &limiter.backend {
            RateLimiterBackend::Memory(backend) => backend.counters.entry_count(),
            RateLimiterBackend::Redis(_) => unreachable!("soak scaffold uses memory backend"),
        }
    }

    #[tokio::test]
    async fn redis_limit_is_atomic_and_strict_outages_reject() {
        let url = env::var("FLORIA_REDIS_TEST_URL").unwrap();
        let prefix = uuid::Uuid::new_v4().to_string();
        let limiter = |url: &str, policy| {
            NotifyRateLimiter::redis_with_policy(config(), url, &prefix, policy).unwrap()
        };
        let check = |id: &str| NotifyRateLimitCheck {
            scope: "origin_service",
            subject: id.to_owned(),
            limit: 1,
            units: 1,
        };
        let first = limiter(&url, RedisFailurePolicy::Strict);
        let second = limiter(&url, RedisFailurePolicy::Strict);
        first.check_many_async(&[check("a")]).await.unwrap();
        let err = second
            .check_many_async(&[check("b"), check("a")])
            .await
            .unwrap_err();
        assert_eq!(err.subject, "a");
        assert!(err.retry_after > Duration::ZERO);
        first.check_many_async(&[check("b")]).await.unwrap();
        let unavailable = "redis://127.0.0.1:0/";
        assert!(
            limiter(unavailable, RedisFailurePolicy::Strict)
                .check_many_async(&[check("c")])
                .await
                .is_err()
        );
        assert!(
            limiter(unavailable, RedisFailurePolicy::Permissive)
                .check_many_async(&[check("c")])
                .await
                .is_ok()
        );
    }
}
