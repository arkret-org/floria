use std::time::{Duration, Instant};

use anyhow::{Context, Result};
use reqwest::header::{HeaderMap, HeaderValue};
use reqwest::{Client, Proxy};
use serde::Deserialize;
use tokio::sync::Mutex;

use crate::auth::redact_url_credentials;
use crate::config::Config;
use crate::error::DispatchError;

/// How long before a cached provider access token expires that the
/// gateway proactively refreshes it. Single-sourced here so every
/// provider token cache (FCM, OPPO, VIVO, …) shares one skew and cannot
/// drift apart.
pub(super) const TOKEN_REFRESH_SKEW: Duration = Duration::from_secs(30);

#[derive(Default)]
pub(super) struct ExpiringTokenCache {
    cache: Mutex<Option<CachedAccessToken>>,
    refresh: Mutex<()>,
}

struct CachedAccessToken {
    token: zeroize::Zeroizing<String>,
    expires_at: Instant,
}

impl ExpiringTokenCache {
    /// Serialize cache misses. A cancelled refresh releases the permit for the next caller.
    pub async fn get_or_refresh(
        &self,
        refresh: impl Future<Output = Result<String, DispatchError>> + Send,
    ) -> Result<String, DispatchError> {
        if let Some(token) = self.valid_token().await {
            return Ok(token);
        }
        let _guard = self.refresh.lock().await;
        if let Some(token) = self.valid_token().await {
            return Ok(token);
        }
        refresh.await
    }

    async fn valid_token(&self) -> Option<String> {
        self.cache
            .lock()
            .await
            .as_ref()
            .filter(|token| token.expires_at > Instant::now() + TOKEN_REFRESH_SKEW)
            .map(|token| token.token.as_str().to_owned())
    }

    pub async fn store(&self, token: String, expires_at: Instant) {
        *self.cache.lock().await = Some(CachedAccessToken {
            token: token.into(),
            expires_at,
        });
    }

    pub async fn invalidate_if_matches(&self, failed: &str) {
        let mut cache = self.cache.lock().await;
        if cache
            .as_ref()
            .is_some_and(|entry| entry.token.as_str() == failed)
        {
            *cache = None;
        }
    }

    pub async fn check_authorization(
        &self,
        token: &str,
        status: reqwest::StatusCode,
        retry_after: Option<Duration>,
    ) -> Result<(), DispatchError> {
        if status == reqwest::StatusCode::UNAUTHORIZED {
            self.invalidate_if_matches(token).await;
            return Err(DispatchError::temporary(
                "provider rejected access token",
                retry_after,
            ));
        }
        Ok(())
    }

    pub async fn exchange(
        &self,
        request: reqwest::RequestBuilder,
    ) -> Result<String, DispatchError> {
        let response = request
            .send()
            .await
            .map_err(|_| DispatchError::temporary("token endpoint unavailable", None))?;
        self.read_token(response).await
    }

    async fn read_token(&self, response: reqwest::Response) -> Result<String, DispatchError> {
        let status = response.status();
        if status.is_server_error() || matches!(status.as_u16(), 408 | 429) {
            return Err(DispatchError::temporary(
                "temporary token endpoint failure",
                parse_retry_after(response.headers()),
            ));
        }
        if !status.is_success() {
            return Err(DispatchError::remote("token endpoint rejected request"));
        }
        let token: AccessTokenResponse = response.json().await.map_err(|err| {
            if err.is_timeout() || err.is_body() {
                DispatchError::temporary("token response interrupted", None)
            } else {
                DispatchError::remote("invalid token response")
            }
        })?;
        let expiry = Instant::now()
            .checked_add(Duration::from_secs(token.expires_in))
            .ok_or_else(|| DispatchError::remote("provider token expiry out of range"))?;
        self.store(token.access_token.clone(), expiry).await;
        Ok(token.access_token)
    }
}

/// TCP connect timeout for every outbound provider / token / OEM HTTP
/// client. Single-sourced here so no provider can ship a client that
/// blocks forever on a half-open or unresponsive upstream and pins an
/// in-flight permit (see FLO-02-001). Applied to every reqwest client.
pub(crate) const CONNECT_TIMEOUT: Duration = Duration::from_secs(5);

/// Overall per-request timeout (connect + send + receive) for outbound
/// provider HTTP. Bounds the time a single dispatch can hold a gate
/// permit / inflight slot when an upstream accepts the connection but
/// stalls mid-response.
pub(crate) const REQUEST_TIMEOUT: Duration = Duration::from_secs(30);

pub(super) fn build_reqwest_client(config: &Config) -> Result<Client> {
    build_http_client(config.outbound_proxy(), None)
}

pub(super) fn build_http_client(
    proxy: Option<&str>,
    identity_path: Option<&std::path::Path>,
) -> Result<Client> {
    // reqwest runs with `rustls-no-provider`; without this the builder panics.
    crate::ensure_rustls_crypto_provider();
    let mut builder = Client::builder()
        .https_only(true)
        .user_agent("floria")
        .http2_adaptive_window(true)
        .connect_timeout(CONNECT_TIMEOUT)
        .timeout(REQUEST_TIMEOUT)
        .dns_resolver(crate::egress::dns_resolver())
        .redirect(reqwest::redirect::Policy::none());
    if let Some(proxy) = proxy {
        builder =
            builder.proxy(Proxy::all(proxy).with_context(|| {
                format!("invalid proxy URL `{}`", redact_url_credentials(proxy))
            })?);
    }
    if let Some(path) = identity_path {
        let pem = zeroize::Zeroizing::new(
            std::fs::read(path).with_context(|| format!("failed to read {}", path.display()))?,
        );
        builder = builder
            .identity(reqwest::Identity::from_pem(&pem).context("invalid PEM certificate bundle")?);
    }
    arkret_egress_reqwest::apply_explicit_tls_roots(builder)
        .map_err(anyhow::Error::msg)?
        .build()
        .context("failed to build HTTP client")
}

pub(super) fn parse_retry_after(headers: &HeaderMap) -> Option<Duration> {
    use arkret_wire::problem_details::RetryHint;
    match RetryHint::from_http(
        503,
        headers
            .get_all(reqwest::header::RETRY_AFTER)
            .iter()
            .map(|h| h.as_bytes()),
        None,
        arkret_canonical::Timestamp::now(),
    ) {
        RetryHint::FloorMs(ms) => Some(Duration::from_millis(ms)),
        RetryHint::Absent | RetryHint::MalformedOrOverflow => None,
    }
}

pub(super) struct ClientCredentialsGrant {
    client_id: String,
    client_secret: zeroize::Zeroizing<String>,
    token_url: String,
    pub(super) cache: ExpiringTokenCache,
}

impl ClientCredentialsGrant {
    pub fn new(client_id: String, client_secret: String, token_url: String) -> Self {
        Self {
            client_id,
            client_secret: client_secret.into(),
            token_url,
            cache: ExpiringTokenCache::default(),
        }
    }

    pub async fn access_token(&self, client: &Client) -> Result<String, DispatchError> {
        self.cache
            .get_or_refresh(async {
                let token_url = crate::egress::validate_http_url_for_egress(
                    &self.token_url,
                    "push token endpoint",
                )
                .map_err(DispatchError::remote)?;

                self.cache
                    .exchange(client.post(token_url).form(&[
                        ("grant_type", "client_credentials"),
                        ("client_id", self.client_id.as_str()),
                        ("client_secret", self.client_secret.as_str()),
                    ]))
                    .await
            })
            .await
    }
}

pub(super) fn header_value(value: &str) -> Result<HeaderValue, DispatchError> {
    // Defense-in-depth: explicitly reject CRLF / control bytes so HTTP/2 (or
    // any future HTTP/1.x fallback in reqwest) can never see a smuggled
    // header. `HeaderValue::from_str` already rejects these but we want the
    // failure to be auditable and traceable to a request input.
    if value
        .bytes()
        .any(|b| b == b'\r' || b == b'\n' || b == 0 || (b < 0x20 && b != b'\t'))
    {
        return Err(DispatchError::internal(
            "invalid header value: contains CR/LF or control byte",
        ));
    }
    reqwest::header::HeaderValue::from_str(value)
        .map_err(|error| DispatchError::internal(format!("invalid header value: {error}")))
}

pub(super) fn bearer(token: &str) -> Result<reqwest::header::HeaderValue, DispatchError> {
    header_value(&format!("Bearer {token}"))
}

pub(super) fn looks_like_invalid_token(body: &str) -> bool {
    let lower = body.to_ascii_lowercase();
    lower.contains("token")
        && (lower.contains("invalid")
            || lower.contains("expired")
            || lower.contains("not exist")
            || lower.contains("unregistered"))
}

#[derive(Debug, Deserialize)]
struct AccessTokenResponse {
    access_token: String,
    expires_in: u64,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn expiring_token_cache_applies_shared_skew_and_invalidation() {
        let cache = ExpiringTokenCache::default();
        assert_eq!(cache.valid_token().await, None);

        cache
            .store(
                "fresh".to_owned(),
                Instant::now() + TOKEN_REFRESH_SKEW + Duration::from_secs(10),
            )
            .await;
        assert_eq!(cache.valid_token().await.as_deref(), Some("fresh"));

        cache.invalidate_if_matches("older").await;
        assert_eq!(cache.valid_token().await.as_deref(), Some("fresh"));
        cache.invalidate_if_matches("fresh").await;
        assert_eq!(cache.valid_token().await, None);

        cache
            .store(
                "near-expiry".to_owned(),
                Instant::now() + Duration::from_secs(5),
            )
            .await;
        assert_eq!(cache.valid_token().await, None);
    }

    #[tokio::test]
    async fn oauth_throttling_and_expired_credentials_are_retryable() {
        let cache = ExpiringTokenCache::default();
        let reply = |status, body: &str| {
            http::Response::builder()
                .status(status)
                .header("retry-after", "3")
                .body(body.to_owned())
                .unwrap()
                .into()
        };
        for status in [429, 503] {
            let err = cache.read_token(reply(status, "")).await.unwrap_err();
            assert!(err.is_temporary());
            assert_eq!(err.retry_after(), Some(Duration::from_secs(3)));
        }
        assert!(
            !cache
                .read_token(reply(400, ""))
                .await
                .unwrap_err()
                .is_temporary()
        );
        let refreshes = std::sync::atomic::AtomicU32::new(0);
        for token in ["old", "new"] {
            let body = serde_json::json!({"access_token":token,"expires_in":3600}).to_string();
            let refresh = || {
                cache.get_or_refresh(async {
                    refreshes.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                    tokio::task::yield_now().await;
                    cache.read_token(reply(200, &body)).await
                })
            };
            let (a, b) = tokio::join!(refresh(), refresh());
            assert_eq!(a.unwrap(), token);
            assert_eq!(b.unwrap(), token);
            assert_eq!(cache.valid_token().await.as_deref(), Some(token));
            assert!(
                cache
                    .check_authorization(token, reqwest::StatusCode::UNAUTHORIZED, None)
                    .await
                    .unwrap_err()
                    .is_temporary()
            );
            assert!(cache.valid_token().await.is_none());
        }
        assert_eq!(refreshes.into_inner(), 2);
    }
}
