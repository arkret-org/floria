//! Custom URL pushkin.
//!
//! Routes notifications to an arbitrary HTTPS endpoint chosen by the
//! operator. Supports three outbound authentication modes that can be
//! mixed and matched: Bearer token, HMAC-SHA256 signature header, and
//! mTLS client certificate. Only a fixed operator endpoint receives requests.

use std::path::Path;
use std::sync::LazyLock;
use std::time::{Duration, Instant};

use anyhow::{Context, Result, bail};
use arkret_push::PushNotificationEnvelope;
use async_trait::async_trait;
use base64::Engine;
use hmac::{Hmac, KeyInit, Mac};
use prometheus::{Histogram, register_histogram, register_int_counter_vec};
use reqwest::header::{AUTHORIZATION, HeaderMap, HeaderValue};
use reqwest::{Client, Identity, Proxy, StatusCode};
use serde_json::{Map, Value, json};
use sha2::Sha256;

use super::reqwest_support::{header_value, parse_retry_after};
use super::{
    AppMatcher, ConcurrencyGate, Pushkin, build_blind_routing_data, inflight_limit,
    max_connections, sanitized_provider_payload,
};
use crate::auth::redact_url_credentials;
use crate::config::{AppConfig, Config};
use crate::error::DispatchError;
use crate::models::{DeviceExt, NotificationContext};
use crate::registrations::GatewayRegistration;

static CUSTOM_REQUEST_TIME: LazyLock<Histogram> = LazyLock::new(|| {
    register_histogram!(
        "floria_custom_request_time",
        "Time taken for an outbound request to a custom URL pushkin"
    )
    .expect("register floria_custom_request_time")
});

static CUSTOM_STATUS_CODES: LazyLock<prometheus::IntCounterVec> = LazyLock::new(|| {
    register_int_counter_vec!(
        "floria_custom_status_codes",
        "HTTP response status codes received from custom URL pushkins",
        &["pushkin", "code"]
    )
    .expect("register floria_custom_status_codes")
});

pub struct CustomPushkin {
    matcher: AppMatcher,
    gate: ConcurrencyGate,
    connections: ConcurrencyGate,
    client: Client,
    url: String,
    auth: CustomAuth,
}

enum CustomAuth {
    None,
    Bearer {
        token: String,
    },
    Hmac {
        key_id: String,
        secret: Vec<u8>,
        header: String,
    },
}

impl CustomPushkin {
    pub fn new(name: String, app: &AppConfig, config: &Config, base_dir: &Path) -> Result<Self> {
        app.validate_fields(
            &name,
            &[
                "url",
                "auth",
                "bearer_token",
                "hmac_key_id",
                "hmac_secret",
                "hmac_header",
                "client_certfile",
                "max_connections",
                "inflight_request_limit",
            ],
        )?;
        let matcher = AppMatcher::new(name)?;
        let gate = ConcurrencyGate::new(inflight_limit(app)?);
        let connections = ConcurrencyGate::new(max_connections(app)?);

        let url = app
            .get_string("url")?
            .context("custom pushkin requires url")?;
        if !(url.starts_with("https://") || url.starts_with("http://")) {
            bail!("custom pushkin url must be http(s): `{url}`");
        }
        if url.contains(['{', '}']) {
            bail!("custom pushkin requires a fixed endpoint");
        }
        crate::egress::validate_http_url_for_egress(&url, "custom pushkin url")
            .map_err(anyhow::Error::msg)?;

        let auth_kind = app.get_string("auth")?.unwrap_or_else(|| "none".to_owned());
        let auth = match auth_kind.as_str() {
            "none" => CustomAuth::None,
            "bearer" => {
                let token = app
                    .get_string("bearer_token")?
                    .context("custom pushkin auth=bearer requires bearer_token")?;
                CustomAuth::Bearer { token }
            }
            "hmac" => {
                let key_id = app
                    .get_string("hmac_key_id")?
                    .context("custom pushkin auth=hmac requires hmac_key_id")?;
                let secret = app
                    .get_string("hmac_secret")?
                    .context("custom pushkin auth=hmac requires hmac_secret")?;
                let header = app
                    .get_string("hmac_header")?
                    .unwrap_or_else(|| "x-floria-signature".to_owned());
                CustomAuth::Hmac {
                    key_id,
                    secret: secret.into_bytes(),
                    header,
                }
            }
            other => bail!("custom pushkin auth must be one of: none, bearer, hmac; got `{other}`"),
        };

        let identity_path = app.require_existing_file(base_dir, "client_certfile")?;
        let client = build_http_client(config.outbound_proxy(), identity_path.as_deref())?;

        Ok(Self {
            matcher,
            gate,
            connections,
            client,
            url,
            auth,
        })
    }

    fn build_body(
        &self,
        notification: &PushNotificationEnvelope,
        device: &GatewayRegistration,
    ) -> Result<Map<String, Value>, DispatchError> {
        // T4.3 — the custom-URL pushkin used to forward `event_id` /
        // `message_id` to the operator's webhook. Both are stable
        // correlation identifiers and must not leave the gateway.
        // What survives:
        //   * `delivered_at`     — wall-clock for the operator's logs
        //   * `app_id`           — routing key the webhook keys on
        //   * `push_key_hash`    — already a blake2 truncation
        //   * `wakeup_kind`      — closed enum, validated by the SDK
        //   * `push_hint`        — only when SDK-validated literal
        //   * `push_target_id`   — opaque pseudonym
        let mut payload = Map::new();
        payload.insert(
            "delivered_at".to_owned(),
            json!(
                std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .unwrap_or_default()
                    .as_secs()
            ),
        );
        payload.insert(
            "app_id".to_owned(),
            Value::String(device.app_id().unwrap_or_default().to_owned()),
        );
        payload.insert(
            "push_key_hash".to_owned(),
            Value::String(device.redacted_push_key()),
        );
        payload.extend(build_blind_routing_data(notification));
        sanitized_provider_payload(payload).map_err(|rejection| {
            DispatchError::remote(format!("custom pushkin payload rejected: {rejection}"))
        })
    }

    async fn send_once(
        &self,
        notification: &PushNotificationEnvelope,
        device: &GatewayRegistration,
    ) -> Result<crate::pushkin::DispatchOutcome, DispatchError> {
        let parsed_url =
            crate::egress::validate_http_url_for_egress(&self.url, "custom pushkin request")
                .map_err(DispatchError::remote)?;
        let body = self.build_body(notification, device)?;
        let body_bytes = serde_json::to_vec(&body)
            .map_err(|error| DispatchError::internal(format!("failed to encode body: {error}")))?;

        let mut headers = HeaderMap::new();
        headers.insert("content-type", HeaderValue::from_static("application/json"));
        match &self.auth {
            CustomAuth::None => {}
            CustomAuth::Bearer { token } => {
                headers.insert(AUTHORIZATION, header_value(&format!("Bearer {token}"))?);
            }
            CustomAuth::Hmac {
                key_id,
                secret,
                header,
            } => {
                type HmacSha256 = Hmac<Sha256>;
                let mut mac = HmacSha256::new_from_slice(secret).map_err(|error| {
                    DispatchError::internal(format!("invalid hmac secret: {error}"))
                })?;
                mac.update(&body_bytes);
                let signature = mac.finalize().into_bytes();
                let value = format!(
                    "keyId=\"{key_id}\";alg=\"hmac-sha256\";signature=\"{}\"",
                    base64::engine::general_purpose::STANDARD.encode(signature)
                );
                let header_name: reqwest::header::HeaderName = header.parse().map_err(|error| {
                    DispatchError::internal(format!("invalid hmac header: {error}"))
                })?;
                headers.insert(header_name, header_value(&value)?);
            }
        }

        let started = Instant::now();
        let response = self
            .client
            .post(parsed_url)
            .headers(headers)
            .body(body_bytes)
            .send()
            .await
            .map_err(|error| {
                CUSTOM_REQUEST_TIME.observe(started.elapsed().as_secs_f64());
                DispatchError::temporary(custom_request_failure_message(&error), None)
            })?;
        CUSTOM_REQUEST_TIME.observe(started.elapsed().as_secs_f64());

        let status = response.status();
        CUSTOM_STATUS_CODES
            .with_label_values(&[self.name(), &status.as_u16().to_string()])
            .inc();
        let retry_after = parse_retry_after(response.headers());
        match status.as_u16() {
            200..=299 => Ok(crate::pushkin::DispatchOutcome::Accepted),
            410 | 404 => Ok(crate::pushkin::DispatchOutcome::InvalidRegistration),
            _ => Err(custom_response_error(status, retry_after)),
        }
    }
}

fn custom_request_failure_message(error: &reqwest::Error) -> &'static str {
    if error.is_timeout() {
        "custom pushkin request timed out"
    } else if error.is_connect() {
        "custom pushkin connection failed"
    } else {
        "custom pushkin request failed"
    }
}

fn custom_response_error(status: StatusCode, retry_after: Option<Duration>) -> DispatchError {
    if status == StatusCode::TOO_MANY_REQUESTS || status.is_server_error() {
        DispatchError::temporary(format!("custom pushkin responded {status}"), retry_after)
    } else {
        DispatchError::remote(format!("custom pushkin rejected request with {status}"))
    }
}

#[async_trait]
impl Pushkin for CustomPushkin {
    fn name(&self) -> &str {
        self.matcher.name()
    }

    fn handles_app_id(&self, app_id: &str) -> bool {
        self.matcher.handles_app_id(app_id)
    }

    async fn dispatch_notification(
        &self,
        notification: &PushNotificationEnvelope,
        device: &GatewayRegistration,
        _context: &NotificationContext,
    ) -> Result<crate::pushkin::DispatchOutcome, DispatchError> {
        let _permit = self.gate.acquire(self.name())?;
        if device.push_key().is_none() {
            return Ok(crate::pushkin::DispatchOutcome::InvalidRegistration);
        }

        let _connection = self.connections.acquire(self.name()).map_err(|_| {
            DispatchError::temporary("custom pushkin connection limit reached", None)
        })?;
        self.send_once(notification, device).await
    }
}

fn build_http_client(proxy: Option<&str>, identity_path: Option<&Path>) -> Result<Client> {
    crate::ensure_rustls_crypto_provider();
    let mut builder = Client::builder()
        .https_only(true)
        .user_agent("floria")
        .connect_timeout(super::reqwest_support::CONNECT_TIMEOUT)
        .timeout(super::reqwest_support::REQUEST_TIMEOUT)
        .dns_resolver(crate::egress::dns_resolver())
        .http2_adaptive_window(true)
        .redirect(reqwest::redirect::Policy::none());
    if let Some(proxy) = proxy {
        builder =
            builder.proxy(Proxy::all(proxy).with_context(|| {
                format!("invalid proxy URL `{}`", redact_url_credentials(proxy))
            })?);
    }
    if let Some(path) = identity_path {
        let pem =
            std::fs::read(path).with_context(|| format!("failed to read {}", path.display()))?;
        let identity = Identity::from_pem(&pem).context("invalid client certificate bundle")?;
        builder = builder.identity(identity);
    }
    arkret_egress_reqwest::apply_explicit_tls_roots(builder)
        .map_err(anyhow::Error::msg)?
        .build()
        .context("failed to build custom HTTP client")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::pushkin::test_fixtures;

    #[tokio::test]
    async fn full_connection_budget_defers_dispatch_before_network_io() {
        let app = AppConfig {
            kind: "custom".to_owned(),
            extra: [
                ("url".to_owned(), json!("https://93.184.216.34/send")),
                ("max_connections".to_owned(), json!(1)),
                ("inflight_request_limit".to_owned(), json!(2)),
            ]
            .into_iter()
            .collect(),
        };
        let name = "com.example.custom";
        let mut pushkin =
            CustomPushkin::new(name.into(), &app, &Config::default(), Path::new(".")).unwrap();
        // Fail locally even if dispatch were to bypass the connection budget.
        pushkin.url = "https://127.0.0.1/blocked".into();
        let permit = pushkin.connections.acquire(name).unwrap();
        let device = test_fixtures::device(name, "test-token");
        let notification = test_fixtures::notification(vec![device.clone()], None, None);
        let context = NotificationContext {
            request_id: "test".to_owned(),
            start_time: Instant::now(),
            allow_plaintext_metadata: false,
        };
        let error = pushkin
            .dispatch_notification(&notification, &device, &context)
            .await
            .unwrap_err();
        assert!(error.is_temporary());
        assert_eq!(error.to_string(), "custom pushkin connection limit reached");
        drop(permit);
        assert!(pushkin.connections.acquire(name).is_ok());
    }

    #[test]
    fn provider_failures_do_not_embed_resolved_url_or_response_body() {
        let retryable = custom_response_error(StatusCode::BAD_GATEWAY, None);
        let rejected = custom_response_error(StatusCode::BAD_REQUEST, None);

        assert_eq!(
            retryable.to_string(),
            "custom pushkin responded 502 Bad Gateway"
        );
        assert_eq!(
            rejected.to_string(),
            "custom pushkin rejected request with 400 Bad Request"
        );
    }
}
