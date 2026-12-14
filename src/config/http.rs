use std::fmt;

use anyhow::{Result, bail};
use serde::Deserialize;
use serde_json::{Map, Value};

use super::notify::{NotifyRateLimitConfig, NotifyRetryQueueConfig};
use super::notify_auth::NotifyAuthConfig;
use super::registration_handoff::RegistrationHandoffConfig;
use super::{
    normalize_listen_addr, string_or_vec, validate_bearer_token_hashes, warn_unknown_fields,
};

pub const PQ_TLS_DEPLOYMENT_PROBE_ENV: &str = "ARKRET_PQ_TLS_DEPLOYMENT_PROBE";
pub const PQ_TLS_SUCCESS_VALUES: [&str; 3] =
    ["verified", "x25519mlkem768", "tls13+x25519mlkem768"];
pub const PQ_TLS_APPLIES_TO_PROFILES: [&str; 4] = [
    "ak.profile.high_security_organization.v1",
    "ak.profile.sovereign_deployment.v1",
    "ak.profile.sovereign_enclave.v1",
    "ak.profile.isolated_sovereign_network.v1",
];

pub fn is_valid_pq_tls_probe_value(value: &str) -> bool {
    let normalized = value.trim();
    PQ_TLS_SUCCESS_VALUES.contains(&normalized)
}

pub fn requires_pq_tls_probe(profiles: &[String]) -> bool {
    profiles
        .iter()
        .any(|profile| PQ_TLS_APPLIES_TO_PROFILES.contains(&profile.trim()))
}

#[cfg_attr(test, derive(PartialEq))]
#[derive(Debug, Clone, Deserialize)]
#[serde(default)]
pub struct HttpConfig {
    pub port: u16,
    #[serde(deserialize_with = "string_or_vec")]
    pub bind_addresses: Vec<String>,
    /// Canonical public Arkret transport root advertised in ServiceDescribe.
    pub public_base_url: String,
    /// Deployment-scope trust domain advertised in ServiceDescribe (`ak:trust_domain:<id>`).
    pub trust_domain: Option<String>,
    /// Optional high-security / sovereign deployment profiles claimed by this deployment.
    #[serde(default, deserialize_with = "string_or_vec")]
    pub deployment_profiles: Vec<String>,
    /// Optional PQ-hybrid TLS probe evidence (`ARKRET_PQ_TLS_DEPLOYMENT_PROBE`).
    pub pq_hybrid_tls_probe: Option<String>,
    pub notify_auth: NotifyAuthConfig,
    pub registration_sources: std::collections::BTreeMap<
        arkret_wire::DidCoreId,
        crate::registrations::RegistrationSourceConfig,
    >,
    pub registration_handoff: RegistrationHandoffConfig,
    pub provider_timing_bucket_seconds: u64,
    pub internal_auth: InternalAuthConfig,
    pub notify_rate_limits: NotifyRateLimitConfig,
    pub notify_retry_queue: NotifyRetryQueueConfig,
    #[serde(flatten)]
    pub(super) extra: Map<String, Value>,
}

impl Default for HttpConfig {
    fn default() -> Self {
        Self {
            port: 5000,
            bind_addresses: vec!["127.0.0.1".to_owned()],
            public_base_url: "http://127.0.0.1:5000/".to_owned(),
            trust_domain: None,
            deployment_profiles: Vec::new(),
            pq_hybrid_tls_probe: None,
            notify_auth: NotifyAuthConfig::default(),
            registration_sources: Default::default(),
            registration_handoff: RegistrationHandoffConfig::default(),
            provider_timing_bucket_seconds: 60,
            internal_auth: InternalAuthConfig::default(),
            notify_rate_limits: NotifyRateLimitConfig::default(),
            notify_retry_queue: NotifyRetryQueueConfig::default(),
            extra: Map::new(),
        }
    }
}

impl HttpConfig {
    pub fn listen_addrs(&self) -> Result<Vec<String>> {
        if self.bind_addresses.is_empty() {
            bail!("http.bind_addresses must contain at least one address");
        }
        self.bind_addresses
            .iter()
            .map(|addr| normalize_listen_addr(addr, self.port))
            .collect()
    }

    pub(super) fn emit_startup_warnings(&self) {
        warn_unknown_fields(
            "http",
            self.extra.keys().map(String::as_str).collect::<Vec<_>>(),
        );
        self.notify_auth.emit_startup_warnings();
        self.registration_handoff.emit_startup_warnings();
        self.internal_auth.emit_startup_warnings();
        self.notify_rate_limits.emit_startup_warnings();
        self.notify_retry_queue.emit_startup_warnings();
    }

    pub fn validate(&self) -> Result<()> {
        let _ = self.listen_addrs()?;
        let public_base_url = reqwest::Url::parse(&self.public_base_url).map_err(|error| {
            anyhow::anyhow!("http.public_base_url must be an absolute URL: {error}")
        })?;
        if !matches!(public_base_url.scheme(), "http" | "https")
            || public_base_url.host_str().is_none()
            || public_base_url.as_str() != self.public_base_url
            || !public_base_url.path().ends_with('/')
            || public_base_url.query().is_some()
            || public_base_url.fragment().is_some()
            || !public_base_url.username().is_empty()
            || public_base_url.password().is_some()
        {
            bail!(
                "http.public_base_url must be a canonical absolute HTTP(S) base URL with a trailing slash and no userinfo, query or fragment"
            );
        }
        if self.notify_auth.production_mode && public_base_url.scheme() != "https" {
            bail!("http.public_base_url must use https when notify_auth.production_mode=true");
        }
        if let Some(trust_domain) = self.trust_domain.as_deref() {
            arkret_wire::TrustDomainId::new(trust_domain.to_owned()).map_err(|error| {
                anyhow::anyhow!("http.trust_domain is invalid: {error}")
            })?;
        } else if self.notify_auth.production_mode {
            bail!("http.trust_domain is required when notify_auth.production_mode=true");
        }
        if let Some(probe) = self.pq_hybrid_tls_probe.as_deref()
            && !is_valid_pq_tls_probe_value(probe)
        {
            bail!(
                "http.pq_hybrid_tls_probe ({PQ_TLS_DEPLOYMENT_PROBE_ENV}) must be one of verified, x25519mlkem768, or tls13+x25519mlkem768"
            );
        }
        if requires_pq_tls_probe(&self.deployment_profiles)
            && !self
                .pq_hybrid_tls_probe
                .as_deref()
                .is_some_and(is_valid_pq_tls_probe_value)
        {
            bail!(
                "high-security or sovereign deployment profiles require {PQ_TLS_DEPLOYMENT_PROBE_ENV} (or http.pq_hybrid_tls_probe) to confirm X25519MLKEM768 without classical fallback"
            );
        }
        self.notify_auth.validate()?;
        if let Some(resolution) = &self.notify_auth.gateway_service_resolution {
            let projection = resolution.projection().map_err(|error| {
                anyhow::anyhow!(
                    "http.notify_auth.gateway_service_resolution route is invalid: {error}"
                )
            })?;
            if projection.base_url != self.public_base_url {
                bail!(
                    "http.notify_auth.gateway_service_resolution endpoint must equal http.public_base_url"
                );
            }
        }
        let gateway_service_id = self.notify_auth.gateway_service_core_id()?;
        self.registration_handoff
            .validate(gateway_service_id.as_ref())?;
        for (source, registration) in &self.registration_sources {
            if !self
                .notify_auth
                .service_principals
                .contains_key(source.as_str())
            {
                bail!("registration source must name a configured authenticated service principal");
            }
            crate::postgres_support::validate_postgres_url(
                &registration.postgres_url,
                "registration_sources.postgres_url",
            )?;
        }
        self.internal_auth.validate()?;
        self.notify_rate_limits.validate()?;
        self.notify_retry_queue.validate()?;
        Ok(())
    }
}

#[cfg_attr(test, derive(PartialEq))]
#[derive(Clone, Deserialize)]
#[serde(default)]
pub struct InternalAuthConfig {
    #[serde(default, deserialize_with = "string_or_vec")]
    pub bearer_tokens: Vec<String>,
    #[serde(default, deserialize_with = "string_or_vec")]
    pub bearer_token_hashes: Vec<String>,
    #[serde(flatten)]
    extra: Map<String, Value>,
}

impl fmt::Debug for InternalAuthConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let bearer_tokens = format!("<redacted:{}>", self.bearer_tokens.len());
        f.debug_struct("InternalAuthConfig")
            .field("bearer_tokens", &bearer_tokens)
            .field("bearer_token_hashes", &self.bearer_token_hashes.len())
            .field("extra_keys", &self.extra.keys().collect::<Vec<_>>())
            .finish()
    }
}

impl InternalAuthConfig {
    pub fn enabled(&self) -> bool {
        !self.bearer_tokens.is_empty() || !self.bearer_token_hashes.is_empty()
    }

    pub(super) fn emit_startup_warnings(&self) {
        warn_unknown_fields(
            "http.internal_auth",
            self.extra.keys().map(String::as_str).collect::<Vec<_>>(),
        );
    }

    pub fn validate(&self) -> Result<()> {
        if self
            .bearer_tokens
            .iter()
            .any(|value| value.trim().is_empty())
        {
            bail!("http.internal_auth.bearer_tokens must not contain empty values");
        }
        validate_bearer_token_hashes(
            "http.internal_auth.bearer_token_hashes",
            &self.bearer_token_hashes,
        )?;
        Ok(())
    }
}

impl Default for InternalAuthConfig {
    fn default() -> Self {
        Self {
            bearer_tokens: Vec::new(),
            bearer_token_hashes: Vec::new(),
            extra: Map::new(),
        }
    }
}
