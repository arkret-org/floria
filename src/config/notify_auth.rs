use std::collections::HashMap;
use std::fmt;

use anyhow::{Context, Result, bail};
use serde::Deserialize;

use super::string_or_vec;

#[cfg_attr(test, derive(PartialEq))]
#[derive(Clone, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct NotifyAuthConfig {
    /// Resolvable DID for this gateway. Transport headers continue to
    /// carry the derived service core id.
    pub gateway_service_did: Option<String>,
    /// Complete method-native evidence for the gateway Service identity.
    pub gateway_service_resolution: Option<arkret_models_identity::AuthenticatedServiceResolution>,
    pub mtls_verified_header: String,
    pub mtls_fingerprint_header: String,
    pub mtls_subject_dn_header: String,
    pub mtls_subject_alt_names_header: String,
    /// Require authenticated gateway resolution at startup.
    pub production_mode: bool,
    #[serde(default)]
    pub service_principals: HashMap<String, NotifyServicePrincipalConfig>,
    pub nonce_store: NotifyNonceStoreConfig,
    pub replay_window_seconds: u64,
}

impl fmt::Debug for NotifyAuthConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let service_principals = self
            .service_principals
            .keys()
            .map(String::as_str)
            .collect::<Vec<_>>();
        f.debug_struct("NotifyAuthConfig")
            .field("gateway_service_did", &self.gateway_service_did)
            .field(
                "gateway_service_resolution",
                &self
                    .gateway_service_resolution
                    .as_ref()
                    .map(|resolution| (&resolution.service_id, &resolution.service_kind)),
            )
            .field("mtls_verified_header", &self.mtls_verified_header)
            .field("mtls_fingerprint_header", &self.mtls_fingerprint_header)
            .field("mtls_subject_dn_header", &self.mtls_subject_dn_header)
            .field(
                "mtls_subject_alt_names_header",
                &self.mtls_subject_alt_names_header,
            )
            .field("production_mode", &self.production_mode)
            .field("service_principals", &service_principals)
            .field("nonce_store", &self.nonce_store)
            .field("replay_window_seconds", &self.replay_window_seconds)
            .finish()
    }
}

impl NotifyAuthConfig {
    /// Project the gateway's registered DID to the stable service id
    /// carried by service-to-service transport headers.
    pub fn gateway_service_core_id(&self) -> Result<Option<arkret_wire::DidCoreId>> {
        self.gateway_service_did
            .as_ref()
            .map(|raw| {
                let did = arkret_wire::Did::new(raw.clone()).with_context(
                    || "http.notify_auth.gateway_service_did must be a resolvable DID",
                )?;
                arkret_wire::project_did_to_core_id(&did).with_context(
                    || "http.notify_auth.gateway_service_did uses an unsupported DID method",
                )
            })
            .transpose()
    }

    pub fn enabled(&self) -> bool {
        !self.service_principals.is_empty() && self.gateway_service_did.is_some()
    }

    pub fn mtls_verified_header(&self) -> &str {
        let value = self.mtls_verified_header.trim();
        if value.is_empty() {
            "x-client-certificate-verified"
        } else {
            value
        }
    }

    pub fn mtls_fingerprint_header(&self) -> &str {
        let value = self.mtls_fingerprint_header.trim();
        if value.is_empty() {
            "x-client-certificate-sha256"
        } else {
            value
        }
    }

    pub fn mtls_subject_dn_header(&self) -> &str {
        let value = self.mtls_subject_dn_header.trim();
        if value.is_empty() {
            "x-client-certificate-subject"
        } else {
            value
        }
    }

    pub fn mtls_subject_alt_names_header(&self) -> &str {
        let value = self.mtls_subject_alt_names_header.trim();
        if value.is_empty() {
            "x-client-certificate-san"
        } else {
            value
        }
    }

    pub fn validate(&self) -> Result<()> {
        self.gateway_service_core_id()?;
        if let Some(resolution) = &self.gateway_service_resolution {
            let gateway_service_id = self.gateway_service_core_id()?.ok_or_else(|| {
                anyhow::anyhow!(
                    "http.notify_auth.gateway_service_resolution requires gateway_service_did"
                )
            })?;
            resolution
                .validate_shape(&gateway_service_id, arkret_canonical::Timestamp::now())
                .context("http.notify_auth.gateway_service_resolution is invalid")?;
            if resolution.service_kind != arkret_wire::ServiceKind::PushGateway.as_str() {
                bail!(
                    "http.notify_auth.gateway_service_resolution must bind service_kind push_gateway"
                );
            }
            if resolution.normalized_did_document.id.as_str()
                != self.gateway_service_did.as_deref().unwrap_or_default()
            {
                bail!(
                    "http.notify_auth.gateway_service_resolution DID must equal gateway_service_did"
                );
            }
        }
        for (did, principal) in &self.service_principals {
            arkret_wire::DidCoreId::new(did.clone()).with_context(
                || "http.notify_auth.service_principals keys must be service core ids",
            )?;
            principal.validate(did)?;
        }
        if !self.service_principals.is_empty()
            && (!self.enabled() || self.replay_window_seconds < 61)
        {
            bail!(
                "signed service principals require gateway_service_did and replay_window_seconds >= 61"
            );
        }
        self.nonce_store.validate(self.replay_window_seconds)?;
        if self.production_mode {
            self.validate_production_mode()?;
        }
        Ok(())
    }

    pub fn replay_window_seconds(&self) -> u64 {
        self.replay_window_seconds
    }

    fn validate_production_mode(&self) -> Result<()> {
        if !self.enabled() {
            bail!(
                "http.notify_auth.production_mode requires authentication; configure service_principals or signed access"
            );
        }
        if self.gateway_service_did.is_none() {
            bail!("http.notify_auth.production_mode requires http.notify_auth.gateway_service_did");
        }
        if self.gateway_service_resolution.is_none() {
            bail!("http.notify_auth.production_mode requires gateway_service_resolution");
        }
        if self.service_principals.is_empty() {
            bail!(
                "http.notify_auth.production_mode requires at least one configured service_principal"
            );
        }
        for (did, principal) in &self.service_principals {
            if principal.allow_plaintext_metadata {
                let kind = principal
                    .service_kind
                    .as_deref()
                    .map(str::trim)
                    .filter(|value| !value.is_empty());
                let Some(kind) = kind else {
                    bail!(
                        "http.notify_auth.production_mode requires service_principals.{did}.service_kind when allow_plaintext_metadata is true"
                    );
                };
                if !is_plaintext_eligible_service_kind(kind) {
                    bail!(
                        "http.notify_auth.production_mode rejects allow_plaintext_metadata for service_kind `{kind}` on service_principals.{did}"
                    );
                }
            }
        }
        Ok(())
    }
}

/// Caller `service_kind` values that are allowed to send plaintext
/// metadata (sender/realm/strand names, DID literals, etc.).
///
/// Active service kinds — kept in sync with `ak.profile.*` artifacts in
/// the principal services. New kinds must be reviewed for whether they
/// can legitimately read/forward plaintext bound to a user identity.
pub fn is_plaintext_eligible_service_kind(kind: &str) -> bool {
    matches!(kind.trim().to_ascii_lowercase().as_str(), "station")
}

impl Default for NotifyAuthConfig {
    fn default() -> Self {
        Self {
            gateway_service_did: None,
            gateway_service_resolution: None,
            mtls_verified_header: "x-client-certificate-verified".to_owned(),
            mtls_fingerprint_header: "x-client-certificate-sha256".to_owned(),
            mtls_subject_dn_header: "x-client-certificate-subject".to_owned(),
            mtls_subject_alt_names_header: "x-client-certificate-san".to_owned(),
            production_mode: false,
            service_principals: HashMap::new(),
            nonce_store: NotifyNonceStoreConfig::default(),
            replay_window_seconds: 300,
        }
    }
}

#[cfg_attr(test, derive(PartialEq))]
#[derive(Debug, Clone, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct NotifyNonceStoreConfig {
    pub backend: String,
    pub redis_url: Option<String>,
    pub key_prefix: String,
    /// Transport replay checks always fail closed.
    pub redis_failure_policy: String,
}

impl Default for NotifyNonceStoreConfig {
    fn default() -> Self {
        Self {
            backend: "memory".to_owned(),
            redis_url: None,
            key_prefix: "floria".to_owned(),
            redis_failure_policy: "strict".to_owned(),
        }
    }
}

impl NotifyNonceStoreConfig {
    pub fn backend_kind(&self) -> &str {
        super::trimmed_or(&self.backend, "memory")
    }

    pub fn key_prefix(&self) -> &str {
        super::trimmed_or(&self.key_prefix, "floria")
    }

    pub fn failure_policy(&self) -> &str {
        super::trimmed_or(&self.redis_failure_policy, "strict")
    }

    pub fn validate(&self, replay_window_seconds: u64) -> Result<()> {
        match self.backend_kind() {
            "memory" => {}
            "redis" => {
                if replay_window_seconds == 0 {
                    bail!(
                        "http.notify_auth.nonce_store.backend=redis requires http.notify_auth.replay_window_seconds > 0"
                    );
                }
                if self
                    .redis_url
                    .as_deref()
                    .map(str::trim)
                    .is_none_or(|value| value.is_empty())
                {
                    bail!("http.notify_auth.nonce_store.redis_url is required when backend=redis");
                }
            }
            backend => {
                bail!(
                    "http.notify_auth.nonce_store.backend must be one of: memory, redis; got `{backend}`"
                );
            }
        }
        match self.failure_policy() {
            "strict" => {}
            other => {
                bail!(
                    "http.notify_auth.nonce_store.redis_failure_policy must be strict; got `{other}`"
                );
            }
        }
        Ok(())
    }
}

#[derive(Clone, Debug, PartialEq, Deserialize)]
#[serde(try_from = "String")]
pub struct ServiceEndpoint(reqwest::Url);

impl TryFrom<String> for ServiceEndpoint {
    type Error = &'static str;

    fn try_from(raw: String) -> Result<Self, Self::Error> {
        let url = reqwest::Url::parse(&raw).map_err(|_| "invalid service_endpoint")?;
        if !matches!(url.scheme(), "http" | "https")
            || !url.username().is_empty()
            || url.password().is_some()
            || url.query().is_some()
            || url.fragment().is_some()
        {
            return Err("service_endpoint requires an HTTP(S) origin and optional base path");
        }
        Ok(Self(url))
    }
}

impl ServiceEndpoint {
    pub(crate) fn matches(&self, target: &str) -> bool {
        let Ok(url) = reqwest::Url::parse(target) else {
            return false;
        };
        let base = self.0.path().trim_end_matches('/');
        url.origin() == self.0.origin()
            && url.username().is_empty()
            && url.password().is_none()
            && url.fragment().is_none()
            && url
                .path()
                .strip_prefix(base)
                .is_some_and(|tail| tail.is_empty() || tail.starts_with('/'))
    }
}

#[test]
fn service_endpoint_matches_only_same_origin_and_complete_path_segments() {
    for path in ["", "/push", "/push/"] {
        let endpoint = ServiceEndpoint::try_from(format!("https://push.example{path}")).unwrap();
        assert!(endpoint.matches("https://PUSH.example:443/push/notify?x=1"));
        assert!(endpoint.matches("https://push.example/push"));
        for bad in [
            "https://push.example.other/push",
            "https://push.example:444/push",
            "http://push.example/push",
            "https://user@push.example/push",
        ] {
            assert!(!endpoint.matches(bad));
        }
        if !path.is_empty() {
            assert!(!endpoint.matches("https://push.example/push-other"));
            assert!(!endpoint.matches("https://push.example/push/../else"));
        }
    }
    assert!(ServiceEndpoint::try_from("https://push.example/?q".to_owned()).is_err());
}

#[cfg_attr(test, derive(PartialEq))]
#[derive(Default, Clone, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct NotifyServicePrincipalConfig {
    pub service_kind: Option<String>,
    pub allow_plaintext_metadata: bool,
    pub signature_verification_method: Option<String>,
    pub signature_public_key_hex: Option<String>,
    pub require_mtls: bool,
    #[serde(default, deserialize_with = "string_or_vec")]
    pub mtls_cert_fingerprints: Vec<String>,
    /// Expected client-certificate Subject DN (exact, case-insensitive
    /// after whitespace normalisation). Set this when the reverse
    /// proxy can pass through the verified subject DN — it binds the
    /// cert to a specific issuer/subject so a fingerprint reuse on a
    /// different cert under the same trust root is still rejected.
    pub mtls_subject_dn: Option<String>,
    /// Subject Alternative Names that the verified client certificate
    /// is required to advertise. Each entry must appear in the SAN
    /// list passed by the reverse proxy. This is the typical hook
    /// for binding a service DID (`uri:did:web:sync.example.com`) to
    /// a particular cert.
    #[serde(default, deserialize_with = "string_or_vec")]
    pub mtls_subject_alt_names: Vec<String>,
    pub service_endpoint: Option<ServiceEndpoint>,
}

impl fmt::Debug for NotifyServicePrincipalConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("NotifyServicePrincipalConfig")
            .field("service_kind", &self.service_kind)
            .field("allow_plaintext_metadata", &self.allow_plaintext_metadata)
            .field(
                "signature_verification_method",
                &self.signature_verification_method,
            )
            .field("signature_public_key_hex", &self.signature_public_key_hex)
            .field("require_mtls", &self.require_mtls)
            .field("mtls_cert_fingerprints", &self.mtls_cert_fingerprints)
            .field("mtls_subject_dn", &self.mtls_subject_dn)
            .field("mtls_subject_alt_names", &self.mtls_subject_alt_names)
            .field("service_endpoint", &self.service_endpoint)
            .finish()
    }
}

impl NotifyServicePrincipalConfig {
    fn validate(&self, did: &str) -> Result<()> {
        match (
            self.signature_verification_method.as_deref(),
            self.signature_public_key_hex.as_deref(),
        ) {
            (Some(_), Some(public_key_hex)) => {
                let bytes = hex::decode(public_key_hex).with_context(|| {
                    format!(
                        "http.notify_auth.service_principals.{did}.signature_public_key_hex must be hex"
                    )
                })?;
                if bytes.len() != 32 {
                    bail!(
                        "http.notify_auth.service_principals.{did}.signature_public_key_hex must encode 32 bytes"
                    );
                }
            }
            _ => {
                bail!(
                    "http.notify_auth.service_principals.{did} must set both signature_verification_method and signature_public_key_hex"
                );
            }
        }
        if self.require_mtls
            && self
                .mtls_cert_fingerprints
                .iter()
                .any(|value| value.trim().is_empty())
        {
            bail!(
                "http.notify_auth.service_principals.{did}.mtls_cert_fingerprints must not contain empty values"
            );
        }
        Ok(())
    }
}
