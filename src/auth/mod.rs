use std::sync::Arc;

use arkret_wire::DidCoreId;
use salvo::http::StatusCode;
use salvo::prelude::Request;

use crate::config::{NotifyAuthConfig, NotifyServicePrincipalConfig};
use crate::nonce_store::NonceStore;

mod bearer;
mod helpers;
mod mtls;
mod signature;

#[cfg(test)]
mod tests;

pub use bearer::bearer_token_sha256_hex;
pub(crate) use bearer::{BearerState, bearer_state};
use helpers::{optional_header, reject_query_string_auth};
pub use helpers::{redact_url_credentials, signature_public_key_hex};
use mtls::{verify_destination_id, verify_mtls_profile, verify_principal_service_kind};
use signature::{verify_message_signature, verify_nonce_freshness};

pub const SOURCE_SERVICE_ID_HEADER: &str = "source-service-id";
pub const DESTINATION_SERVICE_ID_HEADER: &str = "destination-service-id";

#[derive(Debug, Clone)]
pub struct AuthenticatedNotifyCaller {
    /// Stable identity of the authenticated origin service.
    pub origin_id: Option<DidCoreId>,
    /// Stable destination service identity parsed from the transport header.
    pub destination_id: Option<DidCoreId>,
    /// Whether this caller is gated for the visible-notification
    /// profile (`ak.profile.push_gateway.visible_notification.v1`).
    ///
    /// Set ONLY when the principal has both `allow_plaintext_metadata`
    /// flipped on AND a `service_kind` that is on the plaintext-eligible
    /// allow-list (see [`crate::config::is_plaintext_eligible_service_kind`]).
    pub allow_plaintext_metadata: bool,
}

#[derive(Debug)]
pub struct AuthFailure {
    pub status: StatusCode,
    pub code: &'static str,
    pub message: String,
}

pub async fn authenticate_notify_request(
    req: &Request,
    body: &[u8],
    auth: &NotifyAuthConfig,
    nonce_store: Option<&Arc<NonceStore>>,
    request_id: &str,
) -> Result<AuthenticatedNotifyCaller, AuthFailure> {
    reject_query_string_auth(req)?;

    let origin_id = optional_header(req, SOURCE_SERVICE_ID_HEADER)
        .map(DidCoreId::new)
        .transpose()
        .map_err(|_| AuthFailure {
            status: StatusCode::BAD_REQUEST,
            code: arkret_wire::error_codes::ErrorCode::SCHEMA_VIOLATION,
            message: "Source-Service-ID must be a service core id".to_owned(),
        })?;

    if let Some(origin_id) = origin_id.as_ref()
        && let Some(principal) = auth.service_principals.get(origin_id.as_str())
    {
        verify_principal_service_kind(principal, origin_id, request_id)?;
        let destination_id = verify_destination_id(req, auth, origin_id, request_id)?;
        if let Some(expected_endpoint) = principal.service_endpoint.as_deref() {
            let target_uri = helpers::target_uri(req)?;
            if !target_uri.starts_with(expected_endpoint) {
                tracing::warn!(
                    request_id,
                    origin_id = %origin_id,
                    expected_service_endpoint = %expected_endpoint,
                    target_uri = %target_uri,
                    "rejecting /notify request that does not match configured service endpoint"
                );
                return Err(AuthFailure {
                    status: StatusCode::FORBIDDEN,
                    code: arkret_wire::error_codes::ErrorCode::CAPABILITY_DENIED,
                    message: "origin service endpoint does not match configured service binding"
                        .to_owned(),
                });
            }
        }
        let signed = verify_message_signature(req, body, principal, origin_id, request_id)?;
        verify_mtls_profile(req, auth, principal, origin_id, request_id)?;
        verify_nonce_freshness(&signed, nonce_store, origin_id, request_id).await?;

        let allow_plaintext =
            principal.allow_plaintext_metadata && principal_is_plaintext_eligible(principal);
        return Ok(AuthenticatedNotifyCaller {
            origin_id: Some(origin_id.clone()),
            destination_id,
            allow_plaintext_metadata: allow_plaintext,
        });
    }

    Err(AuthFailure {
        status: StatusCode::UNAUTHORIZED,
        code: arkret_wire::ErrorCode::UNAUTHENTICATED,
        message: "a configured source service principal is required".to_owned(),
    })
}

pub async fn authenticate_registration_handoff_request(
    req: &Request,
    body: &[u8],
    auth: &NotifyAuthConfig,
    nonce_store: Option<&Arc<NonceStore>>,
    request_id: &str,
) -> Result<AuthenticatedNotifyCaller, AuthFailure> {
    let caller = authenticate_notify_request(req, body, auth, nonce_store, request_id).await?;
    if caller.origin_id.is_none() || caller.destination_id.is_none() {
        return Err(AuthFailure {
            status: StatusCode::FORBIDDEN,
            code: arkret_wire::error_codes::ErrorCode::CAPABILITY_DENIED,
            message: "registration handoff requires exact source and destination service ids"
                .to_owned(),
        });
    }
    Ok(caller)
}

fn principal_is_plaintext_eligible(principal: &NotifyServicePrincipalConfig) -> bool {
    let Some(kind) = principal
        .service_kind
        .as_deref()
        .map(str::trim)
        .filter(|value| !value.is_empty())
    else {
        return false;
    };
    crate::config::is_plaintext_eligible_service_kind(kind)
}
