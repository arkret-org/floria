use std::sync::Arc;

use arkret_wire::{
    Did, DidCoreId, OperationBindingPair, ProfileId, ServiceKind, ServiceOperationId,
    operation_bundle_descriptor,
};
use salvo::http::StatusCode;
use salvo::prelude::*;
use serde_json::{Map, json};

use super::MAX_REQUEST_SIZE;
use super::metrics::render_problem;
use crate::AppState;
use crate::config::NotifyAuthConfig;

pub(super) const REGISTRATION_HANDOFF_BUNDLE_ID: &str =
    arkret_wire::OperationBundleDescriptor::PUSH_GATEWAY_REGISTRATION_HANDOFF_V1;

const HANDOFF_BINDINGS: [OperationBindingPair; 2] = [
    super::registration_handoff::OPERATION_BINDING,
    super::service_resolution::OPERATION_BINDING,
];

/// FLORIA-01 — `GET /_arkret/describe` MUST emit the canonical
/// `ServiceDescribe` (`arkret_models_discovery::ServiceDescribe` = `ServiceDescribe`)
/// defined by `service-describe.schema.json`, not a push-gateway-private
/// shape. The push-private matrix (provider list, auth modes, dedup,
/// rate-limit scopes, operation id) lives under the canonical
/// `limits`/`supported_features`/`authentication_metadata` fields and `x_floria_*`
/// extension keys — never as bespoke top-level fields. The product's
/// private describe surface stays on `/_floria/*`.
fn floria_service_did(auth: &NotifyAuthConfig) -> arkret_wire::Result<Did> {
    let raw = auth.gateway_service_did.clone().ok_or_else(|| {
        arkret_wire::WireError::Protocol(
            "http.notify_auth.gateway_service_did is required for ServiceDescribe".to_owned(),
        )
    })?;
    Ok(Did::new(raw)?)
}

fn floria_service_identity(
    state: &AppState,
) -> arkret_wire::Result<(DidCoreId, arkret_models_identity::ResolutionCommitment)> {
    let auth = &state.notify_auth;
    let did = floria_service_did(auth)?;
    let service_id = arkret_wire::project_did_to_core_id(&did)?;
    let resolution = state.gateway_service_resolution.as_deref().ok_or_else(|| {
        arkret_wire::WireError::Protocol(
            "authenticated gateway service resolution is not configured".to_owned(),
        )
    })?;
    let boundary = resolution.method_history_evidence.boundary();
    Ok((
        service_id,
        arkret_models_identity::ResolutionCommitment {
            did,
            method_history_head: boundary.to_method_history_head.clone(),
            version_id: boundary.to_version_id.clone(),
        },
    ))
}

#[handler]
pub(super) async fn describe(req: &mut Request, depot: &mut Depot, res: &mut Response) {
    if let Some(requested_kind) = req.query::<String>("service_kind")
        && requested_kind != ServiceKind::PushGateway.as_str()
    {
        render_problem(
            res,
            StatusCode::BAD_REQUEST,
            arkret_wire::Problem::from_code(
                arkret_wire::error_codes::ErrorCode::PARAM_INVALID,
                format!(
                    "service_kind `{requested_kind}` is not served by {}",
                    ServiceKind::PushGateway.as_str()
                ),
            )
            .with_instance(arkret_wire::new_prefixed_uuid7("ak:request:")),
        );
        return;
    }
    let Ok(state) = depot.get_typed::<Arc<AppState>>() else {
        render_problem(
            res,
            StatusCode::INTERNAL_SERVER_ERROR,
            arkret_wire::Problem::from_code(
                arkret_wire::error_codes::ErrorCode::INTERNAL_ERROR,
                "application state missing",
            )
            .with_instance(arkret_wire::new_prefixed_uuid7("ak:request:")),
        );
        return;
    };

    let auth = &state.notify_auth;

    let dedup_backend = state
        .notify_retry_queue
        .as_ref()
        .map(|deduplicator| deduplicator.backend_name());
    let rate_limit_window_seconds = state
        .notify_rate_limiter
        .as_ref()
        .map(|limiter| limiter.config().window_seconds.max(1));
    let rate_limit_scopes = state
        .notify_rate_limiter
        .as_ref()
        .map(|limiter| describe_rate_limit_scopes(limiter.config()))
        .unwrap_or_default();

    // T6.1 — floria has no cotest verifier wired in, so the push gateway
    // profile is self-claimed only and `verified_profiles` is always
    // empty. The `development_mode=true => verified_profiles=[]`
    // invariant (validated by `ServiceDescribe::validate`) is trivially
    // upheld.
    let development_mode = !auth.production_mode;
    let verified_profiles: Vec<arkret_models_discovery::VerifiedProfileEntry> = Vec::new();

    let supported_profiles = describe_supported_profiles(auth);
    let auth_modes = describe_auth_modes(auth);
    let plaintext_class = describe_plaintext_visibility(auth);

    // Push-gateway-private matrix folded into the canonical `limits`
    // object as floria extension keys (`x_floria_*`). The schema permits
    // an arbitrary `limits` object; receivers that only understand
    // canonical fields ignore the extensions, while floria-aware clients
    // recover the provider matrix, dedup config and rate-limit scopes.
    let mut limits = Map::new();
    limits.insert("max_request_size_bytes".to_owned(), json!(MAX_REQUEST_SIZE));
    limits.insert(
        "x_floria_operation_id".to_owned(),
        json!(ServiceOperationId::EDGE_PUSH_COMMAND_NOTIFY_V1),
    );
    limits.insert(
        "x_floria_supported_providers".to_owned(),
        json!(state.registry.provider_names()),
    );
    limits.insert(
        "x_floria_plaintext_visibility_class".to_owned(),
        json!(plaintext_class),
    );
    limits.insert("x_floria_auth_modes".to_owned(), json!(auth_modes));
    if let Some(backend) = dedup_backend {
        limits.insert("x_floria_dedup_backend".to_owned(), json!(backend));
    }
    if dedup_backend.is_some() {
        limits.insert("x_floria_dedup_ttl_seconds".to_owned(), json!(86400));
    }
    limits.insert(
        "x_floria_rate_limit_window_seconds".to_owned(),
        json!(rate_limit_window_seconds),
    );
    limits.insert(
        "x_floria_rate_limit_scopes".to_owned(),
        json!(rate_limit_scopes),
    );
    // The floria-specific mode list rides in the `x_*`-only `extra` map.
    let mut authentication_metadata = arkret_models_discovery::AuthenticationMetadata::minimal();
    authentication_metadata
        .extra
        .insert("x_floria_auth_modes".to_owned(), json!(auth_modes))
        .expect("x_floria_auth_modes is a valid extension key");

    let plaintext_visibility = if plaintext_class == "service-gated" {
        arkret_models_discovery::PlaintextVisibility {
            max_visibility: Some(arkret_models_discovery::PlaintextMaxVisibility::DerivedPlaintext),
            notes: Some(
                "service-gated visible-notification plaintext; per-service allowlisted".to_owned(),
            ),
            ..arkret_models_discovery::PlaintextVisibility::default()
        }
    } else {
        arkret_models_discovery::PlaintextVisibility::none()
    };

    let Ok((service_id, service_resolution)) = floria_service_identity(state) else {
        render_problem(
            res,
            StatusCode::INTERNAL_SERVER_ERROR,
            arkret_wire::Problem::from_code(
                arkret_wire::ErrorCode::INTERNAL_ERROR,
                "gateway service resolution is not configured",
            )
            .with_instance(arkret_wire::new_prefixed_uuid7("ak:request:")),
        );
        return;
    };
    let mut supported_operation_bundles =
        vec![arkret_wire::OperationBundleDescriptor::PUSH_GATEWAY_HTTP_NOTIFY_V1.to_owned()];
    if let Some(bundle) = registration_handoff_bundle_if_ready(
        state.registration_handoff.is_some() && state.gateway_service_resolution.is_some(),
        &HANDOFF_BINDINGS,
    ) {
        supported_operation_bundles.push(bundle.to_owned());
    }

    let trust_domain = match state.trust_domain.clone() {
        Some(trust_domain) => trust_domain,
        None if development_mode => arkret_wire::TrustDomainId::new("ak:trust_domain:floria-dev")
            .expect("static dev trust domain is well-formed"),
        None => {
            render_problem(
                res,
                StatusCode::INTERNAL_SERVER_ERROR,
                arkret_wire::Problem::from_code(
                    arkret_wire::error_codes::ErrorCode::INTERNAL_ERROR,
                    "deployment trust_domain is not configured",
                )
                .with_instance(arkret_wire::new_prefixed_uuid7("ak:request:")),
            );
            return;
        }
    };
    let rate_limit_policy = describe_rate_limit_policy(state);

    let body = arkret_models_discovery::ServiceDescribe {
        service_id,
        service_resolution,
        trust_domain,
        service_kind: arkret_wire::ServiceKind::PushGateway,
        protocol_version: arkret_models_discovery::ServiceProtocolVersion::V1,
        supported_profiles: supported_profiles.iter().map(|p| p.to_string()).collect(),
        profile_bindings: Default::default(),
        supported_operation_bundles,
        transport_bindings: vec![arkret_models_discovery::TransportBinding::HttpJson {
            base_url: state.public_base_url.clone(),
            extension_profile_required: (),
        }],
        supported_features: vec![arkret_wire::FeatureDescriptor::NOTIFICATIONS_V1.to_owned()],
        // A push gateway claims no Calendar profile, so it advertises no
        // executable TZDB release set. `service-describe.schema.json` requires
        // this field only for a service that claims one.
        calendar_tzdb_versions: Vec::new(),
        authentication_metadata,
        limits: arkret_models_discovery::ServerLimits {
            blob_max_bytes: None,
            unreferenced_blob_ttl_ms: None,
            resumable_upload_incomplete_ttl_ms: None,
            resumable_upload_max_bytes: None,
            resumable_upload_min_chunk_bytes: None,
            signal_session_max_ttl_ms: None,
            extensions: limits.into_iter().collect(),
        },
        plaintext_visibility,
        receive_policy_constraints: None,
        verified_profiles,
        interop_surfaces: vec![],
        development_mode,
        rate_limit_policy,
        egress_network_policy: Some(
            arkret_models_discovery::EgressNetworkPolicy::deny_private_defaults(),
        ),
        resource_kinds: vec![],
        invite_addressing: None,
        extensions: Default::default(),
    };

    debug_assert!(
        body.validate().is_ok(),
        "floria ServiceDescribe must satisfy schema cross-field invariants"
    );

    res.status_code(StatusCode::OK);
    res.render(Json(body));
}

fn registration_handoff_bundle_if_ready(
    resources_ready: bool,
    installed_handler_bindings: &[OperationBindingPair],
) -> Option<&'static str> {
    if !resources_ready {
        return None;
    }
    let bundle = operation_bundle_descriptor(REGISTRATION_HANDOFF_BUNDLE_ID)?;
    if bundle.service_kind != ServiceKind::PushGateway
        || !bundle
            .members
            .iter()
            .all(|member| installed_handler_bindings.contains(member))
    {
        return None;
    }
    Some(bundle.operation_bundle_id)
}

/// Profiles the gateway actually supports and gates on, in claim order.
/// The base profile and its mandatory blind-wakeup baseline are always
/// present; the visible-notification profile is added only when a
/// plaintext-eligible service surface is configured (matching the
/// internal `allow_plaintext_metadata` gate in `notify.rs`).
pub(super) fn describe_supported_profiles(auth: &NotifyAuthConfig) -> Vec<&'static str> {
    let mut profiles = vec![
        ProfileId::PUSH_GATEWAY_V1,
        ProfileId::PUSH_GATEWAY_BLIND_WAKEUP_V1,
    ];
    if describe_plaintext_visibility(auth) == "service-gated" {
        profiles.push(ProfileId::PUSH_GATEWAY_VISIBLE_NOTIFICATION_V1);
    }
    profiles
}

pub(super) fn describe_plaintext_visibility(auth: &NotifyAuthConfig) -> &'static str {
    if !auth.plaintext_metadata_service_ids.is_empty()
        || auth
            .service_principals
            .values()
            .any(|principal| principal.allow_plaintext_metadata)
    {
        "service-gated"
    } else {
        "blind-wakeup-only"
    }
}

pub(super) fn describe_auth_modes(auth: &NotifyAuthConfig) -> Vec<&'static str> {
    if !auth.enabled() {
        return vec!["anonymous"];
    }

    let mut modes = Vec::new();
    if !auth.production_mode
        && (!auth.bearer_tokens.is_empty()
            || !auth.bearer_token_hashes.is_empty()
            || auth.service_principals.values().any(|principal| {
                !principal.bearer_tokens.is_empty() || !principal.bearer_token_hashes.is_empty()
            }))
    {
        modes.push("bearer");
    }
    if auth.require_message_signatures
        || auth.service_principals.values().any(|principal| {
            principal.signature_verification_method.is_some()
                && principal.signature_public_key_hex.is_some()
        })
    {
        modes.push("http-message-signature");
    }
    if auth
        .service_principals
        .values()
        .any(|principal| principal.require_mtls)
    {
        modes.push("mtls");
    }
    if !auth.trusted_service_ids.is_empty() || auth.gateway_service_did.is_some() {
        modes.push("service-id");
    }
    modes.sort_unstable();
    modes.dedup();
    modes
}

pub(super) fn describe_rate_limit_scopes(
    config: &crate::config::NotifyRateLimitConfig,
) -> Vec<&'static str> {
    let mut scopes = Vec::new();
    if config.per_origin_service.is_some_and(|limit| limit > 0) {
        scopes.push("origin_service");
    }
    if config.per_app_id.is_some_and(|limit| limit > 0) {
        scopes.push("app_id");
    }
    if config.per_provider.is_some_and(|limit| limit > 0) {
        scopes.push("provider");
    }
    if config.per_push_key_hash.is_some_and(|limit| limit > 0) {
        scopes.push("push_key_hash");
    }
    if config.per_endpoint.is_some_and(|limit| limit > 0) {
        scopes.push("endpoint");
    }
    scopes
}

fn describe_rate_limit_policy(state: &AppState) -> arkret_models_discovery::RateLimitPolicy {
    let Some(limiter) = state.notify_rate_limiter.as_ref() else {
        return arkret_models_discovery::RateLimitPolicy::unspecified();
    };
    let config = limiter.config();
    let window_ms = config.window_seconds.max(1).saturating_mul(1000);
    let mut entries = Vec::new();
    for (scope, limit) in [
        ("origin_service", config.per_origin_service),
        ("app_id", config.per_app_id),
        ("provider", config.per_provider),
        ("push_key_hash", config.per_push_key_hash),
        ("endpoint", config.per_endpoint),
    ] {
        if let Some(limit) = limit.filter(|limit| *limit > 0) {
            entries.push(arkret_models_discovery::RateLimitEntry {
                endpoint: Some("/_arkret/edge/push/notify".to_owned()),
                operation_id: Some(ServiceOperationId::EDGE_PUSH_COMMAND_NOTIFY_V1.to_owned()),
                rate_limit_scope: arkret_models_discovery::RateLimitScope::Single(scope.to_owned()),
                window_ms: Some(window_ms),
                max_request_count: Some(u32::try_from(limit).unwrap_or(u32::MAX)),
                ..arkret_models_discovery::RateLimitEntry::default()
            });
        }
    }
    if entries.is_empty() {
        arkret_models_discovery::RateLimitPolicy::unspecified()
    } else {
        arkret_models_discovery::RateLimitPolicy {
            policy_tag: "1".to_owned(),
            entries,
            ..arkret_models_discovery::RateLimitPolicy::default()
        }
    }
}

pub(super) fn supports_http_operation(state: &AppState, operation: ServiceOperationId) -> bool {
    match operation {
        ServiceOperationId::ServerReadDescribeV1 | ServiceOperationId::EdgePushCommandNotifyV1 => {
            true
        }
        ServiceOperationId::EdgePushRegistrationCommandApplyV1 => {
            registration_handoff_bundle_if_ready(
                state.registration_handoff.is_some() && state.gateway_service_resolution.is_some(),
                &HANDOFF_BINDINGS,
            )
            .is_some()
        }
        ServiceOperationId::OpenServiceResolutionResourceGetV1 => {
            state.gateway_service_resolution.is_some()
        }
        _ => false,
    }
}

#[cfg(test)]
mod capability_tests {
    use super::*;

    #[test]
    fn registration_handoff_advertisement_requires_store_and_all_generated_members() {
        assert_eq!(
            registration_handoff_bundle_if_ready(true, &HANDOFF_BINDINGS),
            Some(REGISTRATION_HANDOFF_BUNDLE_ID)
        );
        for binding in HANDOFF_BINDINGS {
            assert_eq!(registration_handoff_bundle_if_ready(true, &[binding]), None);
        }
        assert_eq!(
            registration_handoff_bundle_if_ready(false, &HANDOFF_BINDINGS),
            None
        );
    }
}
