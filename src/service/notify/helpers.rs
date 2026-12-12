use std::collections::HashSet;
use std::sync::Arc;
use std::time::Instant;

use arkret_models_integration::{PushNotificationEnvelope, PushRegistrationRecord};
use salvo::http::StatusCode;
use salvo::prelude::*;

use super::super::metrics::{finish_error, finish_json};
use crate::audit::AuditEvent;
use crate::auth::AuthenticatedNotifyCaller;
use crate::models::{DeviceExt, PushNotifyHttpResponse, RejectedDevice, redact_push_token};
use crate::rate_limit::NotifyRateLimitCheck;
use crate::{AppState, metrics as app_metrics};

pub(super) fn resolve_idempotency_key(req: &Request) -> Result<String, String> {
    req.header::<String>("idempotency-key")
        .filter(|value| !value.trim().is_empty())
        .ok_or_else(|| "Idempotency-Key header is required and must not be empty".to_owned())
}

pub(super) fn notify_rate_limit_checks(
    req: &Request,
    state: &AppState,
    registrations: &[Option<PushRegistrationRecord>],
    origin_id: Option<&arkret_wire::DidCoreId>,
) -> Vec<NotifyRateLimitCheck> {
    let Some(rate_limiter) = state.notify_rate_limiter.as_ref() else {
        return vec![];
    };
    let config = rate_limiter.config();
    let mut checks = Vec::new();

    if let Some(limit) = config.per_origin_service.filter(|limit| *limit > 0) {
        let subject = origin_id
            .map(arkret_wire::DidCoreId::as_str)
            .unwrap_or("anonymous")
            .to_owned();
        checks.push(NotifyRateLimitCheck {
            scope: "origin_service",
            subject,
            limit,
            units: 1,
        });
    }

    if let Some(limit) = config.per_app_id.filter(|limit| *limit > 0) {
        let app_ids = registrations
            .iter()
            .flatten()
            .filter_map(DeviceExt::app_id)
            .collect::<HashSet<_>>();
        checks.extend(app_ids.into_iter().map(|app_id| NotifyRateLimitCheck {
            scope: "app_id",
            subject: app_id.to_owned(),
            limit,
            units: 1,
        }));
    }

    if let Some(limit) = config.per_push_key_hash.filter(|limit| *limit > 0) {
        let tenant = origin_id
            .map(arkret_wire::DidCoreId::as_str)
            .unwrap_or("anonymous");
        let push_key_hashes = registrations
            .iter()
            .flatten()
            .map(|device| device.redacted_push_key())
            .collect::<HashSet<_>>();
        checks.extend(
            push_key_hashes
                .into_iter()
                .map(|push_key_hash| NotifyRateLimitCheck {
                    scope: "push_key_hash",
                    subject: tenant_push_key_rate_limit_subject(tenant, &push_key_hash),
                    limit,
                    units: 1,
                }),
        );
    }

    if let Some(limit) = config.per_endpoint.filter(|limit| *limit > 0) {
        checks.push(NotifyRateLimitCheck {
            scope: "endpoint",
            subject: req.uri().path().to_owned(),
            limit,
            units: 1,
        });
    }

    if let Some(limit) = config.per_provider.filter(|limit| *limit > 0) {
        let providers = registrations
            .iter()
            .flatten()
            .flat_map(|device| {
                device
                    .app_id()
                    .into_iter()
                    .flat_map(|app_id| state.registry.find_pushkins(app_id))
                    .map(|pushkin| pushkin.name().to_owned())
            })
            .collect::<HashSet<_>>();
        checks.extend(providers.into_iter().map(|provider| NotifyRateLimitCheck {
            scope: "provider",
            subject: provider,
            limit,
            units: 1,
        }));
    }

    checks
}

fn tenant_push_key_rate_limit_subject(tenant: &str, push_key_hash: &str) -> String {
    request_hash(
        format!(
            "push-key-rate-limit\0{}:{tenant}\0{push_key_hash}",
            tenant.len()
        )
        .as_bytes(),
    )
}

pub(super) fn optional_owned_string(value: Option<&str>) -> Option<String> {
    value
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .map(ToOwned::to_owned)
}

fn audit_event_type(event: &AuditEvent) -> &'static str {
    match event {
        AuditEvent::PolicyAccess { .. } => "policy_access",
        AuditEvent::RejectedDevices { .. } => "rejected_devices",
    }
}

pub(super) async fn record_required_audit_event(
    state: &Arc<AppState>,
    event: &AuditEvent,
) -> Result<(), String> {
    let event_type = audit_event_type(event);
    let Some(sink) = state.audit_sink.as_ref() else {
        app_metrics::audit_divert(event_type, "unconfigured");
        return Err("audit sink is not configured".to_owned());
    };
    match sink.record(event).await {
        Ok(()) => {
            app_metrics::audit_divert(event_type, "success");
            Ok(())
        }
        Err(error) => {
            app_metrics::audit_divert(event_type, "failure");
            Err(error.to_string())
        }
    }
}

async fn record_rejected_devices_audit(
    state: &Arc<AppState>,
    request_id: &str,
    caller: &AuthenticatedNotifyCaller,
    _notification: &PushNotificationEnvelope,
    rejected: &[RejectedDevice],
) -> Result<(), String> {
    if rejected.is_empty() {
        return Ok(());
    }
    let Some(sink) = state.audit_sink.as_ref() else {
        app_metrics::audit_divert("rejected_devices", "unconfigured");
        return Ok(());
    };
    let event = AuditEvent::RejectedDevices {
        request_id: request_id.to_owned(),
        origin_id: caller.origin_id.clone(),
        devices: rejected.iter().map(rejected_device_for_audit).collect(),
    };
    match sink.record(&event).await {
        Ok(()) => {
            app_metrics::audit_divert("rejected_devices", "success");
            for device in rejected {
                app_metrics::audit_rejected_devices(device.reason_code.as_deref(), 1);
            }
            Ok(())
        }
        Err(error) => {
            app_metrics::audit_divert("rejected_devices", "failure");
            Err(error.to_string())
        }
    }
}

fn rejected_device_for_audit(device: &RejectedDevice) -> RejectedDevice {
    RejectedDevice {
        push_key: device.push_key.clone(),
        app_id: device.app_id.as_deref().map(redact_app_id_for_audit),
        reason_code: device.reason_code.clone(),
    }
}

fn redact_app_id_for_audit(app_id: &str) -> String {
    redact_push_token(app_id).replacen("pkh_", "apph_", 1)
}

pub(super) async fn record_rejected_devices_audit_or_finish(
    state: &Arc<AppState>,
    request_id: &str,
    caller: &AuthenticatedNotifyCaller,
    notification: &PushNotificationEnvelope,
    rejected: &[RejectedDevice],
    res: &mut Response,
    started: Instant,
) -> bool {
    if let Err(message) =
        record_rejected_devices_audit(state, request_id, caller, notification, rejected).await
    {
        tracing::error!(
            request_id = %request_id,
            error = %message,
            rejected = rejected.len(),
            "failed to write rejected-device audit event"
        );
        finish_error(
            res,
            StatusCode::SERVICE_UNAVAILABLE,
            arkret_wire::error_codes::ErrorCode::TEMPORARILY_UNAVAILABLE,
            &message,
            None,
            Some(request_id),
            started,
        );
        return false;
    }
    true
}

pub(super) fn finish_standard_notify_json(
    res: &mut Response,
    status: StatusCode,
    response: &PushNotifyHttpResponse,
    started: Instant,
) {
    finish_json(res, status, standard_notify_outcome(response), started);
}

fn standard_notify_outcome(
    response: &PushNotifyHttpResponse,
) -> arkret_models_integration::PushNotifyResponseBody {
    response.body.clone()
}

pub(super) fn rejected_device(
    device: &PushRegistrationRecord,
    push_key: Option<&str>,
) -> RejectedDevice {
    RejectedDevice::new(
        device.app_id(),
        push_key.or_else(|| device.push_key()).unwrap_or_default(),
    )
}

pub(super) fn request_hash(bytes: &[u8]) -> String {
    use blake2::{Blake2s256, Digest};
    hex::encode(Blake2s256::digest(bytes))
}

pub(in crate::service) fn idempotency_cache_key(idempotency_key: &str) -> String {
    request_hash(format!("idempotency-key\0{idempotency_key}").as_bytes())
}

#[cfg(test)]
mod tests {
    use super::tenant_push_key_rate_limit_subject;

    #[test]
    fn push_key_rate_limit_subject_is_tenant_scoped_and_opaque() {
        let token_hash = "pkh_0123456789abcdef";
        let first =
            tenant_push_key_rate_limit_subject("ak:did_core:web:station-a.example", token_hash);
        let second =
            tenant_push_key_rate_limit_subject("ak:did_core:web:station-b.example", token_hash);

        assert_ne!(first, second);
        assert!(!first.contains(token_hash));
        assert!(!second.contains(token_hash));
    }
}
