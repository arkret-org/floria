use std::sync::Arc;
use std::time::{Duration, Instant};

use arkret_models_integration::{
    AgentEventRouting, PushGatewaySubmissionOutcome, PushNotificationEnvelope,
    PushNotifyReasonCode, classify_agent_event_kind, validate_push_notify_contract_shape,
};
use salvo::http::header::{HeaderName, HeaderValue};
use salvo::http::{ParseError, StatusCode};
use salvo::prelude::*;
use uuid::Uuid;

use super::MAX_REQUEST_SIZE;
use super::metrics::finish_error;
use crate::audit::AuditEvent;
use crate::auth::authenticate_notify_request;
use crate::models::{DeviceExt, PushNotifyHttpResponse};
use crate::{AppState, metrics as app_metrics};

mod helpers;
mod validation;

#[cfg(test)]
mod tests;

pub(super) use helpers::idempotency_cache_key;
use helpers::{
    finish_standard_notify_json, notify_rate_limit_checks, optional_owned_string,
    record_rejected_devices_audit_or_finish, record_required_audit_event, rejected_device,
    request_hash, resolve_idempotency_key,
};
use validation::{
    BLIND_PROFILE_PLAINTEXT_REASON, notification_has_visible_metadata, validate_notification_contract,
    validate_plaintext_identity_metadata,
};

use crate::retry_queue::{Decision, RetryEnvelope, RetryQueue, Submission};

/// Round 4 — `reason_code=historical_only` short-circuits coland's
/// diagnostic replay. floria MUST NOT fan the request out a second
/// time; it answers 200 with one duplicate gateway outcome per input
/// device and no provider retries. The wire constant comes from the SDK.
const HISTORICAL_ONLY_REASON: &str = arkret_wire::ReasonCode::HISTORICAL_ONLY;

fn push_target_id(notification: &PushNotificationEnvelope) -> arkret_wire::PushTargetId {
    notification
        .push_target_id
        .clone()
        .expect("validated notify request has a push_target_id")
}

fn no_fanout_outcomes(
    notification: &PushNotificationEnvelope,
) -> Vec<PushGatewaySubmissionOutcome> {
    notification
        .devices
        .iter()
        .map(|device| PushGatewaySubmissionOutcome::duplicate(device.device_id.clone()))
        .collect()
}

fn duration_millis(duration: Duration) -> u64 {
    duration.as_millis().clamp(1, u64::MAX as u128) as u64
}

fn no_fanout_response(
    request_id: &str,
    notification: &PushNotificationEnvelope,
) -> PushNotifyHttpResponse {
    let outcomes = no_fanout_outcomes(notification);
    PushNotifyHttpResponse::new(request_id, push_target_id(notification), outcomes)
}

#[handler]
pub(super) async fn notify_method_not_allowed(res: &mut Response) {
    let _ = res.add_header(
        HeaderName::from_static("allow"),
        HeaderValue::from_static("POST"),
        true,
    );
    finish_error(
        res,
        StatusCode::METHOD_NOT_ALLOWED,
        arkret_wire::error_codes::ErrorCode::METHOD_NOT_ALLOWED,
        "method not allowed",
        None,
        None,
        Instant::now(),
    );
}

#[handler]
pub(super) async fn notify(req: &mut Request, depot: &mut Depot, res: &mut Response) {
    let started = Instant::now();
    let _inflight = app_metrics::track_inflight("V1NotifyHandler");

    let span = tracing::info_span!(
        "notify",
        request_id = tracing::field::Empty,
        caller = tracing::field::Empty,
        provider = tracing::field::Empty,
        outcome = tracing::field::Empty,
    );
    let _entered = span.enter();

    let state = match depot.get_typed::<Arc<AppState>>() {
        Ok(state) => state.clone(),
        Err(_) => {
            finish_error(
                res,
                StatusCode::INTERNAL_SERVER_ERROR,
                arkret_wire::error_codes::ErrorCode::INTERNAL_ERROR,
                "application state missing",
                None,
                None,
                started,
            );
            return;
        }
    };
    let request_id = Uuid::new_v4().to_string();
    span.record("request_id", tracing::field::display(&request_id));

    let body = match req.payload_with_max_size(MAX_REQUEST_SIZE).await {
        Ok(bytes) => bytes.to_vec(),
        Err(ParseError::PayloadTooLarge) => {
            finish_error(
                res,
                StatusCode::PAYLOAD_TOO_LARGE,
                arkret_wire::error_codes::ErrorCode::PAYLOAD_TOO_LARGE,
                "request body exceeds 512 KiB",
                None,
                Some(&request_id),
                started,
            );
            return;
        }
        Err(error) => {
            tracing::warn!(error = %error, "failed to read request body");
            finish_error(
                res,
                StatusCode::BAD_REQUEST,
                arkret_wire::error_codes::ErrorCode::SCHEMA_VIOLATION,
                "failed to read request body",
                None,
                Some(&request_id),
                started,
            );
            return;
        }
    };
    let caller = match authenticate_notify_request(
        req,
        body.as_ref(),
        &state.notify_auth,
        state.notify_nonce_store.as_ref(),
        &request_id,
    )
    .await
    {
        Ok(caller) => {
            span.record(
                "caller",
                tracing::field::display(
                    caller
                        .origin_id
                        .as_ref()
                        .map(arkret_wire::DidCoreId::as_str)
                        .unwrap_or("anonymous"),
                ),
            );
            caller
        }
        Err(error) => {
            finish_error(
                res,
                error.status,
                error.code,
                &error.message,
                None,
                Some(&request_id),
                started,
            );
            return;
        }
    };

    let request =
        match serde_json::from_slice::<arkret_models_integration::PushNotifyRequestBody>(&body) {
            Ok(request) => request,
            Err(error) => {
                tracing::warn!(error = %error, "expected Arkret push notify request body");
                finish_error(
                    res,
                    StatusCode::BAD_REQUEST,
                    arkret_wire::error_codes::ErrorCode::SCHEMA_VIOLATION,
                    "expected Arkret push notify request body",
                    None,
                    Some(&request_id),
                    started,
                );
                return;
            }
        };
    // `push-notifications.md` §5.1: `operation_id` is determined by the URL path
    // (operationId `ak.edge.push.command.notify.v1`) and is no longer a body
    // field, so there is nothing to validate here.
    if let Err(message) = validate_push_notify_contract_shape(&request) {
        finish_error(
            res,
            StatusCode::BAD_REQUEST,
            arkret_wire::error_codes::ErrorCode::SCHEMA_VIOLATION,
            &message,
            None,
            Some(&request_id),
            started,
        );
        return;
    }
    let idempotency_key = match resolve_idempotency_key(req) {
        Ok(idempotency_key) => idempotency_key,
        Err(message) => {
            finish_error(
                res,
                StatusCode::BAD_REQUEST,
                arkret_wire::error_codes::ErrorCode::SCHEMA_VIOLATION,
                &message,
                None,
                Some(&request_id),
                started,
            );
            return;
        }
    };

    let Some(source) = caller.origin_id.as_ref() else {
        finish_error(
            res,
            StatusCode::UNAUTHORIZED,
            arkret_wire::error_codes::ErrorCode::UNAUTHENTICATED,
            "push registration lookup requires an authenticated source service",
            None,
            Some(&request_id),
            started,
        );
        return;
    };
    let Some(queue) = &state.notify_retry_queue else {
        unavailable(res, &request_id, started);
        return;
    };
    let Ok(canonical) = serde_json::from_slice::<serde_json::Value>(&body)
        .map_err(anyhow::Error::from)
        .and_then(|v| Ok(arkret_canonical::canonical::canonical_json_bytes(&v)?))
    else {
        finish_error(
            res,
            StatusCode::BAD_REQUEST,
            arkret_wire::error_codes::ErrorCode::SCHEMA_VIOLATION,
            "invalid canonical push request",
            None,
            Some(&request_id),
            started,
        );
        return;
    };
    let key_hash = idempotency_cache_key(&idempotency_key);
    let destination = caller
        .destination_id
        .as_ref()
        .map(|id| id.as_str())
        .unwrap_or(&state.public_base_url);
    let submission = Submission {
        key: request_hash(
            format!("ak.edge.push.command.notify.v1\0{source}\0{destination}\0{key_hash}")
                .as_bytes(),
        ),
        key_hash,
        fingerprint: request_hash(&canonical),
    };
    let receipt = Receipt {
        queue,
        submission,
        request_id: &request_id,
        started,
    };
    if receipt.resolve(None, res).await {
        return;
    }
    match request.reason_code.as_ref().map(|reason| reason.as_str()) {
        None => {}
        Some(value) if value == HISTORICAL_ONLY_REASON => {
            tracing::info!(
                request_id = %request_id,
                "answering 200 no-fanout ack for reason_code=historical_only"
            );
            let response = no_fanout_response(&request_id, &request.notification);
            receipt.resolve(Some((response, Vec::new())), res).await;
            return;
        }
        Some(_) => {
            finish_error(
                res,
                StatusCode::BAD_REQUEST,
                arkret_wire::error_codes::ErrorCode::SCHEMA_VIOLATION,
                "reason_code is only valid as `historical_only` on /push/notify",
                None,
                Some(&request_id),
                started,
            );
            return;
        }
    }
    // Route registered Personal Agent event kinds without provider fanout.
    //
    // The SDK classifies Agent event kinds. Floria does not
    // surface any of them onto user-device push by default:
    //
    //   * `ak.self.agent.{pause, resume, deactivate}` — durable lifecycle. Silently consumed: 200
    //     OK + zero fanout. Current lifecycle and participation admission are evaluated by the
    //     upstream Sync / notification service before it constructs this closed push envelope.
    //   * `ak.agent.{action_request, action_approve, action_reject}` — actor-private. Dropped: 200
    //     OK + zero fanout. A future opt-in subscription gate may upgrade specific kinds onto a
    //     dedicated agent-runtime endpoint, but until that mechanism exists the default is drop.
    //
    // Either case answers 200 so the caller's pipeline advances, with
    // one duplicate gateway outcome per input device and no new route takeover.
    if let Some(kind) = request.event_kind.as_deref()
        && let Some(routing) = classify_agent_event_kind(kind.trim())
    {
        match routing {
            AgentEventRouting::DurableLifecycle => {
                tracing::info!(
                    request_id = %request_id,
                    event_kind = %kind,
                    "answering 200 no-fanout ack: durable agent lifecycle \
                     event silently consumed (current lifecycle and participation \
                     admission remain upstream)"
                );
            }
            AgentEventRouting::ActorPrivateDrop => {
                tracing::info!(
                    request_id = %request_id,
                    event_kind = %kind,
                    "answering 200 no-fanout ack: actor_private agent event \
                     dropped by default (no controller-private subscription \
                     mechanism wired up yet)"
                );
            }
        }
        let response = no_fanout_response(&request_id, &request.notification);
        receipt.resolve(Some((response, Vec::new())), res).await;
        return;
    }
    // Any other `event_kind` string falls through — floria does not
    // gate non-agent kinds at this layer.
    // Round 4 — route `ak.audit.policy_access{access_kind=
    // e2ee_late_recovery}` to the audit pipeline, NOT to push. floria
    // writes the audit event first, then acks 200 so the caller's
    // pipeline advances. It does not do push fanout for this shape.
    if let Some(audit_envelope) = request.audit_envelope.as_ref() {
        let access_kind = audit_envelope.access_kind.trim();
        if access_kind.is_empty() {
            finish_error(
                res,
                StatusCode::BAD_REQUEST,
                arkret_wire::error_codes::ErrorCode::SCHEMA_VIOLATION,
                "audit_envelope.access_kind must be a non-empty string",
                None,
                Some(&request_id),
                started,
            );
            return;
        }
        let late_recovery_original_event_id = optional_owned_string(
            audit_envelope
                .late_recovery_original_event_id
                .as_ref()
                .map(arkret_wire::EventId::as_str),
        );
        if access_kind == "e2ee_late_recovery" && late_recovery_original_event_id.is_none() {
            finish_error(
                res,
                StatusCode::BAD_REQUEST,
                arkret_wire::error_codes::ErrorCode::SCHEMA_VIOLATION,
                "audit_envelope.late_recovery_original_event_id is required for e2ee_late_recovery",
                None,
                Some(&request_id),
                started,
            );
            return;
        }
        let audit_event = AuditEvent::PolicyAccess {
            request_id: request_id.clone(),
            origin_id: caller.origin_id.clone(),
            destination_id: caller.destination_id.clone(),
            access_kind: access_kind.to_owned(),
        };
        if let Err(message) = record_required_audit_event(&state, &audit_event).await {
            tracing::error!(
                request_id = %request_id,
                error = %message,
                "failed to write policy_access audit event"
            );
            finish_error(
                res,
                StatusCode::SERVICE_UNAVAILABLE,
                arkret_wire::error_codes::ErrorCode::TEMPORARILY_UNAVAILABLE,
                &message,
                None,
                Some(&request_id),
                started,
            );
            return;
        }
        tracing::info!(
            request_id = %request_id,
            access_kind = %access_kind,
            "answering 200 audit-pipeline ack after audit sink write; SKIPPING push fanout"
        );
        let response = no_fanout_response(&request_id, &request.notification);
        receipt.resolve(Some((response, Vec::new())), res).await;
        return;
    }
    let notification = request.notification;
    let mut registrations = Vec::with_capacity(notification.devices.len());
    for device in &notification.devices {
        match state
            .resolve_registration(source, &push_target_id(&notification), &device.device_id)
            .await
        {
            Ok(registration) => registrations.push(registration),
            Err(error) => {
                tracing::error!(%error, "durable registration lookup failed");
                finish_error(
                    res,
                    StatusCode::SERVICE_UNAVAILABLE,
                    arkret_wire::error_codes::ErrorCode::TEMPORARILY_UNAVAILABLE,
                    "push registration store unavailable",
                    None,
                    Some(&request_id),
                    started,
                );
                return;
            }
        }
    }

    match validate_notification_contract(&notification, &caller) {
        Ok(()) => {}
        // T4.3 — blind profile + plaintext metadata is a precondition
        // violation, not an authorization failure: the caller could
        // still have the right credentials, the request just can't
        // be carried by the blind profile they're scoped to.
        Err(message) if message.starts_with(BLIND_PROFILE_PLAINTEXT_REASON) => {
            finish_error(
                res,
                StatusCode::PRECONDITION_FAILED,
                arkret_wire::error_codes::ErrorCode::FAILED_PRECONDITION,
                &message,
                None,
                Some(&request_id),
                started,
            );
            return;
        }
        Err(message) if message.starts_with("caller is not authorized") => {
            finish_error(
                res,
                StatusCode::FORBIDDEN,
                arkret_wire::error_codes::ErrorCode::CAPABILITY_DENIED,
                &message,
                None,
                Some(&request_id),
                started,
            );
            return;
        }
        Err(message) => {
            finish_error(
                res,
                StatusCode::BAD_REQUEST,
                arkret_wire::error_codes::ErrorCode::SCHEMA_VIOLATION,
                &message,
                None,
                Some(&request_id),
                started,
            );
            return;
        }
    }

    if let Err(message) = validate_plaintext_identity_metadata(&notification, &caller) {
        // T4.3 — same reasoning: surface `failed_precondition` when
        // the failure is "wrong profile", and `capability_denied`
        // when the caller lacks the credential entirely.
        let (status, code) = if message.starts_with(BLIND_PROFILE_PLAINTEXT_REASON) {
            (
                StatusCode::PRECONDITION_FAILED,
                arkret_wire::error_codes::ErrorCode::FAILED_PRECONDITION,
            )
        } else {
            (
                StatusCode::FORBIDDEN,
                arkret_wire::error_codes::ErrorCode::CAPABILITY_DENIED,
            )
        };
        finish_error(
            res,
            status,
            code,
            &message,
            None,
            Some(&request_id),
            started,
        );
        return;
    }

    app_metrics::notification_received();

    if notification.devices.is_empty() {
        finish_error(
            res,
            StatusCode::BAD_REQUEST,
            arkret_wire::error_codes::ErrorCode::SCHEMA_VIOLATION,
            "no devices in notification",
            None,
            Some(&request_id),
            started,
        );
        return;
    }

    if let Some(rate_limiter) = state.notify_rate_limiter.as_ref() {
        let checks =
            notify_rate_limit_checks(req, &state, &registrations, caller.origin_id.as_ref());
        if let Err(rejection) = rate_limiter.check_many_async(&checks).await {
            app_metrics::notify_rate_limit_reject(rejection.scope);
            tracing::warn!(
                request_id = %request_id,
                scope = rejection.scope,
                subject = %rejection.subject,
                limit = rejection.limit,
                retry_after_secs = rejection.retry_after.as_secs(),
                "rejecting /notify request due to rate limit"
            );
            let outcomes = notification
                .devices
                .iter()
                .map(|device| {
                    PushGatewaySubmissionOutcome::rejected(
                        device.device_id.clone(),
                        PushNotifyReasonCode::RateLimited,
                        Some(duration_millis(rejection.retry_after)),
                    )
                })
                .collect();
            let response = PushNotifyHttpResponse::new(
                request_id.clone(),
                push_target_id(&notification),
                outcomes,
            );

            receipt.resolve(Some((response, Vec::new())), res).await;
            return;
        }
    }

    let mut outcomes = Vec::with_capacity(notification.devices.len());
    let mut jobs = Vec::new();
    let visible_request =
        caller.allow_plaintext_metadata && notification_has_visible_metadata(&notification);
    let mut rejected = Vec::new();
    let mut template = notification.clone();
    template.devices.clear();
    for (route, registration) in notification.devices.iter().zip(&registrations) {
        let id = route.device_id.clone();
        let Some(device) = registration else {
            outcomes.push(PushGatewaySubmissionOutcome::rejected(
                id,
                PushNotifyReasonCode::PushTargetUnknown,
                None,
            ));
            continue;
        };
        let app = device.app_id().unwrap_or_default();
        let providers = state.registry.find_pushkins(app);
        let reason = if app.is_empty() || device.push_key().is_none_or(str::is_empty) {
            Some(PushNotifyReasonCode::PushTokenInvalid)
        } else if (visible_request && !device.visible_notification_opt_in())
            || providers.len() != 1
        {
            Some(PushNotifyReasonCode::UnsupportedProfile)
        } else {
            None
        };
        if let Some(reason) = reason {
            rejected.push(rejected_device(device, device.push_key()));
            outcomes.push(PushGatewaySubmissionOutcome::rejected(id, reason, None));
            continue;
        }
        let provider = providers[0].name();
        app_metrics::device_push_received();
        app_metrics::pushkin_selected(provider);
        let mut job = RetryEnvelope::new(
            &request_id,
            provider,
            source.clone(),
            PushNotificationEnvelope {
                devices: vec![route.clone()],
                ..template.clone()
            },
            Duration::ZERO,
            "",
        )
        .with_attempt(0);
        job.bucket_seconds = state.provider_timing_bucket.as_secs();
        job.registration_id = device.registration_id.to_string();
        job.allow_plaintext_metadata =
            caller.allow_plaintext_metadata && device.visible_notification_opt_in;
        jobs.push(job);
        outcomes.push(PushGatewaySubmissionOutcome::accepted(id));
    }
    if !record_rejected_devices_audit_or_finish(
        &state,
        &request_id,
        &caller,
        &notification,
        &rejected,
        res,
        started,
    )
    .await
    {
        return;
    }
    let response =
        PushNotifyHttpResponse::new(request_id.clone(), push_target_id(&notification), outcomes);
    receipt.resolve(Some((response, jobs)), res).await;
}

struct Receipt<'a> {
    queue: &'a Arc<RetryQueue>,
    submission: Submission,
    request_id: &'a str,
    started: Instant,
}

impl Receipt<'_> {
    // A miss is only a hint. Commit always rechecks the complete identity.
    async fn resolve(
        &self,
        plan: Option<(PushNotifyHttpResponse, Vec<RetryEnvelope>)>,
        res: &mut Response,
    ) -> bool {
        let response = match self.queue.decide(&self.submission, plan).await {
            Ok(Decision::Miss) => return false,
            Ok(Decision::Committed(response)) => {
                app_metrics::notify_dedup_lookup("miss");
                app_metrics::notify_delivery_outcomes(
                    response.accepted(),
                    response.body.outcomes.len() - response.accepted(),
                    0,
                    0,
                );
                response
            }
            Ok(Decision::Replay(response)) => {
                app_metrics::notify_dedup_lookup("hit");
                app_metrics::notify_request_cache_hit();
                response
            }
            Ok(Decision::Conflict) => {
                app_metrics::notify_dedup_lookup("conflict");
                finish_error(
                    res,
                    StatusCode::CONFLICT,
                    arkret_wire::error_codes::ErrorCode::DUPLICATE_CONFLICT,
                    "same idempotency key maps to different canonical request body",
                    None,
                    Some(self.request_id),
                    self.started,
                );
                return true;
            }
            Err(error) => {
                tracing::error!(%error,"notify receipt unavailable");
                unavailable(res, self.request_id, self.started);
                return true;
            }
        };
        finish_standard_notify_json(res, StatusCode::OK, &response, self.started);
        true
    }
}

fn unavailable(res: &mut Response, id: &str, started: Instant) {
    finish_error(
        res,
        StatusCode::SERVICE_UNAVAILABLE,
        arkret_wire::error_codes::ErrorCode::TEMPORARILY_UNAVAILABLE,
        "gateway takeover unavailable; retry with the original request key",
        None,
        Some(id),
        started,
    );
}
