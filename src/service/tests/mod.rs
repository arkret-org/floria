use std::collections::HashMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use arkret_push::PushNotificationEnvelope;
use async_trait::async_trait;
use salvo::test::ResponseExt;
use serde_json::{Value, json};
use tokio::time::sleep;

use super::*;
use crate::config::{NotifyAuthConfig, NotifyRateLimitConfig};
use crate::error::DispatchError;
use crate::models::{NotificationContext, RejectedDevice};
use crate::pushkin::{AppMatcher, ConcurrencyGate, Pushkin, PushkinRegistry};
use crate::rate_limit::NotifyRateLimiter;
use crate::registrations::GatewayRegistration;
use crate::test_fixtures::test_gateway_service_resolution;

mod agent_routing;
mod auth;
mod basics;
mod dedup;
mod delivery;
mod internal;
mod rate_limit;
mod registration_handoff;
mod sanitizer;

#[derive(Debug, Clone)]
pub(super) enum TestBehavior {
    Accept,
    Reject,
    RemoteError,
    TemporaryError,
    InternalError,
    SlowAccept,
}

pub(super) struct TestPushkin {
    matcher: AppMatcher,
    gate: Option<ConcurrencyGate>,
    behavior: TestBehavior,
    pub(super) calls: Arc<AtomicUsize>,
}

impl TestPushkin {
    pub(super) fn new(name: &str, behavior: TestBehavior) -> Self {
        Self {
            matcher: AppMatcher::new(name.to_owned()).unwrap(),
            gate: None,
            behavior,
            calls: Arc::new(AtomicUsize::new(0)),
        }
    }

    pub(super) fn with_limit(name: &str, behavior: TestBehavior, limit: usize) -> Self {
        Self {
            matcher: AppMatcher::new(name.to_owned()).unwrap(),
            gate: Some(ConcurrencyGate::new(limit)),
            behavior,
            calls: Arc::new(AtomicUsize::new(0)),
        }
    }
}

#[async_trait]
impl Pushkin for TestPushkin {
    fn name(&self) -> &str {
        self.matcher.name()
    }

    fn handles_app_id(&self, app_id: &str) -> bool {
        self.matcher.handles_app_id(app_id)
    }

    async fn dispatch_notification(
        &self,
        _notification: &PushNotificationEnvelope,
        _device: &GatewayRegistration,
        _context: &NotificationContext,
    ) -> Result<crate::pushkin::DispatchOutcome, DispatchError> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        let _permit = self
            .gate
            .as_ref()
            .map(|gate| gate.acquire(self.name()))
            .transpose()?;

        match self.behavior {
            TestBehavior::Accept => Ok(crate::pushkin::DispatchOutcome::Accepted),
            TestBehavior::Reject => Ok(crate::pushkin::DispatchOutcome::InvalidRegistration),
            TestBehavior::RemoteError => Err(DispatchError::remote("synthetic remote failure")),
            TestBehavior::TemporaryError => Err(DispatchError::temporary(
                "synthetic temporary failure",
                Some(Duration::from_secs(7)),
            )),
            TestBehavior::InternalError => {
                Err(DispatchError::internal("synthetic internal failure"))
            }
            TestBehavior::SlowAccept => {
                sleep(Duration::from_millis(100)).await;
                Ok(crate::pushkin::DispatchOutcome::Accepted)
            }
        }
    }
}

pub(super) fn test_service(pushkins: Vec<(&str, Arc<dyn Pushkin>)>) -> Service {
    let registry = PushkinRegistry::new(
        pushkins
            .into_iter()
            .map(|(name, pushkin)| (name.to_owned(), pushkin))
            .collect::<HashMap<_, _>>(),
    );
    let mut state = AppState::new(Arc::new(registry));
    state.notify_nonce_store = Some(Arc::new(crate::nonce_store::NonceStore::memory(
        std::time::Duration::from_secs(300),
    )));
    state.notify_auth = notify_auth_config();
    state.notify_retry_queue = Some(Arc::new(crate::retry_queue::RetryQueue::memory(
        Default::default(),
    )));
    state.registrations = Arc::new(crate::registrations::test_support::directory());
    Service::new(build_router(Arc::new(state)))
}

pub(super) fn test_service_with_rate_limits(
    pushkins: Vec<(&str, Arc<dyn Pushkin>)>,
    notify_rate_limits: NotifyRateLimitConfig,
) -> Service {
    let registry = PushkinRegistry::new(
        pushkins
            .into_iter()
            .map(|(name, pushkin)| (name.to_owned(), pushkin))
            .collect::<HashMap<_, _>>(),
    );
    let mut state = AppState::new(Arc::new(registry));
    state.notify_rate_limiter = Some(Arc::new(NotifyRateLimiter::new(notify_rate_limits)));
    state.notify_nonce_store = Some(Arc::new(crate::nonce_store::NonceStore::memory(
        std::time::Duration::from_secs(300),
    )));
    state.notify_auth = notify_auth_config();
    state.notify_retry_queue = Some(Arc::new(crate::retry_queue::RetryQueue::memory(
        Default::default(),
    )));
    state.registrations = Arc::new(crate::registrations::test_support::directory());
    Service::new(build_router(Arc::new(state)))
}

pub(super) fn test_service_with_auth(
    pushkins: Vec<(&str, Arc<dyn Pushkin>)>,
    mut notify_auth: NotifyAuthConfig,
) -> Service {
    let registry = PushkinRegistry::new(
        pushkins
            .into_iter()
            .map(|(name, pushkin)| (name.to_owned(), pushkin))
            .collect::<HashMap<_, _>>(),
    );
    let mut state = AppState::new(Arc::new(registry));
    if notify_auth.gateway_service_did.as_deref() == Some("did:web:push.example.com") {
        state.trust_domain =
            Some(arkret_wire::TrustDomainId::new("ak:trust_domain:fixture").unwrap());
        let resolution = test_gateway_service_resolution();
        notify_auth.gateway_service_resolution = Some(resolution.clone());
        state.public_base_url = "https://push.example.com/".to_owned();
        state.gateway_service_resolution = Some(Arc::new(resolution));
    }
    state.notify_nonce_store = Some(Arc::new(crate::nonce_store::NonceStore::memory(
        std::time::Duration::from_secs(300),
    )));
    state.notify_auth = notify_auth;
    state.notify_retry_queue = Some(Arc::new(crate::retry_queue::RetryQueue::memory(
        Default::default(),
    )));
    state.registrations = Arc::new(crate::registrations::test_support::directory());
    Service::new(build_router(Arc::new(state)))
}

pub(super) fn describe_test_service(pushkins: Vec<(&str, Arc<dyn Pushkin>)>) -> Service {
    let notify_auth = NotifyAuthConfig {
        gateway_service_did: Some("did:web:push.example.com".to_owned()),
        ..Default::default()
    };
    test_service_with_auth(pushkins, notify_auth)
}

pub(super) fn notify_auth_config() -> NotifyAuthConfig {
    let mut config = restricted_notify_auth_config();
    config
        .service_principals
        .values_mut()
        .next()
        .unwrap()
        .allow_plaintext_metadata = true;
    config
}

pub(super) fn restricted_notify_auth_config() -> NotifyAuthConfig {
    let mut config = production_notify_auth_config();
    config.production_mode = false;
    config
}

pub(super) fn production_notify_auth_config() -> NotifyAuthConfig {
    use crate::config::NotifyServicePrincipalConfig;
    let mut config = NotifyAuthConfig {
        gateway_service_did: Some("did:web:push.example.com".to_owned()),
        gateway_service_resolution: Some(test_gateway_service_resolution()),
        production_mode: true,
        ..Default::default()
    };
    let principal = NotifyServicePrincipalConfig {
        signature_verification_method: Some("did:web:sync.example.com#push".to_owned()),
        signature_public_key_hex: Some(hex::encode(
            ed25519_dalek::SigningKey::from_bytes(&[1; 32])
                .verifying_key()
                .as_bytes(),
        )),
        service_kind: Some("station".to_owned()),
        ..Default::default()
    };
    config
        .service_principals
        .insert("ak:did_core:web:sync.example.com".to_owned(), principal);
    config
}

pub(super) fn payload(devices: Vec<Value>) -> Value {
    // The push notify endpoint schema keeps transport fields (operation / origin_id /
    // destination_id / idempotency_key) ride HTTP headers, not the
    // body. Gateway-internal routing ids (realm_id / strand_id / ...) live
    // under notification.route_tokens.
    json!({
            "route_tokens": {
                "realm_route_token": "realm_route_token_000000001"
            },
            "push_target_id": "ak:pseudonym:push:kosc9iQ4gVct1OB-b6X364WIFIsJFVbVzn7BMBs1sm8",
            "wakeup_kind": "message",

            "push_hint": "new_message",
            "devices": devices
    })
}

pub(super) fn visible_payload(devices: Vec<Value>) -> Value {
    let mut body = payload(devices);
    body["event_id"] = json!("ak:event:AfUeGRE3CFApB-5spxARHjovex9S5j5RWL8mAUSkpOMS");
    body["message_id"] = json!("ak:message:AevYtAp_mjd9pPNtsNoiquL8rnoJUC0S0gYtV6_SwmD1");
    body["strand_id"] = json!("ak:strand:AZfy3leHQNK3ezr_x4HPHq09HrnS3Eb6wM-IwyFH8fQD");
    body["realm_id"] = json!("ak:realm:AYZQCyAMEvY_8vHSQUIly6vISE8zV9kwLHkd17skJdyW");
    body["sender_actor_id"] = json!(arkret_wire::ActorId::account(arkret_wire::AccountId::new(
        "ak:did_core:web:alice.example".parse().unwrap(),
        "ak:did_core:web:station.example".parse().unwrap()
    )));
    body["strand_title"] = json!("Engineering");
    body["sender_actor_display_name"] = json!("Alice");
    body
}

pub(super) fn with_idempotency_key(mut request_body: Value, idempotency_key: &str) -> Value {
    request_body["idempotency_key"] = Value::String(idempotency_key.to_owned());
    request_body
}

pub(super) fn with_operation(mut request_body: Value, operation: &str) -> Value {
    request_body["operation"] = Value::String(operation.to_owned());
    request_body
}

pub(super) fn device(app_id: &str, push_key: &str) -> Value {
    use std::hash::{DefaultHasher, Hash, Hasher};

    let mut hasher = DefaultHasher::new();
    // Each Tokio test owns its calling thread and its registration identity.
    std::thread::current().id().hash(&mut hasher);
    (app_id, push_key).hash(&mut hasher);
    let suffix = hasher.finish() & 0x0000_ffff_ffff_ffff;
    crate::registrations::test_support::device(
        app_id,
        push_key,
        &format!("ak:device:0196419b-0000-7000-8000-{suffix:012x}"),
    )
}

pub(super) fn rejected(app_id: Option<&str>, push_key: &str) -> RejectedDevice {
    RejectedDevice::new(app_id, push_key)
}

async fn assert_problem_reason(
    response: &mut Response,
    status: StatusCode,
    code: &str,
    reason: &str,
) -> Value {
    assert_eq!(response.status_code, Some(status));
    let body = response.take_json::<Value>().await.unwrap();
    assert_eq!(body["status"], status.as_u16());
    assert_eq!(body["type"], format!("https://arkret.org/problems/{code}"));
    assert_eq!(body["reason_code"], reason);
    body
}

pub(super) async fn assert_notify_error<T: ResponseExt + ?Sized>(
    response: &mut T,
    code: &str,
    expect_request_id: bool,
) -> Value {
    let body = response.take_json::<Value>().await.unwrap();
    assert_eq!(
        body["type"],
        json!(format!("https://arkret.org/problems/{code}"))
    );
    assert!(body["status"].as_u64().is_some_and(|status| status >= 400));
    assert!(
        body["detail"]
            .as_str()
            .is_some_and(|detail| !detail.is_empty())
    );
    match (expect_request_id, body.get("instance")) {
        (true, Some(Value::String(request_id))) => assert!(!request_id.is_empty()),
        (true, _) => panic!("expected instance in problem response"),
        (false, None) => {}
        (false, Some(Value::Null)) => {}
        (false, Some(_)) => panic!("did not expect instance in problem response"),
    }
    // Preserve the older assertion helper projection for detailed tests while
    // validating the actual wire object above as RFC 9457.
    let core = ["type", "title", "status", "detail", "instance"];
    let details = body
        .as_object()
        .into_iter()
        .flat_map(|object| object.iter())
        .filter(|(key, _)| !core.contains(&key.as_str()))
        .map(|(key, value)| (key.clone(), value.clone()))
        .collect::<serde_json::Map<_, _>>();
    json!({
        "ok": false,
        "error": {
            "code": code,
            "message": body["detail"].clone(),
            "details": details,
        },
        "request_id": body.get("instance").cloned().unwrap_or(Value::Null),
    })
}

pub(super) async fn assert_notify_ok<T: ResponseExt + ?Sized>(
    response: &mut T,
    rejected_devices: Vec<RejectedDevice>,
) {
    let body = response
        .take_json::<arkret_push::PushNotifyResponseBody>()
        .await
        .unwrap();
    assert_eq!(
        body.push_target_id.as_str(),
        "ak:pseudonym:push:kosc9iQ4gVct1OB-b6X364WIFIsJFVbVzn7BMBs1sm8"
    );
    assert!(!body.outcomes.is_empty());
    assert_eq!(
        body.outcomes
            .iter()
            .filter(|outcome| {
                outcome.gateway_status == arkret_push::PushNotifyGatewayStatus::Rejected
            })
            .count(),
        rejected_devices.len()
    );
    let unique_registration_handles = body
        .outcomes
        .iter()
        .map(|outcome| outcome.push_registration_handle.as_str())
        .collect::<std::collections::HashSet<_>>();
    assert_eq!(unique_registration_handles.len(), body.outcomes.len());
    let encoded = serde_json::to_string(&body).unwrap();
    for rejected in rejected_devices {
        assert!(!encoded.contains(&rejected.push_key));
    }
    assert!(!encoded.contains("provider_retries"));
    assert!(!encoded.contains("delivery_receipts"));
}

#[path = "../../../tests/support/signed_notify.rs"]
mod signed_notify;
use signed_notify::authenticated_notify_request;
