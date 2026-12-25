use std::fs;
use std::time::{SystemTime, UNIX_EPOCH};

use arkret_push::{PushCounts, PushRouteTokens};
use serde_json::json;

use super::*;
use crate::config::{AppConfig, Config};

fn device() -> GatewayRegistration {
    crate::pushkin::test_fixtures::device("com.example.web", "p256dh-key")
}

fn subscription_push_key(endpoint: &str) -> String {
    json!({
        "endpoint": endpoint,
        "keys": {
            "p256dh": "BH1HTeKM7-NwaLGHEqxeu2IamQaVVLkcsFHPIHmsCnqxcBHPQBprF41bEMOr3O1hUQ2jU1opNEm1F_lZV_sxMP8",
            "auth": "sBXU5_tIYz-5w7G2B25BEw"
        }
    })
    .to_string()
}

fn network_device(endpoint: &str) -> GatewayRegistration {
    crate::pushkin::test_fixtures::device("com.example.web", &subscription_push_key(endpoint))
}

fn pushkin_with_allowed_endpoints(allowed_endpoints: Option<Vec<GlobMatcher>>) -> WebpushPushkin {
    WebpushPushkin {
        matcher: AppMatcher::new("com.example.web".to_owned()).unwrap(),
        gate: ConcurrencyGate::new(1),
        connection_semaphore: Arc::new(Semaphore::new(1)),
        client: super::super::reqwest_support::build_reqwest_client(&Config::default(), "floria")
            .unwrap(),
        vapid_key: VapidKeyMaterial::from_signing_key(SigningKey::generate()),
        vapid_contact_email: "push@example.com".to_owned(),
        allowed_endpoints,
        ttl: DEFAULT_WEBPUSH_TTL_SECS,
    }
}

fn notification(_body: &str) -> PushNotificationEnvelope {
    PushNotificationEnvelope {
        strand_title: Some("Mission Control".to_owned()),
        realm_title: None,
        priority: Some("low".to_owned()),
        membership: None,
        sender_actor_display_name: Some("Major Tom".to_owned()),
        event_id: Some(
            arkret_wire::EventId::new("ak:event:AfUeGRE3CFApB-5spxARHjovex9S5j5RWL8mAUSkpOMS")
                .unwrap(),
        ),
        message_id: Some(
            arkret_wire::MessageId::new("ak:message:AevYtAp_mjd9pPNtsNoiquL8rnoJUC0S0gYtV6_SwmD1")
                .unwrap(),
        ),
        strand_id: Some(
            arkret_wire::StrandId::new("ak:strand:AZfy3leHQNK3ezr_x4HPHq09HrnS3Eb6wM-IwyFH8fQD")
                .unwrap(),
        ),
        route_tokens: Some(PushRouteTokens {
            realm_route_token: Some(
                arkret_push::PushRouteToken::new("realm_route_token_000000001").unwrap(),
            ),
            ..Default::default()
        }),
        user_is_target: Some(true),
        push_target_id: Some(
            arkret_wire::PushTargetId::new(
                "ak:pseudonym:push:kosc9iQ4gVct1OB-b6X364WIFIsJFVbVzn7BMBs1sm8",
            )
            .unwrap(),
        ),
        wakeup_kind: Some("message".to_owned()),
        push_hint: None,
        devices: vec![arkret_push::PushDeviceRoute {
            push_registration_handle: device().push_registration_handle,
        }],
        counts: Some(PushCounts {
            badge: Some(arkret_push::PushCountIndicator::Bucket("2-5".to_owned())),
            unread_increment_count: Some(2),
            missed_call: Some(arkret_push::PushCountIndicator::Present(true)),
        }),
        ..Default::default()
    }
}

#[test]
fn builds_webpush_payload() {
    let payload =
        WebpushPushkin::build_payload(&notification(&"x".repeat(MAX_BODY_LENGTH + 20)), &device());

    assert!(payload.get("client").is_none());
    // T4.3 — allowed blind-wakeup fields survive.
    assert_eq!(
        payload.get("push_target_id"),
        Some(&Value::String(
            "ak:pseudonym:push:kosc9iQ4gVct1OB-b6X364WIFIsJFVbVzn7BMBs1sm8".to_owned()
        ))
    );
    assert_eq!(
        payload.get("wakeup_kind"),
        Some(&Value::String("message".to_owned()))
    );
    // unread_increment_count travels as a bounded delta; badge is reduced
    // to a boolean unread indicator.
    assert_eq!(payload.get("unread_count"), Some(&Value::Number(5.into())));
    assert_eq!(payload.get("badge"), Some(&Value::Number(1.into())));

    // T4.3 — stable correlation identifiers are stripped.
    for forbidden in [
        "strand_id",
        "realm_id",
        // Both the renamed security id (`realm_id`) AND the
        // renamed container id (`space_id`) are off-wire — SDK
        // sanitizer covers both since spec 59ac1d4.
        "space_id",
        "effective_scope",
        "event_id",
        "message_id",
        "sender",
        "sender_actor_display_name",
        "strand_title",
        "realm_title",
        "content",
        "highlight_count",
        "missed_calls",
        "user_is_target",
    ] {
        assert!(
            payload.get(forbidden).is_none(),
            "forbidden field `{forbidden}` should not appear in webpush payload"
        );
    }
}

#[test]
fn build_payload_keeps_only_current_blind_fields() {
    let device = device();
    let payload = WebpushPushkin::build_payload(&notification("hello"), &device);
    assert!(payload.get("client").is_none());
    // T4.3 - event_id is no longer copied onto the wire. The
    // surviving routing hook is `push_target_id`.
    assert!(payload.get("event_id").is_none());
    assert_eq!(
        payload.get("push_target_id"),
        Some(&Value::String(
            "ak:pseudonym:push:kosc9iQ4gVct1OB-b6X364WIFIsJFVbVzn7BMBs1sm8".to_owned()
        ))
    );
}

#[test]
fn webpush_endpoint_rejects_query_string() {
    let error =
        WebpushPushkin::endpoint_domain("https://push.example.test/send?token=secret").unwrap_err();
    assert_eq!(
        error.to_string(),
        "invalid webpush endpoint: query string is not allowed"
    );
}

#[test]
fn webpush_endpoint_allowlist_matches_domain() {
    let patterns = vec![Glob::new("*.push.example.test").unwrap().compile_matcher()];

    assert!(!endpoint_allowed(None, "updates.push.example.test"));
    assert!(endpoint_allowed(
        Some(&patterns),
        "updates.push.example.test"
    ));
    assert!(!endpoint_allowed(Some(&patterns), "fcm.googleapis.com"));
}

fn dispatch_context() -> NotificationContext {
    NotificationContext {
        request_id: "test".to_owned(),
        start_time: Instant::now(),
        allow_plaintext_metadata: false,
    }
}

#[tokio::test]
async fn webpush_dispatch_blocks_private_endpoint_even_when_allowlisted() {
    let patterns = vec![Glob::new("*").unwrap().compile_matcher()];
    let pushkin = pushkin_with_allowed_endpoints(Some(patterns));
    let device = network_device("http://127.0.0.1/push");

    let error = pushkin
        .dispatch_notification(&notification("hello"), &device, &dispatch_context())
        .await
        .expect_err("a blocked endpoint must fail the dispatch, not report success");

    assert!(
        error.to_string().contains("egress policy"),
        "unexpected error: {error}"
    );
}

/// `allowed_endpoints` is fail-closed when unset (docs/en/configuration.md).
/// Withholding every push is intended; booking it as a delivered push is
/// not — the caller would see neither an error nor a rejected device.
#[tokio::test]
async fn webpush_dispatch_fails_when_the_endpoint_allowlist_is_unconfigured() {
    let pushkin = pushkin_with_allowed_endpoints(None);
    let device = network_device("https://updates.push.example.test/push");

    let error = pushkin
        .dispatch_notification(&notification("hello"), &device, &dispatch_context())
        .await
        .expect_err("an unconfigured allowlist must fail the dispatch, not silently drop it");

    assert!(
        error.to_string().contains("allowed_endpoints"),
        "unexpected error: {error}"
    );
}

#[test]
fn invalid_vapid_private_key_is_rejected_at_startup() {
    let unique = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let temp_dir = std::env::temp_dir().join(format!("floria-webpush-{unique}"));
    fs::create_dir_all(&temp_dir).unwrap();
    let key_path = temp_dir.join("bad.pem");
    fs::write(&key_path, "not a private key").unwrap();

    let app = AppConfig {
        kind: "webpush".to_owned(),
        extra: json!({
            "vapid_private_key": key_path.file_name().unwrap().to_string_lossy(),
            "vapid_contact_email": "push@example.com"
        })
        .as_object()
        .unwrap()
        .clone()
        .into_iter()
        .collect(),
    };

    let error = match WebpushPushkin::new(
        "com.example.web".to_owned(),
        &app,
        &Config::default(),
        &temp_dir,
    ) {
        Ok(_) => panic!("expected invalid VAPID private key to be rejected"),
        Err(error) => error,
    };
    assert!(error.to_string().contains("invalid VAPID private key"));

    let _ = fs::remove_file(key_path);
    let _ = fs::remove_dir(temp_dir);
}

#[test]
fn webpush_gone_response_rejects_push_key() {
    let body =
        br#"{"code":410,"errno":1,"error":"gone","message":"subscription expired"}"#.to_vec();
    let result = parse_webpush_response(StatusCode::GONE, body, None);
    let rejected = classify_webpush_result(result).unwrap();

    assert_eq!(
        rejected,
        crate::pushkin::DispatchOutcome::InvalidRegistration
    );
}

#[test]
fn webpush_egress_validation_rejects_private_targets() {
    let pushkin =
        pushkin_with_allowed_endpoints(Some(vec![Glob::new("*").unwrap().compile_matcher()]));

    for (blocked, expected_reason) in [
        ("https://169.254.169.254/push", "link-local"),
        ("https://10.0.0.5/push", "private"),
        ("https://[::1]/push", "loopback"),
    ] {
        let error = match pushkin.validate_endpoint_for_egress(blocked) {
            Ok(_) => panic!("expected egress validation to reject {blocked}"),
            Err(error) => error,
        };
        assert!(
            error.contains(expected_reason),
            "unexpected error for {blocked}: {error}"
        );
    }
}
