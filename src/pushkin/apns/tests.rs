use arkret_push::{PushCounts, PushNotificationEnvelope, PushRouteTokens};
use serde_json::json;

use super::*;
use crate::registrations::GatewayRegistration;

fn device() -> GatewayRegistration {
    crate::pushkin::test_fixtures::device("com.example.apns", "spqr")
}

fn pushkin() -> ApnsPushkin {
    ApnsPushkin {
        matcher: AppMatcher::new("com.example.apns".to_owned()).unwrap(),
        gate: ConcurrencyGate::new(1),
        client: Client::builder().build().unwrap(),
        auth: ApnsAuth::Certificate { topic: None },
        use_sandbox: false,
        push_type: None,
        convert_device_token_to_hex: false,
        send_badge_counts: true,
    }
}

#[test]
fn builds_message_payload() {
    let pushkin = pushkin();
    let notification = PushNotificationEnvelope {
        strand_title: Some("Mission Control".to_owned()),
        realm_title: None,
        priority: None,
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
        user_is_target: None,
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
    };

    let payload = pushkin
        .build_payload(&notification, Map::new(), true)
        .unwrap()
        .unwrap();

    // T4.3 — stable correlation identifiers are stripped. The
    // visible alert still renders from allowed labels in `aps.alert`,
    // but message content is ignored and the freeform extension keys
    // only carry the SDK-allowed blind fields.
    assert_eq!(
        payload,
        json!({
            "push_target_id": "ak:pseudonym:push:kosc9iQ4gVct1OB-b6X364WIFIsJFVbVzn7BMBs1sm8",
            "wakeup_kind": "message",
            "aps": {
                "alert": {
                    "loc-key": "MSG_FROM_USER_IN_ROOM",
                    "loc-args": [
                        "Major Tom",
                        "Mission Control"
                    ]
                },
                // Blind wakeups expose only a boolean unread badge.
                "badge": 1
            }
        })
    );
}

#[test]
fn builds_event_id_only_payload() {
    let pushkin = pushkin();
    let device = device();
    let notification = PushNotificationEnvelope {
        strand_title: None,
        realm_title: None,
        priority: None,
        membership: None,
        sender_actor_display_name: None,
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
        user_is_target: None,
        push_target_id: Some(
            arkret_wire::PushTargetId::new(
                "ak:pseudonym:push:kosc9iQ4gVct1OB-b6X364WIFIsJFVbVzn7BMBs1sm8",
            )
            .unwrap(),
        ),
        wakeup_kind: None,
        push_hint: None,
        devices: vec![arkret_push::PushDeviceRoute {
            push_registration_handle: device.push_registration_handle.clone(),
        }],
        counts: Some(PushCounts {
            badge: None,
            unread_increment_count: None,
            missed_call: None,
        }),
        ..Default::default()
    };

    let payload = pushkin
        .build_payload(&notification, Map::new(), false)
        .unwrap()
        .unwrap();

    assert_eq!(
        payload,
        json!({
            "push_target_id": "ak:pseudonym:push:kosc9iQ4gVct1OB-b6X364WIFIsJFVbVzn7BMBs1sm8",
            "aps": {
                "content-available": 1
            }
        })
    );
}

#[test]
fn invalid_apns_token_is_rejected() {
    let result = classify_apns_response(410, "Unregistered", None).unwrap();

    assert_eq!(result, crate::pushkin::DispatchOutcome::InvalidRegistration);
}

#[test]
fn apns_server_errors_are_temporary() {
    let error = classify_apns_response(503, "ServiceUnavailable", None).unwrap_err();

    assert!(error.is_temporary());
    assert_eq!(
        error.to_string(),
        "APNS temporary failure: 503 ServiceUnavailable"
    );
}

#[test]
fn visible_call_invite_maps_to_voice_call_without_leaking_l10n_key_as_content() {
    let device = device();
    let pushkin = pushkin();
    let notification = PushNotificationEnvelope {
        strand_title: None,
        realm_title: None,
        priority: None,
        membership: None,
        sender_actor_display_name: Some("Alice".to_owned()),
        push_target_id: Some(
            arkret_wire::PushTargetId::new(
                "ak:pseudonym:push:kosc9iQ4gVct1OB-b6X364WIFIsJFVbVzn7BMBs1sm8",
            )
            .unwrap(),
        ),
        wakeup_kind: Some("call_invite".to_owned()),
        push_hint: Some("l10n_key".to_owned()),
        push_hint_l10n_key: Some("call.ringing".to_owned()),
        devices: vec![arkret_push::PushDeviceRoute {
            push_registration_handle: device.push_registration_handle,
        }],
        counts: None,
        ..Default::default()
    };

    let payload = pushkin
        .build_payload(&notification, Map::new(), true)
        .unwrap()
        .unwrap();

    assert_eq!(
        payload["aps"]["alert"],
        json!({
            "loc-key": "VOICE_CALL_FROM_USER",
            "loc-args": ["Alice"]
        })
    );
    assert_eq!(payload["wakeup_kind"], json!("call_invite"));
    assert_eq!(payload["push_hint"], json!("l10n_key"));
    assert_eq!(payload["push_hint_l10n_key"], json!("call.ringing"));
}
