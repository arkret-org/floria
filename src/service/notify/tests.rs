use serde_json::json;

#[test]
fn e2ee_late_recovery_access_kind_matches_push_wire_repr() {
    let metadata =
        serde_json::from_value::<arkret_models_integration::PushAuditEnvelopeMetadata>(json!({
            "access_kind": "e2ee_late_recovery",
            "late_recovery_original_event_id":
                "ak:event:AYf05kF8z4cSo8r6qmqXgu4KPuv2YtKBlsE00FOmblaz"
        }))
        .unwrap();

    assert_eq!(metadata.access_kind, "e2ee_late_recovery");
}

fn notify_request_with_wakeup_kind(kind: &str) -> arkret_models_integration::PushNotifyRequestBody {
    arkret_models_integration::PushNotifyRequestBody {
        notification: arkret_models_integration::PushNotificationEnvelope {
            push_target_id: Some(
                arkret_wire::PushTargetId::new(
                    "ak:pseudonym:push:kosc9iQ4gVct1OB-b6X364WIFIsJFVbVzn7BMBs1sm8",
                )
                .unwrap(),
            ),
            wakeup_kind: Some(kind.to_owned()),

            devices: vec![arkret_models_integration::PushDeviceRoute {
                device_id: arkret_wire::DeviceId::new(
                    "ak:device:0196419b-0000-7000-8000-000000000001",
                )
                .unwrap(),
            }],
            ..arkret_models_integration::PushNotificationEnvelope::default()
        },
        event_kind: None,
        reason_code: None,
        audit_envelope: None,
    }
}

#[test]
fn targeted_and_productivity_wakeup_kinds_match_sdk_allow_list() {
    for kind in [
        "assignment",
        "schedule",
        "reminder",
        "scheduled_send",
        "expiry_invalidation",
    ] {
        arkret_models_integration::validate_push_notify_contract_shape(
            &notify_request_with_wakeup_kind(kind),
        )
        .unwrap();
    }

    let err = arkret_models_integration::validate_push_notify_contract_shape(
        &notify_request_with_wakeup_kind("custom_kind"),
    )
    .unwrap_err();
    assert!(err.contains("assignment"));
    assert!(err.contains("schedule"));
    assert!(err.contains("reminder"));
    assert!(err.contains("scheduled_send"));
    assert!(err.contains("expiry_invalidation"));
}

#[test]
fn notify_ingress_rejects_removed_timing_hint() {
    let mut raw = serde_json::to_value(notify_request_with_wakeup_kind("message")).unwrap();
    raw["notification"]["timing_profile_hint"] = json!("default");
    assert!(
        serde_json::from_value::<arkret_models_integration::PushNotifyRequestBody>(raw).is_err()
    );
}

#[test]
fn blind_profile_rejects_all_eleven_visible_metadata_fields() {
    let blind_caller = crate::auth::AuthenticatedNotifyCaller {
        origin_id: None,
        destination_id: None,
        allow_plaintext_metadata: false,
    };
    let visible_cases: Vec<(&str, arkret_models_integration::PushNotificationEnvelope)> = vec![
        ("event_id", {
            let mut n = notify_request_with_wakeup_kind("message").notification;
            n.event_id = Some(
                "ak:event:AYf05kF8z4cSo8r6qmqXgu4KPuv2YtKBlsE00FOmblaz"
                    .parse()
                    .unwrap(),
            );
            n
        }),
        ("realm_id", {
            let mut n = notify_request_with_wakeup_kind("message").notification;
            n.realm_id = Some(
                "ak:realm:ATMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMz"
                    .parse()
                    .unwrap(),
            );
            n
        }),
        ("sender_actor_id", {
            let mut n = notify_request_with_wakeup_kind("message").notification;
            n.sender_actor_id = Some(
                arkret_wire::DidCoreId::new("ak:did_core:web:alice.example".to_owned()).unwrap(),
            );
            n
        }),
        ("strand_id", {
            let mut n = notify_request_with_wakeup_kind("message").notification;
            n.strand_id = Some(
                "ak:strand:AZfy3leHQNK3ezr_x4HPHq09HrnS3Eb6wM-IwyFH8fQD"
                    .parse()
                    .unwrap(),
            );
            n
        }),
        ("message_id", {
            let mut n = notify_request_with_wakeup_kind("message").notification;
            n.message_id = Some(
                "ak:message:AevYtAp_mjd9pPNtsNoiquL8rnoJUC0S0gYtV6_SwmD1"
                    .parse()
                    .unwrap(),
            );
            n
        }),
        ("sender_actor_display_name", {
            let mut n = notify_request_with_wakeup_kind("message").notification;
            n.sender_actor_display_name = Some("Alice".to_owned());
            n
        }),
        ("strand_title", {
            let mut n = notify_request_with_wakeup_kind("message").notification;
            n.strand_title = Some("General".to_owned());
            n
        }),
        ("realm_title", {
            let mut n = notify_request_with_wakeup_kind("message").notification;
            n.realm_title = Some("Acme".to_owned());
            n
        }),
        ("user_is_target", {
            let mut n = notify_request_with_wakeup_kind("message").notification;
            n.user_is_target = Some(true);
            n
        }),
        ("priority", {
            let mut n = notify_request_with_wakeup_kind("message").notification;
            n.priority = Some("high".to_owned());
            n
        }),
        ("membership", {
            let mut n = notify_request_with_wakeup_kind("message").notification;
            n.membership = Some("invite".to_owned());
            n
        }),
    ];
    for (field, notification) in visible_cases {
        let err = super::validation::validate_notification_contract(&notification, &blind_caller)
            .unwrap_err();
        assert!(
            err.starts_with(super::validation::BLIND_PROFILE_PLAINTEXT_REASON),
            "field `{field}` must be rejected in blind profile, got `{err}`"
        );
    }
}

#[test]
fn push_hint_and_l10n_key_follow_v1_contract() {
    let blind_caller = crate::auth::AuthenticatedNotifyCaller {
        origin_id: None,
        destination_id: None,
        allow_plaintext_metadata: false,
    };

    let mut valid_l10n = notify_request_with_wakeup_kind("message").notification;
    valid_l10n.push_hint = Some("l10n_key".to_owned());
    valid_l10n.push_hint_l10n_key = Some("notify.new_message".to_owned());
    super::validation::validate_notification_contract(&valid_l10n, &blind_caller).unwrap();

    let mut missing_l10n_key = notify_request_with_wakeup_kind("message").notification;
    missing_l10n_key.push_hint = Some("l10n_key".to_owned());
    assert!(
        super::validation::validate_notification_contract(&missing_l10n_key, &blind_caller)
            .is_err()
    );

    let mut legacy_hint = notify_request_with_wakeup_kind("message").notification;
    legacy_hint.push_hint = Some("l10n_key:notify.new_message".to_owned());
    assert!(
        super::validation::validate_notification_contract(&legacy_hint, &blind_caller).is_err()
    );

    let mut stray_l10n_key = notify_request_with_wakeup_kind("message").notification;
    stray_l10n_key.push_hint = Some("new_message".to_owned());
    stray_l10n_key.push_hint_l10n_key = Some("notify.new_message".to_owned());
    assert!(
        super::validation::validate_notification_contract(&stray_l10n_key, &blind_caller).is_err()
    );

    let mut ak_prefixed_key = notify_request_with_wakeup_kind("message").notification;
    ak_prefixed_key.push_hint = Some("l10n_key".to_owned());
    ak_prefixed_key.push_hint_l10n_key = Some("ak:event:123".to_owned());
    assert!(
        super::validation::validate_notification_contract(&ak_prefixed_key, &blind_caller).is_err()
    );
}

#[test]
fn blind_identity_guard_blocks_arkret_typed_id_prefixes() {
    let blind_caller = crate::auth::AuthenticatedNotifyCaller {
        origin_id: None,
        destination_id: None,
        allow_plaintext_metadata: false,
    };
    for leaked in [
        "ak:event:AYf05kF8z4cSo8r6qmqXgu4KPuv2YtKBlsE00FOmblaz",
        "ak:realm:ATMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMz",
        "ak:strand:AZfy3leHQNK3ezr_x4HPHq09HrnS3Eb6wM-IwyFH8fQD",
        "ak:message:AevYtAp_mjd9pPNtsNoiquL8rnoJUC0S0gYtV6_SwmD1",
        "ak:did_core:web:alice.example",
    ] {
        let mut notification = notify_request_with_wakeup_kind("message").notification;
        notification.strand_title = Some(leaked.to_owned());
        let err = super::validation::validate_plaintext_identity_metadata(
            &notification,
            &blind_caller,
        )
        .unwrap_err();
        assert!(err.contains("Arkret") || err.contains("typed ID"), "{err}");
    }
}
