use arkret_models_integration::PushNotificationEnvelope;

use crate::auth::AuthenticatedNotifyCaller;

// T4.3 — visible profile / blind profile gate.
//
// floria exposes two push-gateway capability profiles:
//
//   * `ak.profile.push_gateway.blind_wakeup.v1`  (default) — opaque `push_target_id` +
//     `wakeup_kind`, no plaintext metadata. Maps to `caller.allow_plaintext_metadata = false`.
//   * `ak.profile.push_gateway.visible_notification.v1` — the caller has been explicitly gated as a
//     plaintext-eligible service kind (sync / principal) AND the per-principal
//     `allow_plaintext_metadata` flag is set. Maps to `caller.allow_plaintext_metadata = true`.
//
// A caller on the blind profile that submits plaintext metadata is
// rejected with `plaintext_in_blind_profile`. A caller on the visible
// profile can still be rejected if the wire payload contains keys that
// would let an observer correlate pushes across users (forbidden
// payload keys, sensitive `did:` / `ak:` literals).
pub(in crate::service) const BLIND_PROFILE_PLAINTEXT_REASON: &str = "plaintext_in_blind_profile";

pub(super) fn validate_notification_contract(
    notification: &PushNotificationEnvelope,
    caller: &AuthenticatedNotifyCaller,
) -> Result<(), String> {
    if !caller.allow_plaintext_metadata && notification_has_visible_metadata(notification) {
        // Blind wakeups cannot carry visible metadata fields (identifiers,
        // display names, titles, priority, membership, or target markers).
        return Err(format!(
            "{BLIND_PROFILE_PLAINTEXT_REASON}: caller is not authorized to send \
             sender_actor_display_name, strand/realm title, or visible metadata under the default \
             `ak.profile.push_gateway.blind_wakeup.v1` profile"
        ));
    }

    validate_push_hint_and_l10n_key(notification)?;

    Ok(())
}

pub(super) fn notification_has_visible_metadata(notification: &PushNotificationEnvelope) -> bool {
    notification.event_id.is_some()
        || notification.realm_id.is_some()
        || notification.sender_actor_id.is_some()
        || notification.strand_id.is_some()
        || notification.message_id.is_some()
        || notification.sender_actor_display_name.is_some()
        || notification.strand_title.is_some()
        || notification.realm_title.is_some()
        || notification.user_is_target.is_some()
        || notification.priority.is_some()
        || notification.membership.is_some()
}

pub(super) fn validate_plaintext_identity_metadata(
    notification: &PushNotificationEnvelope,
    caller: &AuthenticatedNotifyCaller,
) -> Result<(), String> {
    if caller.allow_plaintext_metadata {
        return Ok(());
    }

    validate_optional_plaintext_identity_string(
        "notification.push_target_id",
        notification
            .push_target_id
            .as_ref()
            .map(arkret_wire::PushTargetId::as_str),
    )?;
    validate_optional_plaintext_identity_string(
        "notification.wakeup_kind",
        notification.wakeup_kind.as_deref(),
    )?;
    validate_optional_plaintext_identity_string(
        "notification.push_hint",
        notification.push_hint.as_deref(),
    )?;
    validate_optional_plaintext_identity_string(
        "notification.push_hint_l10n_key",
        notification.push_hint_l10n_key.as_deref(),
    )?;
    if let Some(event_id) = notification.event_id.as_ref() {
        validate_plaintext_identity_string("notification.event_id", event_id.as_str())?;
    }
    if let Some(realm_id) = notification.realm_id.as_ref() {
        validate_plaintext_identity_string("notification.realm_id", realm_id.as_str())?;
    }
    if let Some(sender_actor_id) = notification.sender_actor_id.as_ref() {
        validate_plaintext_identity_string(
            "notification.sender_actor_id",
            sender_actor_id.as_str(),
        )?;
    }
    validate_optional_plaintext_identity_string(
        "notification.sender_actor_display_name",
        notification.sender_actor_display_name.as_deref(),
    )?;
    if let Some(strand_id) = notification.strand_id.as_ref() {
        validate_plaintext_identity_string("notification.strand_id", strand_id.as_str())?;
    }
    if let Some(message_id) = notification.message_id.as_ref() {
        validate_plaintext_identity_string("notification.message_id", message_id.as_str())?;
    }
    validate_optional_plaintext_identity_string(
        "notification.strand_title",
        notification.strand_title.as_deref(),
    )?;
    validate_optional_plaintext_identity_string(
        "notification.realm_title",
        notification.realm_title.as_deref(),
    )?;
    validate_optional_plaintext_identity_string(
        "notification.priority",
        notification.priority.as_deref(),
    )?;
    validate_optional_plaintext_identity_string(
        "notification.membership",
        notification.membership.as_deref(),
    )?;

    Ok(())
}

fn validate_optional_plaintext_identity_string(
    path: &str,
    value: Option<&str>,
) -> Result<(), String> {
    if let Some(value) = value {
        validate_plaintext_identity_string(path, value)?;
    }
    Ok(())
}

fn validate_plaintext_identity_string(path: &str, value: &str) -> Result<(), String> {
    let lower = value.to_ascii_lowercase();
    if lower.contains("did:") {
        return Err(format!(
            "caller is not authorized to send DID literal in `{path}`"
        ));
    }
    if path == "notification.push_target_id" {
        const FORBIDDEN_ID_PREFIXES: [&str; 7] = [
            "ak:event:",
            "ak:realm:",
            "ak:strand:",
            "ak:message:",
            "ak:did_core:",
            "ak:account:",
            "ak:device:",
        ];
        if FORBIDDEN_ID_PREFIXES
            .iter()
            .any(|prefix| lower.contains(prefix))
        {
            return Err(format!(
                "caller is not authorized to send Arkret typed ID literal in `{path}`"
            ));
        }
        return Ok(());
    }
    if lower.contains("ak:") {
        return Err(format!(
            "caller is not authorized to send Arkret typed ID literal in `{path}`"
        ));
    }
    Ok(())
}

fn validate_push_hint_and_l10n_key(notification: &PushNotificationEnvelope) -> Result<(), String> {
    use arkret_models_integration::push_vocab::{is_valid_push_hint, is_valid_push_hint_l10n_key};

    match notification.push_hint.as_deref() {
        Some(push_hint) => {
            if push_hint.starts_with("l10n_key:") || !is_valid_push_hint(push_hint) {
                return Err(
                    "Arkret push_hint must be one of new_message, incoming_call, mention_self, or l10n_key"
                        .to_owned(),
                );
            }
            if push_hint == "l10n_key" {
                let Some(key) = notification.push_hint_l10n_key.as_deref() else {
                    return Err(
                        "push_hint_l10n_key is required when push_hint is \"l10n_key\"".to_owned(),
                    );
                };
                let lower = key.to_ascii_lowercase();
                if key.len() > 64
                    || lower.contains("did:")
                    || lower.contains("ak:")
                    || !is_valid_push_hint_l10n_key(key)
                {
                    return Err(
                        "push_hint_l10n_key must be a non-empty bounded localization token (<= 64 chars) without did: or ak: prefixes"
                            .to_owned(),
                    );
                }
            } else if notification.push_hint_l10n_key.is_some() {
                return Err(
                    "push_hint_l10n_key is only allowed when push_hint is \"l10n_key\"".to_owned(),
                );
            }
        }
        None => {
            if notification.push_hint_l10n_key.is_some() {
                return Err(
                    "push_hint_l10n_key requires push_hint to be \"l10n_key\"".to_owned(),
                );
            }
        }
    }
    Ok(())
}
