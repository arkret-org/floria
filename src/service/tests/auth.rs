use std::sync::Arc;

use salvo::test::TestClient;
use serde_json::{Value, json};

use super::*;

fn authenticated_gateway_device(app_id: &str, push_key: &str) -> Value {
    let device_id = format!("ak:device:{}", uuid::Uuid::now_v7());
    crate::registrations::test_support::device_at_gateway(
        app_id,
        push_key,
        &device_id,
        "https://push.example.com/",
    )
}

#[tokio::test]
async fn notify_accepts_authenticated_allowlisted_service() {
    let service = test_service_with_auth(
        vec![(
            "com.example.app",
            Arc::new(TestPushkin::new("com.example.app", TestBehavior::Accept)),
        )],
        notify_auth_config(),
    );

    let mut response = authenticated_notify_request("http://127.0.0.1/_arkret/edge/push/notify")
        .json(&payload(vec![authenticated_gateway_device(
            "com.example.app",
            "accept",
        )]))
        .send(&service)
        .await;

    assert_eq!(response.status_code.unwrap(), StatusCode::OK);
    assert_notify_ok(&mut response, vec![]).await;
}

#[tokio::test]
async fn notify_rejects_query_string_auth_material() {
    let service = test_service_with_auth(
        vec![(
            "com.example.app",
            Arc::new(TestPushkin::new("com.example.app", TestBehavior::Accept)),
        )],
        notify_auth_config(),
    );

    let mut response = authenticated_notify_request(
        "http://127.0.0.1/_arkret/edge/push/notify?access_token=secret-token",
    )
    .json(&payload(vec![device("com.example.app", "accept")]))
    .send(&service)
    .await;

    assert_eq!(response.status_code.unwrap(), StatusCode::BAD_REQUEST);
    let body = assert_notify_error(&mut response, "schema_violation", true).await;
    assert_eq!(
        body["error"]["message"],
        json!("query string authentication is not allowed")
    );
}

#[tokio::test]
async fn notify_rejects_non_allowlisted_origin_id() {
    let service = test_service_with_auth(
        vec![(
            "com.example.app",
            Arc::new(TestPushkin::new("com.example.app", TestBehavior::Accept)),
        )],
        notify_auth_config(),
    );

    let mut response = authenticated_notify_request("http://127.0.0.1/_arkret/edge/push/notify")
        .json(&payload(vec![device("com.example.app", "accept")]))
        .add_header(
            SOURCE_SERVICE_ID_HEADER,
            "ak:did_core:web:rogue.example.com",
            true,
        )
        .send(&service)
        .await;

    assert_eq!(response.status_code.unwrap(), StatusCode::UNAUTHORIZED);
    let body = assert_notify_error(&mut response, "unauthenticated", true).await;
    assert_eq!(
        body["error"]["message"],
        json!("a configured source service principal is required")
    );
}

#[tokio::test]
async fn notify_rejects_did_in_source_service_id_header() {
    let service = test_service_with_auth(
        vec![(
            "com.example.app",
            Arc::new(TestPushkin::new("com.example.app", TestBehavior::Accept)),
        )],
        notify_auth_config(),
    );

    let mut response = authenticated_notify_request("http://127.0.0.1/_arkret/edge/push/notify")
        .json(&payload(vec![device("com.example.app", "accept")]))
        .add_header(SOURCE_SERVICE_ID_HEADER, "did:web:sync.example.com", true)
        .send(&service)
        .await;

    assert_eq!(response.status_code.unwrap(), StatusCode::BAD_REQUEST);
    let body = assert_notify_error(&mut response, "schema_violation", true).await;
    assert_eq!(
        body["error"]["message"],
        json!("Source-Service-ID must be a service core id")
    );
}

#[tokio::test]
async fn notify_rejects_did_in_destination_service_id_header() {
    let service = test_service_with_auth(
        vec![(
            "com.example.app",
            Arc::new(TestPushkin::new("com.example.app", TestBehavior::Accept)),
        )],
        notify_auth_config(),
    );

    let mut response = authenticated_notify_request("http://127.0.0.1/_arkret/edge/push/notify")
        .json(&payload(vec![device("com.example.app", "accept")]))
        .add_header(
            DESTINATION_SERVICE_ID_HEADER,
            "did:web:push.example.com",
            true,
        )
        .send(&service)
        .await;

    assert_eq!(response.status_code.unwrap(), StatusCode::BAD_REQUEST);
    let body = assert_notify_error(&mut response, "schema_violation", true).await;
    assert_eq!(
        body["error"]["message"],
        json!("Destination-Service-ID must be a service core id")
    );
}

#[tokio::test]
async fn notify_rejects_plaintext_metadata_for_unauthorized_service() {
    let service = test_service_with_auth(
        vec![(
            "com.example.app",
            Arc::new(TestPushkin::new("com.example.app", TestBehavior::Accept)),
        )],
        restricted_notify_auth_config(),
    );

    let mut response = authenticated_notify_request("http://127.0.0.1/_arkret/edge/push/notify")
        .json(&visible_payload(vec![device("com.example.app", "accept")]))
        .send(&service)
        .await;

    // T4.3 — blind profile + plaintext metadata is now a precondition
    // violation (caller is authenticated, just on the wrong profile),
    // not an authorization failure.
    assert_eq!(
        response.status_code.unwrap(),
        StatusCode::PRECONDITION_FAILED
    );
    let body = assert_notify_error(&mut response, "failed_precondition", true).await;
    let msg = body["error"]["message"].as_str().unwrap_or_default();
    assert!(
        msg.starts_with("plaintext_in_blind_profile"),
        "expected plaintext_in_blind_profile reason code, got: {msg}"
    );
    assert!(
        msg.contains("sender_actor_display_name") || msg.contains("strand/realm name"),
        "expected sender_actor_display_name / strand/realm mention, got: {msg}"
    );
}

#[tokio::test]
async fn anonymous_notify_cannot_reach_registration_or_metadata_policy() {
    let pushkin = Arc::new(TestPushkin::new("com.example.app", TestBehavior::Accept));
    let calls = pushkin.calls.clone();
    let service = test_service_with_auth(
        vec![("com.example.app", pushkin)],
        NotifyAuthConfig::default(),
    );
    // A request without a known signing principal cannot resolve registrations
    // for an anonymous caller. No provider token or fixture row is supplied.
    let mut response = TestClient::post("http://127.0.0.1/_arkret/edge/push/notify")
        .add_header("Idempotency-Key", "fixture", true)
        .json(&visible_payload(vec![json!({
            "push_registration_handle": "registration_0196419b-0000-7000-8000-fffffffffffd"
        })]))
        .send(&service)
        .await;
    let problem = assert_problem_reason(
        &mut response,
        StatusCode::UNAUTHORIZED,
        "unauthenticated",
        "http_signature_required",
    )
    .await;
    assert_eq!(problem["recovery_class"], "reauthenticate_or_recover");
    assert_eq!(calls.load(std::sync::atomic::Ordering::SeqCst), 0);
}

#[tokio::test]
async fn notify_rejects_sender_identity_for_unauthorized_service() {
    let service = test_service_with_auth(
        vec![(
            "com.example.app",
            Arc::new(TestPushkin::new("com.example.app", TestBehavior::Accept)),
        )],
        restricted_notify_auth_config(),
    );
    let mut request_body = payload(vec![device("com.example.app", "accept")]);
    request_body["strand_title"] = Value::Null;
    request_body["realm_title"] = Value::Null;
    request_body["sender_actor_display_name"] = Value::Null;
    // The bare `sender` field has been removed from the wire model. Sending it is now a hard schema
    // violation at deserialization (`deny_unknown_fields`) — a stronger,
    // earlier rejection than the old blind-profile plaintext gate.
    request_body["sender"] = json!("@alice:example.com");

    let mut response = authenticated_notify_request("http://127.0.0.1/_arkret/edge/push/notify")
        .json(&request_body)
        .send(&service)
        .await;

    assert_eq!(response.status_code.unwrap(), StatusCode::BAD_REQUEST);
    assert_notify_error(&mut response, "schema_violation", true).await;
}

#[tokio::test]
async fn notify_rejects_target_did_for_unauthorized_service() {
    let service = test_service_with_auth(
        vec![(
            "com.example.app",
            Arc::new(TestPushkin::new("com.example.app", TestBehavior::Accept)),
        )],
        restricted_notify_auth_config(),
    );
    let mut request_body = payload(vec![device("com.example.app", "accept")]);
    request_body["strand_title"] = Value::Null;
    request_body["realm_title"] = Value::Null;
    request_body["sender_actor_display_name"] = Value::Null;
    request_body["content"] = json!({
        "target_did": "did:web:bob.example.com"
    });

    let mut response = authenticated_notify_request("http://127.0.0.1/_arkret/edge/push/notify")
        .json(&request_body)
        .send(&service)
        .await;

    // `content` is not part of the notify schema, so a body carrying it
    // is rejected at the schema boundary.
    assert_eq!(response.status_code.unwrap(), StatusCode::BAD_REQUEST);
    let body = assert_notify_error(&mut response, "schema_violation", true).await;
    let msg = body["error"]["message"].as_str().unwrap_or_default();
    assert!(
        msg.contains("expected Arkret push notify request body"),
        "expected notify schema rejection, got: {msg}"
    );
}

#[tokio::test]
async fn notify_rejects_nested_did_literal_for_unauthorized_service() {
    let service = test_service_with_auth(
        vec![(
            "com.example.app",
            Arc::new(TestPushkin::new("com.example.app", TestBehavior::Accept)),
        )],
        restricted_notify_auth_config(),
    );
    let mut request_body = payload(vec![device("com.example.app", "accept")]);
    request_body["strand_title"] = Value::Null;
    request_body["realm_title"] = Value::Null;
    request_body["sender_actor_display_name"] = Value::Null;
    request_body["content"] = json!({
        "call_wakeup": {
            "relay_username": "did:web:relay.example.com"
        }
    });

    let mut response = authenticated_notify_request("http://127.0.0.1/_arkret/edge/push/notify")
        .json(&request_body)
        .send(&service)
        .await;

    // `content` is not part of the notify schema, so a body carrying it
    // is rejected at the schema boundary.
    assert_eq!(response.status_code.unwrap(), StatusCode::BAD_REQUEST);
    let body = assert_notify_error(&mut response, "schema_violation", true).await;
    let msg = body["error"]["message"].as_str().unwrap_or_default();
    assert!(
        msg.contains("expected Arkret push notify request body"),
        "expected notify schema rejection, got: {msg}"
    );
}

#[tokio::test]
async fn notify_rejects_mismatched_destination_id() {
    let service = test_service_with_auth(
        vec![(
            "com.example.app",
            Arc::new(TestPushkin::new("com.example.app", TestBehavior::Accept)),
        )],
        notify_auth_config(),
    );

    let mut response = authenticated_notify_request("http://127.0.0.1/_arkret/edge/push/notify")
        .json(&payload(vec![device("com.example.app", "accept")]))
        .add_header(
            DESTINATION_SERVICE_ID_HEADER,
            "ak:did_core:web:other-gateway.example.com",
            true,
        )
        .send(&service)
        .await;

    assert_eq!(response.status_code.unwrap(), StatusCode::FORBIDDEN);
    let body = assert_notify_error(&mut response, "capability_denied", true).await;
    assert_eq!(
        body["error"]["message"],
        json!("destination service id does not match this gateway")
    );
}

#[tokio::test]
async fn production_mode_rejects_anonymous_requests() {
    let config = NotifyAuthConfig {
        production_mode: true,
        ..Default::default()
    };
    let service = test_service_with_auth(
        vec![(
            "com.example.app",
            Arc::new(TestPushkin::new("com.example.app", TestBehavior::Accept)),
        )],
        config,
    );

    let mut response = TestClient::post("http://127.0.0.1/_arkret/edge/push/notify")
        .add_header("Idempotency-Key", "fixture", true)
        .json(&payload(vec![device("com.example.app", "accept")]))
        .send(&service)
        .await;

    let problem = assert_problem_reason(
        &mut response,
        StatusCode::UNAUTHORIZED,
        "unauthenticated",
        "http_signature_required",
    )
    .await;
    assert_eq!(problem["recovery_class"], "reauthenticate_or_recover");
}

#[tokio::test]
async fn principal_plaintext_policy_requires_eligible_service_kind() {
    use crate::config::NotifyServicePrincipalConfig;
    let mut config = NotifyAuthConfig {
        gateway_service_did: Some("did:web:push.example.com".to_owned()),
        ..Default::default()
    };
    let mut principal = NotifyServicePrincipalConfig {
        signature_verification_method: Some("did:web:sync.example.com#push".to_owned()),
        signature_public_key_hex: Some(hex::encode(
            ed25519_dalek::SigningKey::from_bytes(&[1; 32])
                .verifying_key()
                .as_bytes(),
        )),
        allow_plaintext_metadata: true,
        ..Default::default()
    };
    // `push_gateway` is a delegated push service (so the request is accepted)
    // but is NOT plaintext-eligible (so plaintext metadata is rejected).
    principal.service_kind = Some("push_gateway".to_owned());
    config
        .service_principals
        .insert("ak:did_core:web:sync.example.com".to_owned(), principal);
    assert_eq!(
        super::super::server_describe::describe_plaintext_visibility(&config),
        "blind-wakeup-only"
    );
    let service = test_service_with_auth(
        vec![(
            "com.example.app",
            Arc::new(TestPushkin::new("com.example.app", TestBehavior::Accept)),
        )],
        config,
    );

    let mut response = authenticated_notify_request("http://127.0.0.1/_arkret/edge/push/notify")
        .json(&visible_payload(vec![device("com.example.app", "accept")]))
        .send(&service)
        .await;

    // The principal is allowed to push, but its declared service_kind is not in
    // the plaintext-eligible kind list, so the plaintext metadata in the
    // payload (sender_actor_display_name etc.) is rejected as a
    // `failed_precondition` — the caller is on the default blind
    // profile (`ak.profile.push_gateway.blind_wakeup.v1`) and the
    // visible-notification profile is not in its supported set.
    assert_eq!(
        response.status_code.unwrap(),
        StatusCode::PRECONDITION_FAILED
    );
    let body = assert_notify_error(&mut response, "failed_precondition", true).await;
    let msg = body["error"]["message"].as_str().unwrap_or_default();
    assert!(
        msg.starts_with("plaintext_in_blind_profile"),
        "expected plaintext_in_blind_profile reason code, got: {msg}"
    );
}

async fn assert_bare_unauthenticated(mut response: Response) {
    assert_eq!(response.status_code, Some(StatusCode::UNAUTHORIZED));
    let problem = response.take_json::<Value>().await.unwrap();
    assert_eq!(problem["status"], 401);
    assert_eq!(
        problem["type"],
        "https://arkret.org/problems/unauthenticated"
    );
    assert_eq!(problem["recovery_class"], "reauthenticate_or_recover");
    assert!(!problem.as_object().unwrap().contains_key("reason_code"));
}

#[tokio::test]
async fn notify_rejects_mixed_and_retired_selectors_before_claiming_a_signed_nonce() {
    let pushkin = Arc::new(TestPushkin::new("com.example.app", TestBehavior::Accept));
    let calls = pushkin.calls.clone();
    let service = test_service_with_auth(vec![("com.example.app", pushkin)], notify_auth_config());
    let target = "http://127.0.0.1/_arkret/edge/push/notify";
    let body =
        arkret_canonical::canonical_json_string(&payload(vec![authenticated_gateway_device(
            "com.example.app",
            "accept",
        )]))
        .unwrap();
    let signed = authenticated_notify_request(target)
        .text(body.clone())
        .build();
    for header in [
        "authorization",
        "dpop",
        "arkret-managed-device",
        "arkret-realm-actor-control",
        "x-arkret-unknown",
    ] {
        let mut mixed = TestClient::post(target).text(body.clone()).build();
        *mixed.headers_mut() = signed.headers().clone();
        mixed
            .headers_mut()
            .insert(header, salvo::http::HeaderValue::from_static("unsupported"));
        assert_bare_unauthenticated(service.handle(mixed).await).await;
    }
    assert_eq!(calls.load(Ordering::SeqCst), 0);
    // The same signed bytes and nonce must still be usable without the extra selector.
    let mut replay = TestClient::post(target).text(body).build();
    *replay.headers_mut() = signed.headers().clone();
    let mut response = service.handle(signed).await;
    assert_eq!(response.status_code, Some(StatusCode::OK));
    assert_notify_ok(&mut response, vec![]).await;
    // Admission queues the job. The provider never runs in the HTTP handler.
    assert_eq!(calls.load(Ordering::SeqCst), 0);
    let mut duplicate = service.handle(replay).await;
    assert_problem_reason(
        &mut duplicate,
        StatusCode::UNAUTHORIZED,
        "signature_invalid",
        "http_signature_invalid",
    )
    .await;
}

#[tokio::test]
async fn selector_runs_after_size_limit_and_before_signature_or_json_decoding() {
    let service = test_service(vec![]);
    let target = "http://127.0.0.1/_arkret/edge/push/notify";
    let response = TestClient::post(target)
        .add_header("arkret-realm-actor-control", "retired", true)
        .text("x".repeat(MAX_REQUEST_SIZE + 1))
        .send(&service)
        .await;
    assert_eq!(response.status_code, Some(StatusCode::PAYLOAD_TOO_LARGE));
    for present in ["signature", "signature-input"] {
        let mut response = TestClient::post(target)
            .add_header(SOURCE_SERVICE_ID_HEADER, "not-a-service", true)
            .add_header(present, "malformed", true)
            .text("{".to_owned())
            .send(&service)
            .await;
        let problem = assert_problem_reason(
            &mut response,
            StatusCode::UNAUTHORIZED,
            "unauthenticated",
            "http_signature_required",
        )
        .await;
        assert_eq!(problem["recovery_class"], "reauthenticate_or_recover");
        let orphan = TestClient::post(target)
            .add_header(present, "malformed", true)
            .text("{".to_owned())
            .send(&service)
            .await;
        assert_bare_unauthenticated(orphan).await;
    }
}

#[tokio::test]
async fn public_describe_does_not_ignore_unsupported_credentials() {
    let service = describe_test_service(vec![]);
    let target = "http://127.0.0.1/_arkret/describe";
    for header in [
        "authorization",
        "source-service-id",
        "arkret-realm-actor-control",
    ] {
        let response = TestClient::get(target)
            .add_header(header, "unsupported", true)
            .send(&service)
            .await;
        assert_bare_unauthenticated(response).await;
    }
    let response = TestClient::get(format!("{target}?presign=test"))
        .send(&service)
        .await;
    assert_bare_unauthenticated(response).await;
}
