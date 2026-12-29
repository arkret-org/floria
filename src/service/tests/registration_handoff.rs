use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use base64::Engine as _;
use ed25519_dalek::{Signer as _, SigningKey};
use salvo::test::{ResponseExt, TestClient};
use serde_json::{Value, json};
use sha2::{Digest as _, Sha256};

use super::*;
use crate::config::{NotifyServicePrincipalConfig, RegistrationHandoffConfig};
use crate::registration_handoff::RegistrationHandoffStore;

fn handoff_test_service() -> Service {
    let registry = PushkinRegistry::new(HashMap::new());
    Service::new(build_router(Arc::new(AppState::new(Arc::new(registry)))))
}

fn body() -> Value {
    json!({
        "push_registration_handle": "registration_0123456789abcdef",
        "push_target_id": "ak:pseudonym:push:kosc9iQ4gVct1OB-b6X364WIFIsJFVbVzn7BMBs1sm8",
        "state": "active",
        "push_key": "provider-secret",
        "app_id": "org.arkret.fixture",
        "visible_notification_opted_in": false
    })
}

fn sign_handoff_request(seed: [u8; 32], target_uri: &str, body: &[u8]) -> (String, String, String) {
    let signing_key = SigningKey::from_bytes(&seed);
    let digest = format!(
        "sha-256=:{}:",
        base64::engine::general_purpose::STANDARD.encode(Sha256::digest(body))
    );
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let components = "(\"@method\" \"@target-uri\" \"@authority\" \"content-digest\" \"source-service-id\" \"destination-service-id\")".to_owned();
    let nonce = arkret_signatures::http_signature::fresh_transport_nonce().unwrap();
    let parameters = format!(
        "{components};created={now};expires={};nonce=\"{nonce}\";keyid=\"did:web:sync.example.com#push\";alg=\"ed25519\"",
        now + 300
    );
    let signature_input = format!("sig1={parameters}");
    let mut fields = vec![
        "\"@method\": POST".to_owned(),
        format!("\"@target-uri\": {target_uri}"),
        "\"@authority\": 127.0.0.1".to_owned(),
        format!("\"content-digest\": {digest}"),
        "\"source-service-id\": ak:did_core:web:sync.example.com".to_owned(),
        "\"destination-service-id\": ak:did_core:web:push.example.com".to_owned(),
    ];
    fields.push(format!("\"@signature-params\": {parameters}"));
    let signing_string = fields.join("\n");
    let signature = signing_key.sign(signing_string.as_bytes());
    (
        digest,
        signature_input,
        format!(
            "sig1=:{}:",
            base64::engine::general_purpose::STANDARD.encode(signature.to_bytes())
        ),
    )
}

async fn configured_handoff_test_service(
    postgres_url: String,
) -> (Service, Arc<RegistrationHandoffStore>) {
    let gateway_did = arkret_wire::Did::new("did:web:push.example.com").unwrap();
    let gateway_id = arkret_wire::project_did_to_core_id(&gateway_did).unwrap();
    let receipt_seed = [7_u8; 32];
    let handoff = RegistrationHandoffConfig {
        postgres_url: Some(postgres_url),
        encryption_key_hex: Some(hex::encode([11_u8; 32])),
        receipt_signing_key_seed_hex: Some(hex::encode(receipt_seed)),
        receipt_verification_method: Some("did:web:push.example.com#receipt".to_owned()),
        ..Default::default()
    };

    let request_seed = [1_u8; 32];
    let principal = NotifyServicePrincipalConfig {
        signature_verification_method: Some("did:web:sync.example.com#push".to_owned()),
        signature_public_key_hex: Some(hex::encode(
            SigningKey::from_bytes(&request_seed)
                .verifying_key()
                .to_bytes(),
        )),
        ..Default::default()
    };
    let auth = NotifyAuthConfig {
        gateway_service_did: Some(gateway_did.as_str().to_owned()),
        replay_window_seconds: 300,
        service_principals: HashMap::from([(
            "ak:did_core:web:sync.example.com".to_owned(),
            principal,
        )]),
        ..Default::default()
    };

    let mut state = AppState::new(Arc::new(PushkinRegistry::new(HashMap::new())));
    state.notify_auth = auth;
    let resolution = super::test_gateway_service_resolution();
    state.public_base_url = resolution.projection().unwrap().base_url;
    state.gateway_service_resolution = Some(Arc::new(resolution));
    state.notify_nonce_store = Some(Arc::new(crate::nonce_store::NonceStore::memory(
        Duration::from_secs(300),
    )));
    let store = RegistrationHandoffStore::from_config(&handoff, gateway_id)
        .await
        .unwrap()
        .map(Arc::new)
        .unwrap();
    state.registration_handoff = Some(store.clone());
    (Service::new(build_router(Arc::new(state))), store)
}

#[tokio::test]
async fn configured_handoff_accepts_signed_apply_and_advertises_generated_bundle() {
    let postgres_url = std::env::var("FLORIA_HANDOFF_TEST_DATABASE_URL")
        .expect("FLORIA_HANDOFF_TEST_DATABASE_URL is required for this PostgreSQL test");
    let (service, store) = configured_handoff_test_service(postgres_url).await;
    let mut request_body = body();
    request_body["push_registration_handle"] =
        json!(format!("registration_{}", uuid::Uuid::new_v4().simple()));
    // A new registration must not collide with a previous run's active
    // target. Replacing its installation requires an explicit predecessor.
    request_body["push_target_id"] = json!(
        arkret_wire::PushTargetId::new(format!(
            "ak:pseudonym:push:{}",
            base64::engine::general_purpose::URL_SAFE_NO_PAD
                .encode(Sha256::digest(uuid::Uuid::new_v4().as_bytes()))
        ))
        .unwrap()
    );
    let mut changed = request_body.clone();
    changed["push_registration_handle"] =
        json!(format!("registration_{}", uuid::Uuid::new_v4().simple()));
    let mut rejected = signed_handoff(&request_body)
        .json(&changed)
        .send(&service)
        .await;
    assert_eq!(rejected.status_code.unwrap(), StatusCode::UNAUTHORIZED);
    assert!(
        rejected
            .take_string()
            .await
            .unwrap()
            .contains("signature_invalid")
    );
    let mut response = signed_handoff(&request_body).send(&service).await;
    assert_eq!(response.status_code.unwrap(), StatusCode::OK);
    let outcome = response.take_json::<Value>().await.unwrap();
    assert_eq!(
        outcome["receipt"]["source_station_id"],
        json!("ak:did_core:web:sync.example.com")
    );

    let active: arkret_push::PushRegistrationHandoffRequestBody =
        serde_json::from_value(request_body.clone()).unwrap();
    let source = arkret_wire::DidCoreId::new("ak:did_core:web:sync.example.com").unwrap();
    let gateway = arkret_wire::DidCoreId::new("ak:did_core:web:push.example.com").unwrap();
    assert!(
        store
            .resolve(
                &source,
                active.push_target_id(),
                active.push_registration_handle(),
                "https://push.example.com/"
            )
            .await
            .unwrap()
            .is_some()
    );
    let revoked = arkret_push::PushRegistrationHandoffRequestBody::Revoked {
        push_registration_handle: active.push_registration_handle().clone(),
        push_target_id: active.push_target_id().clone(),
    };
    let revoked_json = serde_json::to_value(&revoked).unwrap();
    assert!(revoked_json.get("account_id").is_none());
    assert!(revoked_json.get("actor_id").is_none());
    let mut response = signed_handoff(&revoked_json).send(&service).await;
    assert_eq!(response.status_code.unwrap(), StatusCode::OK);
    let revoked_outcome: arkret_push::PushRegistrationHandoffResponseBody =
        response.take_json().await.unwrap();
    let receipt = &revoked_outcome.receipt;
    receipt
        .validate_for_handoff(&revoked, &source, &gateway)
        .unwrap();
    assert_eq!(
        receipt.proof.verification_method.as_str(),
        "did:web:push.example.com#receipt"
    );
    arkret_signatures::verify_ed25519_payload_proof(
        &receipt.proof,
        &receipt.proof_binding_bytes().unwrap(),
        &arkret_signatures::PublicKeyMaterial::Ed25519Raw {
            bytes: SigningKey::from_bytes(&[7_u8; 32])
                .verifying_key()
                .to_bytes()
                .to_vec(),
        },
    )
    .unwrap();
    assert!(
        store
            .resolve(
                &source,
                active.push_target_id(),
                active.push_registration_handle(),
                "https://push.example.com/"
            )
            .await
            .unwrap()
            .is_none()
    );
    // Refresh the transport signature using real time while preserving the
    // exact opaque request body of the lost-response retry.
    tokio::time::sleep(Duration::from_millis(1100)).await;
    let mut replay = signed_handoff(&revoked_json).send(&service).await;
    assert_eq!(replay.status_code.unwrap(), StatusCode::OK);
    assert_eq!(
        replay
            .take_json::<arkret_push::PushRegistrationHandoffResponseBody>()
            .await
            .unwrap(),
        revoked_outcome
    );
    let mut original = signed_handoff(&request_body).send(&service).await;
    assert_eq!(original.status_code.unwrap(), StatusCode::OK);
    assert_eq!(original.take_json::<Value>().await.unwrap(), outcome);
    assert!(
        store
            .resolve(
                &source,
                active.push_target_id(),
                active.push_registration_handle(),
                "https://push.example.com/"
            )
            .await
            .unwrap()
            .is_none()
    );

    let mut describe = TestClient::get("http://127.0.0.1/_arkret/describe")
        .send(&service)
        .await;
    assert_eq!(describe.status_code.unwrap(), StatusCode::OK);
    let describe = describe.take_json::<Value>().await.unwrap();
    assert!(
        describe["supported_operation_bundles"]
            .as_array()
            .unwrap()
            .contains(&json!(
                super::super::server_describe::REGISTRATION_HANDOFF_BUNDLE_ID
            ))
    );
}

fn signed_handoff(body: &Value) -> salvo::test::RequestBuilder {
    let target = "http://127.0.0.1/_arkret/edge/push/registrations/apply";
    let bytes = serde_json::to_vec(body).unwrap();
    let (digest, input, signature) = sign_handoff_request([1_u8; 32], target, &bytes);
    let request = TestClient::post(target);
    request
        .add_header("host", "127.0.0.1", true)
        .add_header("content-digest", digest, true)
        .add_header("signature-input", input, true)
        .add_header("signature", signature, true)
        .add_header(
            SOURCE_SERVICE_ID_HEADER,
            "ak:did_core:web:sync.example.com",
            true,
        )
        .add_header(
            DESTINATION_SERVICE_ID_HEADER,
            "ak:did_core:web:push.example.com",
            true,
        )
        .json(body)
}

#[tokio::test]
async fn handoff_route_is_gated_when_unadvertised_and_rejects_unsigned_when_enabled() {
    let disabled_service = handoff_test_service();
    let mut disabled = TestClient::post("http://127.0.0.1/_arkret/edge/push/registrations/apply")
        .add_header(
            SOURCE_SERVICE_ID_HEADER,
            "ak:did_core:web:station.example",
            true,
        )
        .add_header(
            DESTINATION_SERVICE_ID_HEADER,
            "ak:did_core:web:push.example",
            true,
        )
        .json(&body())
        .send(&disabled_service)
        .await;
    assert_problem_reason(
        &mut disabled,
        StatusCode::NOT_FOUND,
        "not_found",
        "unrecognized_endpoint",
    )
    .await;

    let resolution = test_gateway_service_resolution();
    let mut state = AppState::new(Arc::new(PushkinRegistry::new(HashMap::new())));
    state.notify_auth.gateway_service_did = Some(resolution.normalized_did_document.id.to_string());
    state.public_base_url = resolution.projection().unwrap().base_url;
    state.gateway_service_resolution = Some(Arc::new(resolution.clone()));
    state.registration_handoff = Some(Arc::new(RegistrationHandoffStore::lazy_for_test(
        resolution.service_id,
    )));
    let service = Service::new(build_router(Arc::new(state)));

    let mut response = TestClient::post("http://127.0.0.1/_arkret/edge/push/registrations/apply")
        .add_header(
            SOURCE_SERVICE_ID_HEADER,
            "ak:did_core:web:station.example",
            true,
        )
        .add_header(
            DESTINATION_SERVICE_ID_HEADER,
            "ak:did_core:web:push.example",
            true,
        )
        .json(&body())
        .send(&service)
        .await;

    assert_eq!(response.status_code.unwrap(), StatusCode::UNAUTHORIZED);
    let problem = response.take_json::<Value>().await.unwrap();
    assert_eq!(problem["status"], StatusCode::UNAUTHORIZED.as_u16());
    assert_eq!(
        problem["type"],
        "https://arkret.org/problems/unauthenticated"
    );
    assert_eq!(problem["reason_code"], "http_signature_required");
    assert_eq!(problem["recovery_class"], "reauthenticate_or_recover");
}

#[tokio::test]
async fn signed_revoke_reports_retryable_storage_outage_without_a_receipt() {
    let resolution = test_gateway_service_resolution();
    let mut state = AppState::new(Arc::new(PushkinRegistry::new(HashMap::new())));
    state.notify_auth = notify_auth_config();
    state.public_base_url = resolution.projection().unwrap().base_url;
    state.notify_nonce_store = Some(Arc::new(crate::nonce_store::NonceStore::memory(
        Duration::from_secs(300),
    )));
    // The lazy pool targets an unavailable database on loopback.
    state.registration_handoff = Some(Arc::new(RegistrationHandoffStore::lazy_for_test(
        resolution.service_id.clone(),
    )));
    state.gateway_service_resolution = Some(Arc::new(resolution));
    let service = Service::new(build_router(Arc::new(state)));
    let active: arkret_push::PushRegistrationHandoffRequestBody =
        serde_json::from_value(body()).unwrap();
    let revoke = arkret_push::PushRegistrationHandoffRequestBody::Revoked {
        push_registration_handle: active.push_registration_handle().clone(),
        push_target_id: active.push_target_id().clone(),
    };
    let mut response = signed_handoff(&serde_json::to_value(revoke).unwrap())
        .send(&service)
        .await;
    let problem = assert_problem_reason(
        &mut response,
        StatusCode::SERVICE_UNAVAILABLE,
        "temporarily_unavailable",
        "service_unavailable",
    )
    .await;
    assert_eq!(problem["recovery_class"], "retry_exact_backoff");
    assert!(problem.get("receipt").is_none());
}
