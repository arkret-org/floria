use arkret_signatures::{PublicKeyMaterial, verify_ed25519_detached_jws_payload_proof};

use super::*;

fn source(value: &str) -> DidCoreId {
    arkret_wire::project_did_to_core_id(&arkret_wire::Did::new(value).unwrap()).unwrap()
}

fn store() -> RegistrationHandoffStore {
    RegistrationHandoffStore {
        pool: PostgresPool::new("postgres://localhost/floria", "unused test pool").unwrap(),
        table: SqlTableName::parse("handoff_test", "test").unwrap(),
        gateway_id: source("did:web:gateway.example"),
        verification_method: DidUrl::new("did:web:gateway.example#receipt").unwrap(),
        signing_key: Arc::new(ed25519_dalek::SigningKey::from_bytes(&[7_u8; 32])),
        encryption_master_key: [11_u8; 32],
    }
}

fn active_request() -> PushRegistrationHandoffRequestBody {
    serde_json::from_value(serde_json::json!({
        "registration_id": "registration_0123456789abcdef",
        "push_target_id": "ak:pseudonym:push:kosc9iQ4gVct1OB-b6X364WIFIsJFVbVzn7BMBs1sm8",
        "device_id": "ak:device:01904100-0000-7000-8000-000000000001",
        "state": "active",
        "push_key": "provider-secret",
        "platform": "apns",
        "app_id": "org.arkret.fixture",
        "visible_notification_opted_in": false
    }))
    .unwrap()
}

#[test]
fn receipt_signs_the_sdk_owned_binding() {
    let store = store();
    let request = active_request();
    let source = source("did:web:station.example");
    let receipt = store
        .build_receipt(&source, &request, request.request_digest().unwrap())
        .unwrap();

    receipt
        .validate_for_handoff(&request, &source, &store.gateway_id)
        .unwrap();
    verify_ed25519_detached_jws_payload_proof(
        &receipt.proof,
        &receipt.proof_binding_bytes().unwrap(),
        &PublicKeyMaterial::Ed25519Raw {
            bytes: store.signing_key.verifying_key().to_bytes().to_vec(),
        },
    )
    .unwrap();
    assert!(
        !serde_json::to_string(&receipt)
            .unwrap()
            .contains("provider-secret")
    );
}

#[test]
fn provider_route_ciphertext_is_bound_to_tenant_and_registration() {
    let store = store();
    let source_a = source("did:web:station-a.example");
    let source_b = source("did:web:station-b.example");
    let request = active_request();
    let PushRegistrationHandoffRequestBody::Active {
        push_key,
        platform,
        app_id,
        visible_notification_opt_in,
        expires_at,
        ..
    } = request
    else {
        unreachable!()
    };
    let route = EncryptedProviderRoute {
        push_key,
        platform,
        app_id,
        visible_notification_opt_in,
        expires_at,
    };
    let registration_id = "registration_0123456789abcdef";
    let sealed = store
        .seal_route(&source_a, registration_id, &route)
        .unwrap();

    let opened = store
        .open_route(&source_a, registration_id, &sealed)
        .unwrap();
    assert_eq!(opened.push_key.as_str(), "provider-secret");
    assert!(
        store
            .open_route(&source_b, registration_id, &sealed)
            .is_err()
    );
    assert!(
        store
            .open_route(&source_a, "registration_fedcba9876543210", &sealed)
            .is_err()
    );
}

#[test]
fn advisory_lock_keys_are_postgres_text_and_unambiguous() {
    let first = advisory_lock_key("route", ["ab", "c"]);
    let second = advisory_lock_key("route", ["a", "bc"]);
    assert_ne!(first, second);
    assert!(!first.as_bytes().contains(&0));
    assert_eq!(first, "route|2:ab|1:c");
}

#[tokio::test]
async fn postgres_handoff_is_exactly_replayable_and_terminal() {
    let postgres_url = std::env::var("FLORIA_HANDOFF_TEST_DATABASE_URL")
        .expect("FLORIA_HANDOFF_TEST_DATABASE_URL is required for this PostgreSQL test");
    let gateway = source("did:web:gateway.example");
    let mut config = RegistrationHandoffConfig::default();
    config.postgres_url = Some(postgres_url);
    config.encryption_key_hex = Some(hex::encode([11_u8; 32]));
    config.receipt_signing_key_seed_hex = Some(hex::encode([7_u8; 32]));
    config.receipt_verification_method = Some("did:web:gateway.example#receipt".to_owned());
    let store = RegistrationHandoffStore::from_config(&config, gateway.clone())
        .await
        .unwrap()
        .unwrap();
    let source = source(&format!(
        "did:web:station-{}.example",
        uuid::Uuid::new_v4().simple()
    ));
    let registration_id = format!("registration_{}", uuid::Uuid::new_v4().simple());
    let request: PushRegistrationHandoffRequestBody = serde_json::from_value(serde_json::json!({
        "registration_id": registration_id,
        "push_target_id": "ak:pseudonym:push:kosc9iQ4gVct1OB-b6X364WIFIsJFVbVzn7BMBs1sm8",
        "device_id": "ak:device:01904100-0000-7000-8000-000000000001",
        "state": "active",
        "push_key": "provider-secret",
        "platform": "apns",
        "app_id": "org.arkret.fixture",
        "visible_notification_opted_in": false
    }))
    .unwrap();
    let first = store
        .apply(source.clone(), gateway.clone(), request.clone())
        .await
        .unwrap();
    let replay = store
        .apply(source.clone(), gateway.clone(), request.clone())
        .await
        .unwrap();
    assert_eq!(first, replay);
    assert_eq!(
        store
            .resolve(
                &source,
                request.push_target_id(),
                request.device_id(),
                "https://gateway.example/",
            )
            .await
            .unwrap()
            .unwrap()
            .push_key
            .as_str(),
        "provider-secret"
    );

    let conflicting: PushRegistrationHandoffRequestBody =
        serde_json::from_value(serde_json::json!({
            "registration_id": registration_id,
            "push_target_id": request.push_target_id(),
            "device_id": request.device_id(),
            "state": "active",
            "push_key": "different-secret",
            "platform": "apns",
            "app_id": "org.arkret.fixture",
            "visible_notification_opted_in": false
        }))
        .unwrap();
    assert!(matches!(
        store
            .apply(source.clone(), gateway.clone(), conflicting)
            .await,
        Err(ApplyRegistrationError::Conflict)
    ));

    let revoked: PushRegistrationHandoffRequestBody = serde_json::from_value(serde_json::json!({
        "registration_id": registration_id,
        "push_target_id": request.push_target_id(),
        "device_id": request.device_id(),
        "state": "revoked"
    }))
    .unwrap();
    store
        .apply(source.clone(), gateway.clone(), revoked.clone())
        .await
        .unwrap();
    assert!(
        store
            .resolve(
                &source,
                revoked.push_target_id(),
                revoked.device_id(),
                "https://gateway.example/",
            )
            .await
            .unwrap()
            .is_none()
    );
    assert_eq!(
        store
            .apply(source.clone(), gateway.clone(), request)
            .await
            .unwrap(),
        first
    );

    let provider_invalid_request: PushRegistrationHandoffRequestBody =
        serde_json::from_value(serde_json::json!({
            "registration_id": format!("registration_{}", uuid::Uuid::new_v4().simple()),
            "push_target_id": revoked.push_target_id(),
            "device_id": revoked.device_id(),
            "state": "active",
            "push_key": "provider-invalid-secret",
            "platform": "apns",
            "app_id": "org.arkret.fixture",
            "visible_notification_opted_in": false
        }))
        .unwrap();
    store
        .apply(
            source.clone(),
            gateway.clone(),
            provider_invalid_request.clone(),
        )
        .await
        .unwrap();
    let provider_invalid_registration = store
        .resolve(
            &source,
            provider_invalid_request.push_target_id(),
            provider_invalid_request.device_id(),
            "https://gateway.example/",
        )
        .await
        .unwrap()
        .unwrap();
    store
        .terminalize_provider_invalidation(&source, &provider_invalid_registration)
        .await
        .unwrap();
    assert!(
        store
            .resolve(
                &source,
                provider_invalid_request.push_target_id(),
                provider_invalid_request.device_id(),
                "https://gateway.example/",
            )
            .await
            .unwrap()
            .is_none()
    );

    let provider_invalid_revoked: PushRegistrationHandoffRequestBody =
        serde_json::from_value(serde_json::json!({
            "registration_id": provider_invalid_request.registration_id(),
            "push_target_id": provider_invalid_request.push_target_id(),
            "device_id": provider_invalid_request.device_id(),
            "state": "revoked"
        }))
        .unwrap();
    let terminal_receipt = store
        .apply(source, gateway, provider_invalid_revoked.clone())
        .await
        .unwrap();
    assert_eq!(
        terminal_receipt.receipt.state,
        PushRegistrationHandoffState::Revoked
    );
    assert_eq!(
        terminal_receipt.receipt.request_digest,
        provider_invalid_revoked.request_digest().unwrap()
    );
}

#[tokio::test]
async fn postgres_handoff_supersede_and_tenant_isolation() {
    let postgres_url = std::env::var("FLORIA_HANDOFF_TEST_DATABASE_URL")
        .expect("FLORIA_HANDOFF_TEST_DATABASE_URL is required for this PostgreSQL test");
    let gateway = source("did:web:gateway.example");
    let mut config = RegistrationHandoffConfig::default();
    config.postgres_url = Some(postgres_url);
    config.encryption_key_hex = Some(hex::encode([11_u8; 32]));
    config.receipt_signing_key_seed_hex = Some(hex::encode([7_u8; 32]));
    config.receipt_verification_method = Some("did:web:gateway.example#receipt".to_owned());
    let store = RegistrationHandoffStore::from_config(&config, gateway.clone())
        .await
        .unwrap()
        .unwrap();
    let source_a = source(&format!(
        "did:web:station-a-{}.example",
        uuid::Uuid::new_v4().simple()
    ));
    let source_b = source(&format!(
        "did:web:station-b-{}.example",
        uuid::Uuid::new_v4().simple()
    ));
    let source_c = source(&format!(
        "did:web:station-c-{}.example",
        uuid::Uuid::new_v4().simple()
    ));
    let predecessor_id = format!("registration_{}", uuid::Uuid::new_v4().simple());
    let successor_id = format!("registration_{}", uuid::Uuid::new_v4().simple());
    let target = "ak:pseudonym:push:kosc9iQ4gVct1OB-b6X364WIFIsJFVbVzn7BMBs1sm8";
    let device = "ak:device:01904100-0000-7000-8000-000000000001";
    let predecessor: PushRegistrationHandoffRequestBody =
        serde_json::from_value(serde_json::json!({
            "registration_id": predecessor_id,
            "push_target_id": target,
            "device_id": device,
            "state": "active",
            "push_key": "tenant-local-provider-secret",
            "platform": "apns",
            "app_id": "org.arkret.fixture",
            "visible_notification_opted_in": false
        }))
        .unwrap();

    let receipt_a = store
        .apply(source_a.clone(), gateway.clone(), predecessor.clone())
        .await
        .unwrap();
    let receipt_b = store
        .apply(source_b.clone(), gateway.clone(), predecessor.clone())
        .await
        .unwrap();
    assert_eq!(receipt_a.receipt.source_station_id, source_a);
    assert_eq!(receipt_b.receipt.source_station_id, source_b);
    assert_ne!(receipt_a.receipt, receipt_b.receipt);

    let successor: PushRegistrationHandoffRequestBody = serde_json::from_value(serde_json::json!({
        "registration_id": successor_id,
        "push_target_id": "ak:pseudonym:push:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
        "device_id": device,
        "state": "active",
        "push_key": "rotated-provider-secret",
        "platform": "apns",
        "app_id": "org.arkret.fixture",
        "visible_notification_opted_in": true,
        "supersedes_registration_id": predecessor.registration_id()
    }))
    .unwrap();
    store
        .apply(source_a.clone(), gateway.clone(), successor.clone())
        .await
        .unwrap();
    assert_eq!(
        store
            .resolve(
                &source_a,
                successor.push_target_id(),
                successor.device_id(),
                "https://gateway.example/",
            )
            .await
            .unwrap()
            .unwrap()
            .push_key
            .as_str(),
        "rotated-provider-secret"
    );
    assert_eq!(
        store
            .apply(source_a.clone(), gateway.clone(), predecessor.clone())
            .await
            .unwrap(),
        receipt_a
    );
    assert_eq!(
        store
            .resolve(
                &source_b,
                predecessor.push_target_id(),
                predecessor.device_id(),
                "https://gateway.example/",
            )
            .await
            .unwrap()
            .unwrap()
            .push_key
            .as_str(),
        "tenant-local-provider-secret"
    );

    let cross_tenant_successor: PushRegistrationHandoffRequestBody =
        serde_json::from_value(serde_json::json!({
            "registration_id": format!("registration_{}", uuid::Uuid::new_v4().simple()),
            "push_target_id": target,
            "device_id": device,
            "state": "active",
            "push_key": "cross-tenant-attempt",
            "platform": "apns",
            "app_id": "org.arkret.fixture",
            "visible_notification_opted_in": false,
            "supersedes_registration_id": predecessor.registration_id()
        }))
        .unwrap();
    assert!(matches!(
        store
            .apply(source_c, gateway.clone(), cross_tenant_successor)
            .await,
        Err(ApplyRegistrationError::Conflict)
    ));

    let wrong_target_revocation: PushRegistrationHandoffRequestBody =
        serde_json::from_value(serde_json::json!({
            "registration_id": successor.registration_id(),
            "push_target_id": "ak:pseudonym:push:lg8aqJ2eJjms1GQpkzloxGn8F802f8RfmfmfsC85eRo",
            "device_id": device,
            "state": "revoked"
        }))
        .unwrap();
    assert!(matches!(
        store
            .apply(source_a.clone(), gateway.clone(), wrong_target_revocation)
            .await,
        Err(ApplyRegistrationError::Conflict)
    ));
    assert!(matches!(
        store
            .apply(source_a, source("did:web:wrong-gateway.example"), successor,)
            .await,
        Err(ApplyRegistrationError::Conflict)
    ));
}
