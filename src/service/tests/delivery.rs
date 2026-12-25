use std::sync::Arc;
use std::sync::atomic::Ordering;

use super::*;

#[tokio::test]
async fn ambiguous_app_ids_are_rejected() {
    let service = test_service(vec![
        (
            "*.example.*",
            Arc::new(TestPushkin::new("*.example.*", TestBehavior::Accept)),
        ),
        (
            "com.example.a*",
            Arc::new(TestPushkin::new("com.example.a*", TestBehavior::Accept)),
        ),
    ]);

    let mut response = authenticated_notify_request("http://127.0.0.1/_arkret/edge/push/notify")
        .json(&payload(vec![device("com.example.app", "spqr")]))
        .send(&service)
        .await;

    assert_eq!(response.status_code.unwrap(), StatusCode::OK);
    assert_notify_ok(
        &mut response,
        vec![rejected(Some("com.example.app"), "spqr")],
    )
    .await;
}

#[tokio::test]
async fn takeover_is_independent_of_provider_outcome() {
    for behavior in [
        TestBehavior::Reject,
        TestBehavior::RemoteError,
        TestBehavior::TemporaryError,
        TestBehavior::InternalError,
    ] {
        let pushkin = Arc::new(TestPushkin::new("com.example.app", behavior));
        let service = test_service(vec![("com.example.app", pushkin.clone())]);
        let mut response =
            authenticated_notify_request("http://127.0.0.1/_arkret/edge/push/notify")
                .json(&payload(vec![device("com.example.app", "device")]))
                .send(&service)
                .await;
        assert_eq!(response.status_code.unwrap(), StatusCode::OK);
        assert_notify_ok(&mut response, vec![]).await;
        assert_eq!(pushkin.calls.load(Ordering::SeqCst), 0);
    }
}

#[tokio::test]
async fn unavailable_queue_never_acknowledges() {
    let mut state = AppState::new(Arc::new(PushkinRegistry::new(HashMap::new())));
    state.notify_auth = notify_auth_config();
    let service = Service::new(build_router(Arc::new(state)));
    let response = authenticated_notify_request("http://127.0.0.1/_arkret/edge/push/notify")
        .json(&payload(vec![device("com.example.app", "retry")]))
        .send(&service)
        .await;
    assert_eq!(
        response.status_code.unwrap(),
        StatusCode::SERVICE_UNAVAILABLE
    );
}

#[tokio::test]
async fn oversized_requests_are_rejected() {
    let service = test_service(vec![(
        "com.example.app",
        Arc::new(TestPushkin::new("com.example.app", TestBehavior::Accept)),
    )]);

    let response = authenticated_notify_request("http://127.0.0.1/_arkret/edge/push/notify")
        .text("x".repeat(MAX_REQUEST_SIZE + 1))
        .send(&service)
        .await;

    assert_eq!(response.status_code.unwrap(), StatusCode::PAYLOAD_TOO_LARGE);
}

#[tokio::test]
async fn per_pushkin_concurrency_limit_does_not_leak_provider_state() {
    let service = test_service(vec![(
        "com.example.app",
        Arc::new(TestPushkin::with_limit(
            "com.example.app",
            TestBehavior::SlowAccept,
            1,
        )),
    )]);

    let request_a = authenticated_notify_request("http://127.0.0.1/_arkret/edge/push/notify")
        .json(&payload(vec![device("com.example.app", "one")]))
        .send(&service);
    let request_b = authenticated_notify_request("http://127.0.0.1/_arkret/edge/push/notify")
        .idempotency_key("second")
        .json(&payload(vec![device("com.example.app", "two")]))
        .send(&service);

    let (response_a, response_b) = tokio::join!(request_a, request_b);
    let statuses = [
        response_a.status_code.unwrap(),
        response_b.status_code.unwrap(),
    ];

    assert_eq!(statuses, [StatusCode::OK, StatusCode::OK]);
}

#[tokio::test]
async fn duplicate_registration_ids_are_rejected_at_ingress() {
    let service = test_service(vec![(
        "com.example.app",
        Arc::new(TestPushkin::new("com.example.app", TestBehavior::Reject)),
    )]);

    let response = authenticated_notify_request("http://127.0.0.1/_arkret/edge/push/notify")
        .json(&payload(vec![
            device("com.example.app", "dup"),
            device("com.example.app", "dup"),
        ]))
        .send(&service)
        .await;

    assert_eq!(response.status_code.unwrap(), StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn distinct_registration_ids_are_not_deduplicated_within_one_request() {
    let pushkin = Arc::new(TestPushkin::new("com.example.app", TestBehavior::Accept));
    let calls = pushkin.calls.clone();
    let service = test_service(vec![("com.example.app", pushkin as Arc<dyn Pushkin>)]);
    let first = device("com.example.app", "shared-route");
    let second = crate::registrations::test_support::device(
        "com.example.app",
        "shared-route",
        "ak:device:0196419b-0000-7000-8000-000000000099",
    );

    let mut response = authenticated_notify_request("http://127.0.0.1/_arkret/edge/push/notify")
        .json(&payload(vec![first, second]))
        .send(&service)
        .await;

    assert_eq!(response.status_code.unwrap(), StatusCode::OK);
    assert_notify_ok(&mut response, vec![]).await;
    assert_eq!(calls.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn unknown_device_registration_is_rejected_without_dispatch() {
    let pushkin = Arc::new(TestPushkin::new("com.example.app", TestBehavior::Accept));
    let calls = pushkin.calls.clone();
    let service = test_service(vec![("com.example.app", pushkin)]);
    let unknown =
        json!({"push_registration_handle": "registration_0196419b-0000-7000-8000-ffffffffffff"});
    let mut response = authenticated_notify_request("http://127.0.0.1/_arkret/edge/push/notify")
        .json(&payload(vec![unknown.clone()]))
        .send(&service)
        .await;
    assert_eq!(response.status_code.unwrap(), StatusCode::OK);
    let body = response
        .take_json::<arkret_push::PushNotifyResponseBody>()
        .await
        .unwrap();
    assert_eq!(body.outcomes.len(), 1);
    assert_eq!(
        body.outcomes[0].push_registration_handle.as_str(),
        unknown["push_registration_handle"].as_str().unwrap()
    );
    assert_eq!(
        body.outcomes[0].gateway_status,
        arkret_push::PushNotifyGatewayStatus::Rejected
    );
    assert_eq!(
        body.outcomes[0].reason_code,
        Some(arkret_push::PushNotifyReasonCode::PushTargetUnknown)
    );
    assert_eq!(calls.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn malformed_registration_identity_is_rejected_before_registration_lookup() {
    let pushkin = Arc::new(TestPushkin::new("com.example.app", TestBehavior::Accept));
    let calls = pushkin.calls.clone();
    let service = test_service(vec![("com.example.app", pushkin)]);
    for device in [
        json!({}),
        json!({"push_registration_handle": null}),
        json!({"push_registration_handle": ""}),
        json!({"push_registration_handle": "   "}),
    ] {
        let mut response =
            authenticated_notify_request("http://127.0.0.1/_arkret/edge/push/notify")
                .json(&payload(vec![device]))
                .send(&service)
                .await;
        assert_eq!(response.status_code.unwrap(), StatusCode::BAD_REQUEST);
        assert_notify_error(&mut response, "schema_violation", true).await;
    }
    assert_eq!(calls.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn notify_cannot_supply_or_override_registration_routing_fields() {
    let pushkin = Arc::new(TestPushkin::new("com.example.app", TestBehavior::Accept));
    let calls = pushkin.calls.clone();
    let service = test_service(vec![("com.example.app", pushkin)]);
    let registered = device("com.example.app", "registered-route-only");
    for base in [
        registered,
        json!({"push_registration_handle": "registration_0196419b-0000-7000-8000-fffffffffffe"}),
    ] {
        for (field, value) in [
            ("app_id", json!("com.attacker.app")),
            ("push_key", json!("unregistered-provider-token")),
            ("platform", json!("apns")),
            ("visible_notification_opted_in", json!(true)),
        ] {
            let mut candidate = base.clone();
            candidate[field] = value;
            let mut response =
                authenticated_notify_request("http://127.0.0.1/_arkret/edge/push/notify")
                    .json(&payload(vec![candidate]))
                    .send(&service)
                    .await;
            assert_eq!(
                response.status_code.unwrap(),
                StatusCode::BAD_REQUEST,
                "notify accepted {field}"
            );
            assert_notify_error(&mut response, "schema_violation", true).await;
        }
    }
    for removed_field in [
        "timing_profile_hint",
        "mention_redirect_target_route_tokens",
    ] {
        let mut body = payload(vec![device("com.example.app", "registered-route-only")]);
        if removed_field == "timing_profile_hint" {
            body[removed_field] = json!("immediate");
        } else {
            body["route_tokens"][removed_field] = json!([]);
        }
        let mut response =
            authenticated_notify_request("http://127.0.0.1/_arkret/edge/push/notify")
                .json(&body)
                .send(&service)
                .await;
        assert_eq!(
            response.status_code.unwrap(),
            StatusCode::BAD_REQUEST,
            "notify accepted {removed_field}"
        );
        assert_notify_error(&mut response, "schema_violation", true).await;
    }
    assert_eq!(calls.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn registered_blank_provider_app_is_rejected_without_dispatch() {
    let pushkin = Arc::new(TestPushkin::new("com.example.app", TestBehavior::Accept));
    let calls = pushkin.calls.clone();
    let service = test_service(vec![("com.example.app", pushkin)]);
    // Invalid routing belongs to retained registration state. The wire carrier
    // contains only an opaque installation handle.
    let mut response = authenticated_notify_request("http://127.0.0.1/_arkret/edge/push/notify")
        .json(&payload(vec![device("   ", "blank-registered-app")]))
        .send(&service)
        .await;
    assert_eq!(response.status_code.unwrap(), StatusCode::OK);
    let body = response
        .take_json::<arkret_push::PushNotifyResponseBody>()
        .await
        .unwrap();
    assert_eq!(
        body.outcomes[0].reason_code,
        Some(arkret_push::PushNotifyReasonCode::PushTokenInvalid)
    );
    assert_eq!(calls.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn exact_replay_returns_the_original_per_device_outcomes() {
    let success_pushkin = Arc::new(TestPushkin::new("com.example.ok", TestBehavior::Accept));
    let success_calls = success_pushkin.calls.clone();
    let retry_pushkin = Arc::new(TestPushkin::new(
        "com.example.retry",
        TestBehavior::TemporaryError,
    ));
    let retry_calls = retry_pushkin.calls.clone();
    let service = test_service(vec![
        ("com.example.ok", success_pushkin as Arc<dyn Pushkin>),
        ("com.example.retry", retry_pushkin as Arc<dyn Pushkin>),
    ]);
    let request_body = payload(vec![
        device("com.example.ok", "ok"),
        device("com.example.retry", "retry"),
    ]);

    let mut first = authenticated_notify_request("http://127.0.0.1/_arkret/edge/push/notify")
        .json(&request_body)
        .send(&service)
        .await;
    assert_eq!(first.status_code.unwrap(), StatusCode::OK);

    let mut second = authenticated_notify_request("http://127.0.0.1/_arkret/edge/push/notify")
        .json(&request_body)
        .send(&service)
        .await;
    assert_eq!(second.status_code.unwrap(), StatusCode::OK);

    assert_eq!(
        first.take_json::<Value>().await.unwrap(),
        second.take_json::<Value>().await.unwrap()
    );
    assert_eq!(success_calls.load(Ordering::SeqCst), 0);
    assert_eq!(retry_calls.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn postgres_multi_process_mixed_device_replay() {
    use crate::retry_queue::{RetryQueue, RetryQueueCipher, RetryWorkerConfig, run_worker};
    let url = std::env::var("FLORIA_REGISTRATION_TEST_DATABASE_URL").unwrap();
    let child = std::env::var("FLORIA_TEST_RECEIPT_SCOPE").ok();
    let gateway = child
        .clone()
        .unwrap_or_else(|| uuid::Uuid::new_v4().to_string());
    let provider = Arc::new(TestPushkin::new("test.mixed", TestBehavior::Accept));
    let registry = PushkinRegistry::new(HashMap::from([(
        "test.mixed".to_owned(),
        provider.clone() as Arc<dyn Pushkin>,
    )]));
    let mut state = AppState::new(Arc::new(registry));
    let queue = Arc::new(
        RetryQueue::postgres(
            Default::default(),
            url.clone(),
            gateway.clone(),
            RetryQueueCipher::new(b"fixture"),
        )
        .await
        .unwrap(),
    );
    state.notify_retry_queue = Some(queue.clone());
    state.registrations = Arc::new(crate::registrations::test_support::directory());
    state.notify_auth = notify_auth_config();
    state.notify_nonce_store = Some(Arc::new(crate::nonce_store::NonceStore::memory(
        Duration::from_secs(300),
    )));
    let state = Arc::new(state);
    let service = Service::new(build_router(state.clone()));
    let id = format!("ak:device:0196419b-0000-7000-8000-{}", &gateway[24..]);
    if child.is_none() {
        crate::registrations::test_support::device("test.mixed", "opaque-token", &id);
        let spawn = || {
            std::process::Command::new(std::env::current_exe().unwrap())
                .args([
                    "--exact",
                    "service::tests::delivery::postgres_multi_process_mixed_device_replay",
                ])
                .env("FLORIA_TEST_RECEIPT_SCOPE", &gateway)
                .spawn()
                .unwrap()
        };
        let mut one = spawn();
        let mut two = spawn();
        assert!(one.wait().unwrap().success());
        assert!(two.wait().unwrap().success());
        let pool = crate::postgres_support::PostgresPool::new(&url, "receipt proof").unwrap();
        crate::registrations::test_support::database(async || {
            pool.acquire()
                .await
                .unwrap()
                .with_client(async |c| {
                    let row = c
                        .query_one(
                            "SELECT count(*) FROM floria_notify_jobs WHERE gateway=$1",
                            &[&gateway],
                        )
                        .await?;
                    assert_eq!(row.get::<_, i64>(0), 1);
                    Ok(())
                })
                .await
                .unwrap()
        });
    }
    let mut body = payload(vec![
        json!({"push_registration_handle":format!("registration_{}", id.rsplit(':').next().unwrap())}),
        json!({"push_registration_handle":"registration_0196419b-0000-7000-8000-ffffffffffff"}),
    ]);
    let endpoint = "http://127.0.0.1/_arkret/edge/push/notify";
    let mut response = authenticated_notify_request(endpoint)
        .json(&body)
        .send(&service)
        .await;
    assert_eq!(response.status_code.unwrap(), StatusCode::OK);
    let result: Value = response.take_json().await.unwrap();
    assert_eq!(result["outcomes"][0]["gateway_status"], "accepted");
    assert_eq!(result["outcomes"][1]["gateway_status"], "rejected");
    assert_eq!(provider.calls.load(Ordering::SeqCst), 0);
    if child.is_some() {
        return;
    }
    body["wakeup_kind"] = json!("mention");
    let conflict = authenticated_notify_request(endpoint)
        .json(&body)
        .send(&service)
        .await;
    assert_eq!(conflict.status_code.unwrap(), StatusCode::CONFLICT);
    let (tx, rx) = tokio::sync::watch::channel(false);
    let handle = tokio::spawn(run_worker(
        queue,
        state,
        RetryWorkerConfig {
            poll_interval: Duration::from_millis(5),
            batch_item_count: 2,
            dispatch_concurrency: 2,
        },
        rx,
    ));
    tokio::time::timeout(Duration::from_secs(5), async {
        while provider.calls.load(Ordering::SeqCst) == 0 {
            sleep(Duration::from_millis(10)).await
        }
    })
    .await
    .unwrap();
    tx.send(true).unwrap();
    handle.await.unwrap();
    assert_eq!(provider.calls.load(Ordering::SeqCst), 1);
    let pool = crate::postgres_support::PostgresPool::new(&url, "receipt proof").unwrap();
    crate::registrations::test_support::database(async || {
        pool.acquire()
            .await
            .unwrap()
            .with_client(async |c| {
                let row = c
                    .query_one(
                        "SELECT count(*) FROM floria_notify_jobs WHERE gateway=$1",
                        &[&gateway],
                    )
                    .await?;
                assert_eq!(row.get::<_, i64>(0), 0);
                c.execute(
                    "DELETE FROM floria_notify_receipts WHERE gateway=$1",
                    &[&gateway],
                )
                .await?;
                Ok(())
            })
            .await
            .unwrap()
    });
}
