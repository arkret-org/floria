//! The public gateway accepts only blind or visible envelopes.
use std::sync::Arc;
use std::sync::atomic::Ordering;

use salvo::http::StatusCode;
use serde_json::json;

use super::*;

#[tokio::test]
async fn private_routing_fields_are_rejected_before_fanout() {
    let pushkin = Arc::new(TestPushkin::new("com.example.app", TestBehavior::Accept));
    let calls = pushkin.calls.clone();
    let service = test_service(vec![("com.example.app", pushkin)]);
    let mut cases = vec![
        ("event_kind", json!(42)),
        ("reason_code", json!("historical_only")),
        (
            "audit_envelope",
            json!({"access_kind":"e2ee_late_recovery"}),
        ),
    ];
    for kind in [
        "ak.self.agent.pause",
        "ak.self.agent.resume",
        "ak.self.agent.deactivate",
        "ak.agent.action_request",
        "ak.agent.action_approve",
        "ak.agent.action_reject",
        "ak.message.create",
    ] {
        cases.push(("event_kind", json!(kind)));
    }
    for (field, value) in cases {
        let mut body = payload(vec![device("com.example.app", "would-be-pushed-token")]);
        body[field] = value;
        let response = authenticated_notify_request("http://127.0.0.1/_arkret/edge/push/notify")
            .json(&body)
            .send(&service)
            .await;
        assert_eq!(
            response.status_code.unwrap(),
            StatusCode::BAD_REQUEST,
            "{field}"
        );
        assert_eq!(calls.load(Ordering::SeqCst), 0);
    }
}
