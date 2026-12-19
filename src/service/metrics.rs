use std::time::{Duration, Instant};

use arkret_push::PushNotificationEnvelope;
use salvo::http::StatusCode;
use salvo::http::header::{HeaderName, HeaderValue};
use salvo::prelude::*;
use serde::Serialize;

use crate::metrics as app_metrics;
use crate::models::NotificationExt;

pub(crate) fn record_delivery(
    notification: &PushNotificationEnvelope,
    provider: &str,
    outcome: &str,
) {
    app_metrics::notify_delivery_outcome_by_provider(provider, outcome, 1);
    if outcome != "accepted" {
        return;
    }
    let scope_kind = if notification.scope_route_token().is_some() {
        "scope"
    } else {
        "realm"
    };
    app_metrics::notify_delivery_by_scope(provider, scope_kind);
}

pub(super) fn render_problem(
    res: &mut Response,
    status: StatusCode,
    envelope: arkret_wire::Problem,
) {
    let problem = envelope.with_status(status.as_u16());
    let mut output = salvo::http::Problem::new(status)
        .kind(problem.problem_type)
        .title(problem.title)
        .detail(problem.detail)
        .with_extensions(
            problem
                .extensions
                .into_iter()
                .collect::<serde_json::Map<_, _>>(),
        );
    if let Some(instance) = problem.instance {
        output = output.instance(instance);
    }
    res.render(output);
}

pub(super) fn finish_error(
    res: &mut Response,
    status: StatusCode,
    code: &str,
    body: &str,
    retry_after: Option<Duration>,
    request_id: Option<&str>,
    started: Instant,
) {
    if let Some(retry_after) = retry_after {
        let seconds = retry_after.as_secs().max(1).to_string();
        let _ = res.add_header(
            HeaderName::from_static("retry-after"),
            HeaderValue::from_str(&seconds).unwrap_or_else(|_| HeaderValue::from_static("1")),
            true,
        );
    }
    let request_id = request_id
        .map(ToOwned::to_owned)
        .unwrap_or_else(|| arkret_wire::new_prefixed_uuid7("ak:request:"));
    let body = arkret_wire::Problem::from_code(code, body)
        .with_instance(request_id)
        .with_retry_after_ms(
            retry_after.map(|value| value.as_millis().min(u64::MAX as u128) as u64),
        );
    render_problem(res, status, body);
    app_metrics::pushgateway_response(status);
    app_metrics::observe_notify_handle(status, started.elapsed());
}

pub(super) fn finish_json<T: Serialize + Send>(
    res: &mut Response,
    status: StatusCode,
    body: T,
    started: Instant,
) {
    res.status_code(status);
    res.render(Json(body));
    app_metrics::pushgateway_response(status);
    app_metrics::observe_notify_handle(status, started.elapsed());
}
