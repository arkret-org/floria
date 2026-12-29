use std::sync::Arc;
use std::time::Instant;

use salvo::http::StatusCode;
use salvo::prelude::*;

use crate::AppState;
#[cfg(test)]
use crate::auth::{DESTINATION_SERVICE_ID_HEADER, SOURCE_SERVICE_ID_HEADER};
use crate::config::AccessLogConfig;

mod health;
mod integration_describe;
mod internal;
mod metrics;
pub(crate) use metrics::record_delivery;
mod notify;
mod registration_handoff;
mod server_describe;
mod service_resolution;

pub const MAX_REQUEST_SIZE: usize = 512 * 1024;

fn notify_route(path: &'static str) -> Router {
    Router::with_path(path)
        .post(notify::notify)
        .get(notify::notify_method_not_allowed)
        .put(notify::notify_method_not_allowed)
        .delete(notify::notify_method_not_allowed)
}

#[handler]
async fn discard_forwarding_headers(req: &mut Request) {
    let names: Vec<_> = req
        .headers()
        .keys()
        .filter(|name| {
            matches!(name.as_str(), "forwarded" | "x-real-ip")
                || name.as_str().starts_with("x-forwarded-")
        })
        .cloned()
        .collect();
    for name in names {
        req.headers_mut().remove(name);
    }
}

pub fn build_router(state: Arc<AppState>) -> Router {
    Router::with_hoop(discard_forwarding_headers)
        .hoop(affix_state::inject(state))
        .hoop(operation_binding_middleware)
        .push(notify_route("_arkret/edge/push/notify"))
        .push(
            Router::with_path("_arkret/edge/push/registrations/apply")
                .post(registration_handoff::apply),
        )
        .push(Router::with_path("_arkret/describe").get(server_describe::describe))
        .push(
            Router::with_path("_arkret/open/services/{service_id}/resolution")
                .get(service_resolution::publish),
        )
        .push(
            Router::with_path("_floria")
                .hoop(internal::require_internal_auth)
                .push(
                    Router::with_path("integration/describe")
                        .get(integration_describe::integration_describe),
                )
                .push(
                    Router::with_path("admin/push/status/{idempotency_key}")
                        .get(internal::push_status),
                )
                .push(Router::with_path("admin/push/dead-letters").get(internal::push_dead_letters))
                .push(Router::with_path("admin/hardening").get(health::hardening)),
        )
        .push(Router::with_path("health").get(health::health))
        .push(Router::with_path("ready").get(health::ready))
        .push(Router::with_path("readyz").get(health::readyz))
}

pub fn build_router_with_access_log(state: Arc<AppState>, access_log: &AccessLogConfig) -> Router {
    let use_forwarded_for = access_log.x_forwarded_for;
    build_router(state).hoop(AccessLogger { use_forwarded_for })
}

struct AccessLogger {
    use_forwarded_for: bool,
}

#[handler]
impl AccessLogger {
    async fn handle(
        &self,
        req: &mut Request,
        depot: &mut Depot,
        res: &mut Response,
        ctrl: &mut FlowCtrl,
    ) {
        let method = req.method().clone();
        let path = req.uri().path().to_owned();
        let remote_addr = if self.use_forwarded_for {
            req.header::<String>("x-forwarded-for")
                .and_then(|value| {
                    value
                        .split(',')
                        .next()
                        .map(str::trim)
                        .filter(|value| !value.is_empty())
                        .map(ToOwned::to_owned)
                })
                .unwrap_or_else(|| req.remote_addr().to_string())
        } else {
            req.remote_addr().to_string()
        };
        let started = Instant::now();

        ctrl.call_next(req, depot, res).await;

        let status = res.status_code.unwrap_or(StatusCode::OK).as_u16();
        let elapsed = started.elapsed();

        if path == "/health" || path == "/ready" || path == "/readyz" {
            tracing::debug!(
                method = %method,
                path = %path,
                status = status,
                duration_ms = elapsed.as_millis() as u64,
                remote = %remote_addr,
                "request handled"
            );
        } else {
            tracing::info!(
                method = %method,
                path = %path,
                status = status,
                duration_ms = elapsed.as_millis() as u64,
                remote = %remote_addr,
                "request handled"
            );
        }
    }
}

#[handler]
async fn operation_binding_middleware(
    req: &mut Request,
    depot: &mut Depot,
    res: &mut Response,
    ctrl: &mut FlowCtrl,
) {
    let path = req.uri().path();
    if path.starts_with("/_arkret/")
        && let Ok(state) = depot.get_typed::<Arc<AppState>>()
        && let Some(operation) =
            arkret_wire::ServiceOperationId::from_http_request(req.method().as_str(), path)
    {
        if !server_describe::supports_http_operation(state.as_ref(), operation) {
            metrics::render_problem(
                res,
                StatusCode::NOT_FOUND,
                arkret_wire::Problem::from_code(
                    arkret_wire::ReasonCode::UNRECOGNIZED_ENDPOINT,
                    format!(
                        "operation `{}` is not enabled on this service",
                        operation.as_str()
                    ),
                )
                .with_instance(arkret_wire::new_prefixed_uuid7("ak:request:")),
            );
            ctrl.skip_rest();
            return;
        }
        let started = Instant::now();
        if let Err((status, code, detail)) = check_http_selector(req, operation).await {
            metrics::finish_error(res, status, code, detail, None, None, started);
            ctrl.skip_rest();
            return;
        }
    }
    ctrl.call_next(req, depot, res).await;
}

async fn check_http_selector(
    req: &mut Request,
    operation: arkret_wire::ServiceOperationId,
) -> Result<(), (StatusCode, &'static str, &'static str)> {
    use arkret_server::http_selector::{self, SelectorError};
    use arkret_wire::{ErrorCode, ReasonCode};
    use salvo::http::ParseError;

    // Salvo caches the bounded raw body for the handler's signature check.
    // Do not parse it or claim a nonce before selecting the registered subject.
    req.payload_with_max_size(MAX_REQUEST_SIZE)
        .await
        .map_err(|error| match error {
            ParseError::PayloadTooLarge => (
                StatusCode::PAYLOAD_TOO_LARGE,
                ErrorCode::PAYLOAD_TOO_LARGE,
                "request body exceeds 512 KiB",
            ),
            _ => (
                StatusCode::BAD_REQUEST,
                ErrorCode::SCHEMA_VIOLATION,
                "failed to read request body",
            ),
        })?;
    http_selector::check(
        operation,
        req.headers().keys().map(|name| name.as_str()),
        req.queries().iter_all().any(|(name, _)| name == "presign"),
        false,
    )
    .map_err(|reason| match reason {
        SelectorError::Unauthenticated => (
            StatusCode::UNAUTHORIZED,
            ErrorCode::UNAUTHENTICATED,
            "invalid HTTP subject selector",
        ),
        SelectorError::SignatureRequired => (
            StatusCode::UNAUTHORIZED,
            ReasonCode::HTTP_SIGNATURE_REQUIRED,
            "HTTP signature required",
        ),
        SelectorError::PresignWithAuthorization => (
            StatusCode::BAD_REQUEST,
            ReasonCode::PARAM_INVALID,
            "presign conflicts with Authorization",
        ),
    })
}

#[cfg(test)]
mod tests;
