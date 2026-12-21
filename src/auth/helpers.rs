use std::time::{Duration, SystemTime, UNIX_EPOCH};

use anyhow::{Result, anyhow};
use salvo::http::StatusCode;
use salvo::prelude::Request;

use super::AuthFailure;

pub(super) fn reject_query_string_auth(req: &Request) -> Result<(), AuthFailure> {
    let Some(query) = req.uri().query() else {
        return Ok(());
    };

    for pair in query.split('&') {
        let name = pair.split_once('=').map_or(pair, |(name, _)| name);
        if is_forbidden_query_auth_param(name) {
            return Err(AuthFailure {
                status: StatusCode::BAD_REQUEST,
                code: arkret_wire::error_codes::ErrorCode::SCHEMA_VIOLATION,
                message: "query string authentication is not allowed".to_owned(),
            });
        }
    }

    Ok(())
}

fn is_forbidden_query_auth_param(name: &str) -> bool {
    matches!(
        name.to_ascii_lowercase().as_str(),
        "access_token"
            | "session_token"
            | "api_key"
            | "auth"
            | "authorization"
            | "signature"
            | "token"
            | "bearer_token"
    )
}

pub(super) fn optional_header(req: &Request, name: &str) -> Option<String> {
    req.header::<String>(name)
        .map(|value| value.trim().to_owned())
        .filter(|value| !value.is_empty())
}

pub(super) fn authority(req: &Request) -> Result<String, AuthFailure> {
    let invalid = || AuthFailure {
        status: StatusCode::UNAUTHORIZED,
        code: arkret_wire::error_codes::ErrorCode::SIGNATURE_INVALID,
        message: "request authority is missing or ambiguous".to_owned(),
    };
    let mut hosts = req.headers().get_all("host").iter();
    let host = hosts
        .next()
        .map(|value| value.to_str().map(str::trim))
        .transpose()
        .map_err(|_| invalid())?;
    let absolute = req.uri().authority().map(|value| value.as_str());
    if hosts.next().is_some()
        || matches!((host, absolute), (Some(a), Some(b)) if !a.eq_ignore_ascii_case(b))
    {
        return Err(invalid());
    }
    absolute
        .or(host)
        .filter(|value| !value.is_empty() && !value.contains(['/', '?', '#', '@', ',', ' ', '\t']))
        .map(str::to_owned)
        .ok_or_else(invalid)
}

pub(super) fn target_uri(req: &Request) -> Result<String, AuthFailure> {
    let authority = authority(req)?;
    if req.uri().scheme_str().is_some() && req.uri().authority().is_some() {
        return Ok(req.uri().to_string());
    }

    let scheme = req.scheme().as_str();
    let path_and_query = req
        .uri()
        .path_and_query()
        .map(|value| value.as_str().to_owned())
        .unwrap_or_else(|| req.uri().path().to_owned());
    Ok(format!("{scheme}://{authority}{path_and_query}"))
}

#[cfg(test)]
#[test]
fn untrusted_forwarding_cannot_rewrite_the_signed_target() {
    let mut req = Request::new();
    *req.uri_mut() = "/notify?part=2".parse().unwrap();
    req.headers_mut()
        .insert("host", "push.example".parse().unwrap());
    let expected = target_uri(&req).unwrap();
    req.headers_mut()
        .insert("x-forwarded-proto", "forged".parse().unwrap());
    req.headers_mut()
        .insert("x-forwarded-host", "forged.example".parse().unwrap());
    assert_eq!(target_uri(&req).unwrap(), expected);
    assert!(expected.ends_with("://push.example/notify?part=2"));
    *req.uri_mut() = "https://other.example/notify?part=2".parse().unwrap();
    assert!(target_uri(&req).is_err());
    *req.uri_mut() = "/notify?part=2".parse().unwrap();
    req.headers_mut()
        .append("host", "push.example".parse().unwrap());
    assert!(target_uri(&req).is_err());
}

pub(super) fn is_truthy(value: &str) -> bool {
    matches!(
        value.trim().to_ascii_lowercase().as_str(),
        "1" | "true" | "yes" | "success" | "verified"
    )
}

pub(super) fn unix_now_secs() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_else(|_| Duration::from_secs(0))
        .as_secs() as i64
}

pub fn redact_url_credentials(url: &str) -> String {
    match reqwest::Url::parse(url) {
        Ok(mut parsed) => {
            if !parsed.username().is_empty() {
                let _ = parsed.set_username("***");
            }
            if parsed.password().is_some() {
                let _ = parsed.set_password(Some("***"));
            }
            parsed.to_string()
        }
        Err(_) => url.to_owned(),
    }
}

pub fn signature_public_key_hex(signing_key_seed_hex: &str) -> Result<String> {
    let bytes = hex::decode(signing_key_seed_hex)?;
    let seed: [u8; 32] = bytes
        .try_into()
        .map_err(|_| anyhow!("signing key seed must be 32 bytes"))?;
    let signing_key = ed25519_dalek::SigningKey::from_bytes(&seed);
    Ok(hex::encode(signing_key.verifying_key().to_bytes()))
}
