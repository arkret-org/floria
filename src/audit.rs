use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::PathBuf;

use anyhow::{Context, Result, anyhow};
use arkret_wire::DidCoreId;
use async_trait::async_trait;
use serde::{Deserialize, Serialize};
use tokio::sync::{mpsc, oneshot};

use crate::models::RejectedDevice;

#[async_trait]
pub trait AuditSink: Send + Sync {
    async fn record(&self, event: &AuditEvent) -> Result<()>;
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(tag = "event_type", rename_all = "snake_case")]
pub enum AuditEvent {
    #[serde(rename = "org.arkret.floria.audit.policy_access")]
    PolicyAccess {
        request_id: String,
        /// Absent only for an explicitly auth-disabled development request.
        #[serde(skip_serializing_if = "Option::is_none")]
        origin_id: Option<DidCoreId>,
        /// Absent when the auth-disabled development path has no destination
        /// binding or when no gateway destination identity is configured.
        #[serde(skip_serializing_if = "Option::is_none")]
        destination_id: Option<DidCoreId>,
        access_kind: String,
    },
    // Floria's audit-sink record is an implementation event, not an Arkret
    // wire event kind. Product-local names must not occupy the `ak.*`
    // protocol namespace.
    #[serde(rename = "org.arkret.floria.audit.push_rejected_devices")]
    RejectedDevices {
        request_id: String,
        /// Absent only for an explicitly auth-disabled development request.
        #[serde(skip_serializing_if = "Option::is_none")]
        origin_id: Option<DidCoreId>,
        devices: Vec<RejectedDevice>,
    },
}

#[derive(Debug)]
pub struct JsonlAuditSink {
    sender: mpsc::Sender<AuditWrite>,
}

struct AuditWrite {
    line: Vec<u8>,
    done: oneshot::Sender<Result<(), String>>,
}

impl JsonlAuditSink {
    pub fn new(path: impl Into<PathBuf>) -> Self {
        let path = path.into();
        let (sender, mut receiver) = mpsc::channel::<AuditWrite>(4096);
        std::thread::Builder::new()
            .name("floria-audit".into())
            .spawn(move || {
                let mut bytes = Vec::new();
                let mut replies = Vec::new();
                while let Some(mut entry) = receiver.blocking_recv() {
                    bytes.clear();
                    loop {
                        bytes.extend_from_slice(&entry.line);
                        replies.push(entry.done);
                        if replies.len() >= 128 {
                            break;
                        }
                        let Ok(next) = receiver.try_recv() else { break };
                        entry = next;
                    }
                    // Reopen for each batch to honor external log rotation.
                    let result = append_batch(&path, &bytes).map_err(|error| {
                        format!("audit write failed for {}: {error}", path.display())
                    });
                    for done in replies.drain(..) {
                        let _ = done.send(result.clone());
                    }
                }
            })
            .expect("start audit writer");
        Self { sender }
    }
}

fn append_batch(path: &std::path::Path, bytes: &[u8]) -> std::io::Result<()> {
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent)?;
    }
    let mut file = OpenOptions::new().create(true).append(true).open(path)?;
    file.write_all(bytes)?;
    file.flush()
}

#[async_trait]
impl AuditSink for JsonlAuditSink {
    async fn record(&self, event: &AuditEvent) -> Result<()> {
        let permit = self
            .sender
            .reserve()
            .await
            .context("audit writer stopped")?;
        let (done, result) = oneshot::channel();
        let mut line = serde_json::to_vec(event)?;
        line.push(b'\n');
        permit.send(AuditWrite { line, done });
        result
            .await
            .context("audit writer stopped")?
            .map_err(anyhow::Error::msg)
    }
}

#[derive(Debug, Clone)]
pub struct HttpAuditSink {
    client: reqwest::Client,
    endpoint: String,
    bearer_token: Option<String>,
}

impl HttpAuditSink {
    pub fn new(endpoint: impl Into<String>, bearer_token: Option<String>) -> Self {
        Self {
            // Bound connect + overall time so a stalled audit endpoint
            // cannot block the dispatch path indefinitely (mirrors the
            // pushkin reqwest_support CONNECT_TIMEOUT / REQUEST_TIMEOUT).
            client: reqwest::Client::builder()
                .https_only(true)
                .connect_timeout(std::time::Duration::from_secs(5))
                .timeout(std::time::Duration::from_secs(30))
                .dns_resolver(crate::egress::dns_resolver())
                .redirect(reqwest::redirect::Policy::none())
                .build()
                .expect("build audit HTTP client"),
            endpoint: endpoint.into(),
            bearer_token,
        }
    }

    pub fn endpoint(&self) -> &str {
        &self.endpoint
    }
}

#[async_trait]
impl AuditSink for HttpAuditSink {
    async fn record(&self, event: &AuditEvent) -> Result<()> {
        let endpoint =
            crate::egress::validate_http_url_for_egress(&self.endpoint, "audit endpoint")
                .map_err(|error| anyhow!(error))?;
        let mut request = self.client.post(endpoint).json(event);
        if let Some(token) = self.bearer_token.as_deref() {
            request = request.bearer_auth(token);
        }
        request
            .send()
            .await
            .with_context(|| format!("failed to POST audit event to {}", self.endpoint))?
            .error_for_status()
            .with_context(|| format!("audit endpoint {} rejected the event", self.endpoint))?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use std::time::{SystemTime, UNIX_EPOCH};

    use super::*;

    #[tokio::test]
    async fn jsonl_sink_appends_events() {
        let unique = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let path = std::env::temp_dir().join(format!(
            "floria-audit-{}-{unique}.jsonl",
            std::process::id()
        ));
        let sink = JsonlAuditSink::new(&path);
        let event = AuditEvent::PolicyAccess {
            request_id: "req-1".to_owned(),
            origin_id: Some(DidCoreId::new("ak:did_core:web:sync.example.com".to_owned()).unwrap()),
            destination_id: Some(
                DidCoreId::new("ak:did_core:web:push.example.com".to_owned()).unwrap(),
            ),
            access_kind: "e2ee_late_recovery".to_owned(),
        };

        let (one, two) = tokio::join!(sink.record(&event), sink.record(&event));
        one.unwrap();
        two.unwrap();
        assert!(
            JsonlAuditSink::new(path.join("invalid"))
                .record(&event)
                .await
                .is_err()
        );

        let body = fs::read_to_string(&path).unwrap();
        let lines = body.lines().collect::<Vec<_>>();
        assert_eq!(lines.len(), 2);
        let parsed: AuditEvent = serde_json::from_str(lines[0]).unwrap();
        assert_eq!(parsed, event);
        fs::remove_file(&path).expect("remove audit test file");
    }
}
