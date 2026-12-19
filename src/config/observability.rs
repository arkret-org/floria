use std::fmt;

use anyhow::{Result, bail};
use serde::Deserialize;

use super::normalize_listen_addr;

#[cfg_attr(test, derive(PartialEq))]
#[derive(Debug, Clone, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct LogConfig {
    pub access: AccessLogConfig,
    pub setup: LogSetupConfig,
}

impl Default for LogConfig {
    fn default() -> Self {
        Self {
            access: AccessLogConfig::default(),
            setup: LogSetupConfig::default(),
        }
    }
}

/// Tracing-subscriber setup. Drives the global subscriber installed at
/// startup by [`crate::observability::init_telemetry`].
#[cfg_attr(test, derive(PartialEq))]
#[derive(Debug, Clone, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct LogSetupConfig {
    pub level: TracingLevel,
    pub format: TracingFormat,
    /// Optional explicit `EnvFilter` directive (e.g.
    /// `"floria=debug,tower_http=info"`). When unset, falls back to
    /// `RUST_LOG` and finally to `level`.
    pub filter: Option<String>,
}

impl Default for LogSetupConfig {
    fn default() -> Self {
        Self {
            level: TracingLevel::Info,
            format: TracingFormat::Text,
            filter: None,
        }
    }
}

#[derive(Debug, Clone, Copy, Deserialize, Default, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum TracingLevel {
    Trace,
    Debug,
    #[default]
    Info,
    Warn,
    Error,
}

impl TracingLevel {
    pub fn as_directive(self) -> &'static str {
        match self {
            TracingLevel::Trace => "trace",
            TracingLevel::Debug => "debug",
            TracingLevel::Info => "info",
            TracingLevel::Warn => "warn",
            TracingLevel::Error => "error",
        }
    }
}

#[derive(Debug, Clone, Copy, Deserialize, Default, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum TracingFormat {
    #[default]
    Text,
    Json,
}

#[cfg_attr(test, derive(PartialEq))]
#[derive(Debug, Clone, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct AccessLogConfig {
    pub x_forwarded_for: bool,
}

impl Default for AccessLogConfig {
    fn default() -> Self {
        Self {
            x_forwarded_for: false,
        }
    }
}

#[cfg_attr(test, derive(PartialEq))]
#[derive(Debug, Clone, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct MetricsConfig {
    pub prometheus: PrometheusConfig,
    pub opentracing: OpentracingConfig,
    pub sentry: SentryConfig,
}

impl Default for MetricsConfig {
    fn default() -> Self {
        Self {
            prometheus: PrometheusConfig::default(),
            opentracing: OpentracingConfig::default(),
            sentry: SentryConfig::default(),
        }
    }
}

/// OpenTelemetry / OTLP span-exporter configuration. Lives under
/// `metrics.opentracing` for parity with the rest of the metrics
/// section. Disabled by default; when enabled an OTLP endpoint must be
/// configured.
#[cfg_attr(test, derive(PartialEq))]
#[derive(Debug, Clone, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct OpentracingConfig {
    pub enabled: bool,
    pub endpoint: Option<String>,
    pub service_name: String,
    pub sample_rate: f64,
    pub timeout_seconds: u64,
}

impl Default for OpentracingConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            endpoint: None,
            service_name: "floria".to_owned(),
            sample_rate: 1.0,
            timeout_seconds: 10,
        }
    }
}

impl OpentracingConfig {
    pub fn validate(&self) -> Result<()> {
        if !self.enabled {
            return Ok(());
        }
        if self
            .endpoint
            .as_deref()
            .map(str::trim)
            .is_none_or(str::is_empty)
        {
            bail!("metrics.opentracing.enabled requires metrics.opentracing.endpoint to be set");
        }
        if !(0.0..=1.0).contains(&self.sample_rate) {
            bail!(
                "metrics.opentracing.sample_rate must be between 0.0 and 1.0; got {}",
                self.sample_rate
            );
        }
        Ok(())
    }
}

/// Sentry error-capture configuration. Hooks into the tracing
/// subscriber so any `tracing::error!` (and panics) are forwarded.
#[cfg_attr(test, derive(PartialEq))]
#[derive(Clone, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct SentryConfig {
    pub enabled: bool,
    pub dsn: Option<String>,
    pub environment: Option<String>,
    pub release: Option<String>,
    /// Fraction of error events to send (0.0–1.0).
    pub sample_rate: f64,
    /// Fraction of transactions/spans to send (0.0–1.0).
    pub traces_sample_rate: f64,
}

impl fmt::Debug for SentryConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let dsn = if self.dsn.is_some() {
            "<redacted>"
        } else {
            "<none>"
        };
        f.debug_struct("SentryConfig")
            .field("enabled", &self.enabled)
            .field("dsn", &dsn)
            .field("environment", &self.environment)
            .field("release", &self.release)
            .field("sample_rate", &self.sample_rate)
            .field("traces_sample_rate", &self.traces_sample_rate)
            .finish()
    }
}

impl Default for SentryConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            dsn: None,
            environment: None,
            release: None,
            sample_rate: 1.0,
            traces_sample_rate: 0.0,
        }
    }
}

impl SentryConfig {
    pub fn validate(&self) -> Result<()> {
        if !self.enabled {
            return Ok(());
        }
        if self.dsn.as_deref().map(str::trim).is_none_or(str::is_empty) {
            bail!("metrics.sentry.enabled requires metrics.sentry.dsn to be set");
        }
        if !(0.0..=1.0).contains(&self.sample_rate) {
            bail!(
                "metrics.sentry.sample_rate must be between 0.0 and 1.0; got {}",
                self.sample_rate
            );
        }
        if !(0.0..=1.0).contains(&self.traces_sample_rate) {
            bail!(
                "metrics.sentry.traces_sample_rate must be between 0.0 and 1.0; got {}",
                self.traces_sample_rate
            );
        }
        Ok(())
    }
}

/// Aggregated view passed to [`crate::observability::init_telemetry`].
/// Sourced from `log.setup`, `metrics.opentracing`, and `metrics.sentry`
/// — keeping the underlying config sections separate keeps user-visible
/// YAML/KDL grouped by domain (logging vs metrics) while still letting
/// the telemetry initialiser take a single argument.
#[cfg_attr(test, derive(PartialEq))]
#[derive(Debug, Clone, Default)]
pub struct ObservabilityConfig {
    pub tracing: LogSetupConfig,
    pub opentracing: OpentracingConfig,
    pub sentry: SentryConfig,
}

impl ObservabilityConfig {
    pub fn from_parts(
        tracing: LogSetupConfig,
        opentracing: OpentracingConfig,
        sentry: SentryConfig,
    ) -> Self {
        Self {
            tracing,
            opentracing,
            sentry,
        }
    }

    pub fn validate(&self) -> Result<()> {
        self.opentracing.validate()?;
        self.sentry.validate()?;
        Ok(())
    }
}

#[cfg_attr(test, derive(PartialEq))]
#[derive(Debug, Clone, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct PrometheusConfig {
    pub enabled: bool,
    pub address: String,
    pub port: u16,
}

impl Default for PrometheusConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            address: "127.0.0.1".to_owned(),
            port: 8000,
        }
    }
}

impl PrometheusConfig {
    pub fn listen_addr(&self) -> Result<String> {
        let address = if self.address.trim().is_empty() {
            "0.0.0.0"
        } else {
            self.address.as_str()
        };
        normalize_listen_addr(address, self.port)
    }
}
