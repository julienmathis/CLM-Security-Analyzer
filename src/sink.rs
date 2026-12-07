//! Delivery of findings.
//!
//! Standard output carries findings only (JSON lines); operational logs go to stderr.

use std::io::Write as _;
use std::sync::Arc;
use std::time::Duration;

use reqwest::{Client, Url};
use secrecy::{ExposeSecret, SecretString};

use crate::config::SinkConfig;
use crate::finding::{Finding, Severity};
use crate::metrics::Metrics;

/// Errors raised while building or using a sink.
#[derive(Debug, thiserror::Error)]
pub enum SinkError {
    #[error("sink configuration: {0}")]
    Config(String),
    #[error("cannot write finding to stdout: {0}")]
    Stdout(#[from] std::io::Error),
    #[error("cannot serialise finding: {0}")]
    Serialize(#[from] serde_json::Error),
    #[error("webhook delivery failed: {0}")]
    Webhook(String),
}

#[derive(Debug)]
enum Target {
    Stdout,
    Webhook {
        client: Client,
        /// Kept secret: webhook URLs routinely embed tokens.
        url: SecretString,
    },
}

#[derive(Debug)]
struct Sink {
    min_severity: Severity,
    target: Target,
}

/// All configured sinks.
#[derive(Debug)]
pub struct SinkSet {
    sinks: Vec<Sink>,
    metrics: Arc<Metrics>,
}

impl SinkSet {
    /// Builds the sinks, resolving secrets from the environment.
    pub fn from_config(configs: &[SinkConfig], metrics: Arc<Metrics>) -> Result<Self, SinkError> {
        let sinks = configs
            .iter()
            .map(|cfg| match cfg {
                SinkConfig::Stdout { min_severity } => Ok(Sink {
                    min_severity: *min_severity,
                    target: Target::Stdout,
                }),
                SinkConfig::Webhook {
                    url_env,
                    min_severity,
                    timeout,
                    allow_insecure_http,
                } => Ok(Sink {
                    min_severity: *min_severity,
                    target: webhook(url_env, *timeout, *allow_insecure_http)?,
                }),
            })
            .collect::<Result<_, SinkError>>()?;
        Ok(Self { sinks, metrics })
    }

    /// Delivers a finding to every sink whose minimum severity it meets.
    /// Failures are logged and counted; one failing sink does not block the others.
    pub async fn emit(&self, finding: &Finding) {
        for sink in self
            .sinks
            .iter()
            .filter(|s| finding.severity >= s.min_severity)
        {
            if let Err(error) = sink.deliver(finding).await {
                Metrics::inc(&self.metrics.sink_errors);
                tracing::error!(rule = %finding.rule_id, fingerprint = %finding.fingerprint, %error, "finding delivery failed");
            }
        }
    }
}

fn webhook(
    url_env: &str,
    timeout: Duration,
    allow_insecure_http: bool,
) -> Result<Target, SinkError> {
    let raw = std::env::var(url_env)
        .map_err(|_| SinkError::Config(format!("environment variable {url_env} is not set")))?;
    let url = Url::parse(raw.trim())
        .map_err(|_| SinkError::Config(format!("{url_env} does not hold a valid URL")))?;
    if url.scheme() != "https" && !(allow_insecure_http && url.scheme() == "http") {
        return Err(SinkError::Config(format!(
            "{url_env} must be an https:// URL"
        )));
    }
    let client = Client::builder()
        .user_agent(concat!("clm-security-analyzer/", env!("CARGO_PKG_VERSION")))
        .timeout(timeout)
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .map_err(|e| SinkError::Config(e.to_string()))?;
    Ok(Target::Webhook {
        client,
        url: SecretString::from(url.to_string()),
    })
}

impl Sink {
    async fn deliver(&self, finding: &Finding) -> Result<(), SinkError> {
        match &self.target {
            Target::Stdout => {
                let line = serde_json::to_string(finding)?;
                let mut out = std::io::stdout().lock();
                writeln!(out, "{line}")?;
                out.flush()?;
                Ok(())
            }
            Target::Webhook { client, url } => {
                // `without_url` keeps the (secret) URL out of error messages.
                let resp = client
                    .post(url.expose_secret())
                    .json(finding)
                    .send()
                    .await
                    .map_err(|e| SinkError::Webhook(e.without_url().to_string()))?;
                if resp.status().is_success() {
                    Ok(())
                } else {
                    Err(SinkError::Webhook(format!("HTTP {}", resp.status())))
                }
            }
        }
    }
}
