//! Runs triage: an hourly budget shared by automatic and manual requests, a bounded
//! queue fed by the engine, and a single worker task that drains it.

use std::collections::{HashMap, VecDeque};
use std::sync::{Arc, Mutex};

use secrecy::SecretString;
use serde_json::Value;
use tokio::sync::{mpsc, watch};

use super::triage::{self, Triage, TriageMeta};
use super::{AiClient, AiError};
use crate::config::AiConfig;
use crate::finding::{Finding, Severity};
use crate::metrics::Metrics;
use crate::rules::Rule;
use crate::store::Store;
use crate::timeutil::now_secs;

/// Findings waiting for automatic triage, at most.
const QUEUE_CAPACITY: usize = 64;
const HOUR_SECS: i64 = 3600;

/// Triages findings with the configured provider and stores the results.
#[derive(Debug)]
pub struct Triager {
    client: AiClient,
    store: Store,
    include_evidence: bool,
    max_per_hour: u32,
    /// Rule descriptions, written by the operator: trusted context for the prompt.
    descriptions: HashMap<String, String>,
    /// Start times of the calls made during the last hour.
    calls: Mutex<VecDeque<i64>>,
    metrics: Arc<Metrics>,
}

/// Sends new findings to the triage worker. Cheap to clone; never blocks the engine.
#[derive(Debug, Clone)]
pub struct TriageQueue {
    tx: mpsc::Sender<Value>,
    min_severity: Severity,
    metrics: Arc<Metrics>,
}

impl TriageQueue {
    /// Queues `finding` when its severity calls for automatic triage. A full queue
    /// drops it (counted, and it can still be triaged from the interface).
    pub fn offer(&self, finding: &Finding) {
        if finding.severity < self.min_severity {
            return;
        }
        let Ok(value) = serde_json::to_value(finding) else {
            return;
        };
        if self.tx.try_send(value).is_err() {
            Metrics::inc(&self.metrics.ai_skipped);
            tracing::warn!(
                fingerprint = %finding.fingerprint,
                "AI triage queue full: finding not triaged automatically"
            );
        }
    }
}

impl Triager {
    /// Builds the triager. Fails when the provider client cannot be built.
    pub fn new(
        cfg: &AiConfig,
        key: &SecretString,
        store: Store,
        rules: &[Rule],
        metrics: Arc<Metrics>,
    ) -> Result<Self, AiError> {
        Ok(Self {
            client: AiClient::new(cfg, key)?,
            store,
            include_evidence: cfg.include_evidence,
            max_per_hour: cfg.max_per_hour,
            descriptions: rules
                .iter()
                .filter(|r| !r.description.trim().is_empty())
                .map(|r| (r.id.clone(), r.description.clone()))
                .collect(),
            calls: Mutex::new(VecDeque::new()),
            metrics,
        })
    }

    /// A queue feeding this triager, and the receiving end for [`Triager::run`].
    #[must_use]
    pub fn queue(cfg: &AiConfig, metrics: Arc<Metrics>) -> (TriageQueue, mpsc::Receiver<Value>) {
        let (tx, rx) = mpsc::channel(QUEUE_CAPACITY);
        (
            TriageQueue {
                tx,
                min_severity: cfg.min_severity,
                metrics,
            },
            rx,
        )
    }

    /// Triages one finding (stored JSON form), stores and returns the result.
    pub async fn triage(&self, finding: &Value) -> Result<Triage, AiError> {
        let fingerprint = finding
            .get("fingerprint")
            .and_then(Value::as_str)
            .ok_or_else(|| AiError::Decode("finding without fingerprint".into()))?
            .to_owned();
        self.take_budget()?;
        let description = finding
            .get("rule_id")
            .and_then(Value::as_str)
            .and_then(|id| self.descriptions.get(id))
            .map(String::as_str);
        let message = triage::user_message(finding, description, self.include_evidence);
        let meta = TriageMeta {
            provider: self.client.provider().as_str().to_owned(),
            model: self.client.model().to_owned(),
            effort: self
                .client
                .effort()
                .as_param()
                .unwrap_or("default")
                .to_owned(),
            evidence_sent: self.include_evidence,
            created_at: now_secs(),
        };
        Metrics::inc(&self.metrics.ai_requests);
        let result = self
            .client
            .complete_json(triage::SYSTEM_PROMPT, &message, &triage::answer_schema())
            .await
            .and_then(|(text, usage)| triage::parse_answer(&text, usage, meta));
        let result = match result {
            Ok(t) => t,
            Err(e) => {
                Metrics::inc(&self.metrics.ai_errors);
                return Err(e);
            }
        };
        let payload = serde_json::to_value(&result)
            .map_err(|e| AiError::Decode(format!("cannot serialise the triage: {e}")))?;
        self.store
            .save_triage(&fingerprint, result.created_at, &payload)
            .await?;
        Metrics::inc(&self.metrics.ai_triaged);
        tracing::info!(
            %fingerprint,
            verdict = ?result.verdict,
            confidence = result.confidence,
            model = %result.model,
            "finding triaged"
        );
        Ok(result)
    }

    /// Reserves one call in the rolling hourly budget.
    fn take_budget(&self) -> Result<(), AiError> {
        let now = now_secs();
        let mut calls = self
            .calls
            .lock()
            .map_err(|_| AiError::Config("budget lock poisoned".into()))?;
        while calls.front().is_some_and(|t| now - *t >= HOUR_SECS) {
            calls.pop_front();
        }
        if calls.len() >= self.max_per_hour as usize {
            Metrics::inc(&self.metrics.ai_skipped);
            return Err(AiError::Budget(self.max_per_hour));
        }
        calls.push_back(now);
        Ok(())
    }

    /// Drains the queue until it closes (engine rebuilt) or `shutdown` flips.
    pub async fn run(
        self: Arc<Self>,
        mut rx: mpsc::Receiver<Value>,
        mut shutdown: watch::Receiver<bool>,
    ) {
        loop {
            let finding = tokio::select! {
                f = rx.recv() => match f {
                    Some(f) => f,
                    None => break,
                },
                _ = shutdown.wait_for(|s| *s) => break,
            };
            let fingerprint = finding
                .get("fingerprint")
                .and_then(Value::as_str)
                .unwrap_or_default()
                .to_owned();
            match self.store.triage_of(&fingerprint).await {
                Ok(Some(_)) => continue,
                Ok(None) => {}
                Err(error) => {
                    tracing::error!(%error, "cannot read the triage store");
                    continue;
                }
            }
            tokio::select! {
                r = self.triage(&finding) => {
                    if let Err(error) = r {
                        tracing::warn!(%fingerprint, %error, "AI triage failed");
                    }
                }
                _ = shutdown.wait_for(|s| *s) => break,
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::AiProvider;

    fn triager(max_per_hour: u32) -> Triager {
        let mut cfg = AiConfig::template(AiProvider::Anthropic);
        cfg.max_per_hour = max_per_hour;
        Triager::new(
            &cfg,
            &SecretString::from("k"),
            Store::open_in_memory().unwrap(),
            &[],
            Arc::new(Metrics::default()),
        )
        .unwrap()
    }

    #[tokio::test]
    async fn triage_calls_the_provider_and_stores_the_result() {
        use wiremock::matchers::{body_partial_json, header, method, path};
        use wiremock::{Mock, MockServer, ResponseTemplate};

        let server = MockServer::start().await;
        let answer = serde_json::json!({
            "verdict": "likely_malicious", "confidence": 85,
            "summary": "Automated scanner probing for secrets.",
            "analysis": "42 requests for /.env from one address in 10 minutes.",
            "recommended_actions": ["Block 203.0.113.9 at the edge"],
            "attack_techniques": ["T1595.003"]
        });
        Mock::given(method("POST"))
            .and(path("/v1/messages"))
            .and(header("x-api-key", "test-key"))
            .and(header("anthropic-version", "2026-10-21"))
            .and(body_partial_json(serde_json::json!({
                "model": "claude-opus-5-5",
                "output_config": {"effort": "low", "format": {"type": "json_schema"}}
            })))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "stop_reason": "end_turn",
                "content": [{"type": "text", "text": answer.to_string()}],
                "usage": {"input_tokens": 900, "output_tokens": 120}
            })))
            .expect(1)
            .mount(&server)
            .await;

        let mut cfg = AiConfig::template(AiProvider::Anthropic);
        cfg.base_url = Some(server.uri());
        cfg.allow_insecure_http = true;
        cfg.effort = crate::config::AiEffort::Low;
        let store = Store::open_in_memory().unwrap();
        let metrics = Arc::new(Metrics::default());
        let triager = Triager::new(
            &cfg,
            &SecretString::from("test-key"),
            store.clone(),
            &[],
            Arc::clone(&metrics),
        )
        .unwrap();
        let finding = serde_json::json!({
            "fingerprint": "abc123", "rule_id": "web.scan.sensitive_paths",
            "title": "Probing", "severity": "medium", "kind": "threshold",
            "evidence": [{"message": "GET /.env HTTP/1.1"}]
        });
        let triage = triager.triage(&finding).await.unwrap();
        assert_eq!(triage.verdict, super::super::Verdict::LikelyMalicious);
        assert_eq!(triage.effort, "low");
        assert_eq!(triage.output_tokens, Some(120));
        let stored = store.triage_of("abc123").await.unwrap().unwrap();
        assert_eq!(stored["confidence"], 85);
        assert_eq!(
            metrics
                .ai_triaged
                .load(std::sync::atomic::Ordering::Relaxed),
            1
        );

        // The prompt carries the evidence inside the envelope.
        let sent: serde_json::Value =
            serde_json::from_slice(&server.received_requests().await.unwrap()[0].body).unwrap();
        let user = sent["messages"][0]["content"].as_str().unwrap();
        assert!(user.contains("<finding>") && user.contains("GET /.env"));
    }

    #[tokio::test]
    async fn provider_errors_do_not_store_anything() {
        use wiremock::matchers::method;
        use wiremock::{Mock, MockServer, ResponseTemplate};

        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .respond_with(
                ResponseTemplate::new(401)
                    .set_body_json(serde_json::json!({"error": {"message": "invalid x-api-key"}})),
            )
            .mount(&server)
            .await;
        let mut cfg = AiConfig::template(AiProvider::Anthropic);
        cfg.base_url = Some(server.uri());
        cfg.allow_insecure_http = true;
        let store = Store::open_in_memory().unwrap();
        let triager = Triager::new(
            &cfg,
            &SecretString::from("wrong"),
            store.clone(),
            &[],
            Arc::new(Metrics::default()),
        )
        .unwrap();
        let err = triager
            .triage(&serde_json::json!({"fingerprint": "f1"}))
            .await
            .unwrap_err();
        assert!(matches!(err, AiError::Auth(401)));
        assert!(!err.to_string().contains("wrong"));
        assert!(store.triage_of("f1").await.unwrap().is_none());
    }

    #[test]
    fn budget_is_enforced_per_hour() {
        let t = triager(2);
        assert!(t.take_budget().is_ok());
        assert!(t.take_budget().is_ok());
        assert!(matches!(t.take_budget(), Err(AiError::Budget(2))));
        // Calls older than an hour are forgotten.
        t.calls
            .lock()
            .unwrap()
            .iter_mut()
            .for_each(|c| *c -= HOUR_SECS);
        assert!(t.take_budget().is_ok());
    }
}
