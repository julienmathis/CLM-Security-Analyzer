//! The AI analyst: triages findings and reviews logs with the configured provider.
//!
//! Every call goes through one hourly budget, shared by automatic and manual requests,
//! and is written to the AI journal (`ai_calls`), whatever its outcome. A bounded
//! queue fed by the engine and a single worker task handle automatic triage.

use std::collections::{HashMap, VecDeque};
use std::sync::{Arc, Mutex};
use std::time::Instant;

use secrecy::SecretString;
use serde_json::Value;
use tokio::sync::{mpsc, watch};

use super::review::{self, LogReview, ReviewMeta, ReviewScope};
use super::triage::{self, Triage, TriageMeta};
use super::{AiClient, AiError, Usage};
use crate::clm::ClmClient;
use crate::clm::model::truncate_chars;
use crate::config::{AiConfig, ScheduledReview};
use crate::finding::{Finding, Severity};
use crate::metrics::Metrics;
use crate::rules::Rule;
use crate::store::{AiCallRecord, ScheduleRun, Store};
use crate::timeutil::now_secs;

/// Findings waiting for automatic triage, at most.
const QUEUE_CAPACITY: usize = 64;
const HOUR_SECS: i64 = 3600;
pub use crate::config::MAX_REVIEW_DOCS;
/// A scheduled review that failed is tried again after this delay.
const SCHEDULE_RETRY_SECS: i64 = 900;
/// How often the scheduler looks for reviews that are due.
const SCHEDULE_CHECK: std::time::Duration = std::time::Duration::from_secs(60);
/// Error messages kept in the journal are cut to this length.
const MAX_JOURNAL_ERROR_CHARS: usize = 500;
const MAX_JOURNAL_LABEL_CHARS: usize = 200;

/// Why a call was made.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CallPurpose {
    Triage,
    LogReview,
    ModelList,
}

impl CallPurpose {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Triage => "triage",
            Self::LogReview => "log_review",
            Self::ModelList => "model_list",
        }
    }
}

/// Who asked for a call.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CallTrigger {
    /// The engine, for a new finding.
    Auto,
    /// An operator, from the interface or the API.
    Manual,
    /// A scheduled log review (`ai.scheduled_reviews`).
    Scheduled,
}

impl CallTrigger {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Auto => "auto",
            Self::Manual => "manual",
            Self::Scheduled => "scheduled",
        }
    }
}

/// What a call is about, for the journal.
struct CallInfo {
    purpose: CallPurpose,
    trigger: CallTrigger,
    subject: Option<String>,
    label: Option<String>,
}

/// Journal entry for a call that reached (or tried to reach) a provider. Also used by
/// the interface for the calls it makes itself (model listing).
#[must_use]
pub fn journal_entry(
    client: &AiClient,
    purpose: CallPurpose,
    trigger: CallTrigger,
    started: (i64, Instant),
    request_chars: usize,
    result: Result<Usage, &AiError>,
) -> AiCallRecord {
    let (outcome, error, usage) = match result {
        Ok(usage) => ("ok", None, usage),
        Err(e @ AiError::Budget(_)) => ("skipped", Some(e.to_string()), Usage::default()),
        Err(e) => ("error", Some(e.to_string()), Usage::default()),
    };
    let tokens = |t: Option<u64>| t.and_then(|t| i64::try_from(t).ok());
    AiCallRecord {
        id: 0,
        started_at: started.0,
        duration_ms: i64::try_from(started.1.elapsed().as_millis()).unwrap_or(i64::MAX),
        purpose: purpose.as_str().to_owned(),
        trigger: trigger.as_str().to_owned(),
        provider: client.provider().as_str().to_owned(),
        model: client.model().to_owned(),
        effort: client.effort().as_param().unwrap_or("default").to_owned(),
        subject: None,
        label: None,
        outcome: outcome.to_owned(),
        error: error.map(|e| truncate_chars(&e, MAX_JOURNAL_ERROR_CHARS)),
        request_chars: i64::try_from(request_chars).unwrap_or(i64::MAX),
        input_tokens: tokens(usage.input_tokens),
        output_tokens: tokens(usage.output_tokens),
    }
}

/// Writes a journal entry; a failure is logged, never returned.
pub async fn record(store: &Store, entry: AiCallRecord) {
    if let Err(error) = store.record_ai_call(entry).await {
        tracing::error!(%error, "cannot write the AI journal");
    }
}

/// What a log review reads.
#[derive(Debug, Clone)]
pub struct ReviewRequest {
    pub query: String,
    pub window_start: i64,
    pub window_end: i64,
    /// Log lines read at most (bounded by [`MAX_REVIEW_DOCS`]).
    pub max_docs: usize,
    pub trigger: CallTrigger,
    /// The scheduled review this run belongs to.
    pub schedule: Option<String>,
}

/// Slices a review window is read in, at most.
const REVIEW_SLICES: i64 = 10;
/// Shortest slice.
const MIN_SLICE_SECS: i64 = 300;

/// Reads the logs of a review spread over its window: CLM returns the most recent
/// lines first, so one read of a busy hour would only cover its last seconds. The
/// window is cut into slices that each get an equal share of `max_docs`. Returns the
/// lines and the number of lines matching over the whole window.
async fn read_spread(
    clm: &ClmClient,
    request: &ReviewRequest,
) -> Result<(Vec<Value>, u64), AiError> {
    let span = (request.window_end - request.window_start).max(1);
    let slices = (span / MIN_SLICE_SECS).clamp(1, REVIEW_SLICES);
    let max_docs = request.max_docs.clamp(1, MAX_REVIEW_DOCS);
    let per_slice = max_docs
        .div_ceil(usize::try_from(slices).unwrap_or(1))
        .max(1);
    let mut documents = Vec::with_capacity(max_docs);
    let mut matched: u64 = 0;
    for i in 0..slices {
        let start = request.window_start + span * i / slices;
        let end = request.window_start + span * (i + 1) / slices;
        let page = clm
            .search_documents(&request.query, start, end, per_slice)
            .await
            .map_err(|e| AiError::Logs(e.to_string()))?;
        matched = matched.saturating_add(page.total);
        documents.extend(page.documents);
    }
    documents.truncate(max_docs);
    Ok((documents, matched))
}

/// Earliest time `schedule` may run again (Unix seconds), `None` when it never ran (it
/// is due at once). It runs when a full period of ingested logs has passed since the
/// end of its last successful window; after a failure, not before
/// [`SCHEDULE_RETRY_SECS`].
#[must_use]
pub fn next_schedule_run(
    schedule: &ScheduledReview,
    last: Option<&ScheduleRun>,
    ingestion_delay: i64,
) -> Option<i64> {
    let last = last?;
    let at = last
        .last_end
        .saturating_add(crate::timeutil::secs(schedule.every))
        .saturating_add(ingestion_delay);
    Some(if last.outcome == "ok" {
        at
    } else {
        at.max(last.last_run.saturating_add(SCHEDULE_RETRY_SECS))
    })
}

/// Triages findings and reviews logs with the configured provider.
#[derive(Debug)]
pub struct Analyst {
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

impl Analyst {
    /// Builds the analyst. Fails when the provider client cannot be built.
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

    /// A queue feeding this analyst, and the receiving end for [`Analyst::run`].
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

    /// Whether log lines may be sent to the provider (`ai.include_evidence`).
    #[must_use]
    pub fn may_send_logs(&self) -> bool {
        self.include_evidence
    }

    fn effort(&self) -> String {
        self.client
            .effort()
            .as_param()
            .unwrap_or("default")
            .to_owned()
    }

    /// Calls the model under the budget, parses the answer with `parse`, and journals
    /// the call whatever happens.
    async fn ask<T>(
        &self,
        info: CallInfo,
        system: &str,
        user: &str,
        schema: &Value,
        parse: impl FnOnce(&str, Usage) -> Result<T, AiError>,
    ) -> Result<T, AiError> {
        let started = (now_secs(), Instant::now());
        let mut usage = Usage::default();
        let result = if let Err(e) = self.take_budget() {
            Err(e)
        } else {
            Metrics::inc(&self.metrics.ai_requests);
            let reply = self.client.complete_json(system, user, schema).await;
            let parsed = reply.and_then(|(text, u)| {
                usage = u;
                parse(&text, u)
            });
            if parsed.is_err() {
                Metrics::inc(&self.metrics.ai_errors);
            }
            parsed
        };
        let mut entry = journal_entry(
            &self.client,
            info.purpose,
            info.trigger,
            started,
            user.chars().count(),
            result.as_ref().map(|_| usage),
        );
        if result.is_err() {
            // A reply that did not parse still cost tokens.
            entry.input_tokens = usage.input_tokens.and_then(|t| i64::try_from(t).ok());
            entry.output_tokens = usage.output_tokens.and_then(|t| i64::try_from(t).ok());
        }
        entry.subject = info.subject;
        entry.label = info
            .label
            .map(|l| truncate_chars(&l, MAX_JOURNAL_LABEL_CHARS));
        record(&self.store, entry).await;
        result
    }

    /// Triages one finding (stored JSON form), stores and returns the result.
    pub async fn triage(&self, finding: &Value, trigger: CallTrigger) -> Result<Triage, AiError> {
        let fingerprint = finding
            .get("fingerprint")
            .and_then(Value::as_str)
            .ok_or_else(|| AiError::Decode("finding without fingerprint".into()))?
            .to_owned();
        let description = finding
            .get("rule_id")
            .and_then(Value::as_str)
            .and_then(|id| self.descriptions.get(id))
            .map(String::as_str);
        let message = triage::user_message(finding, description, self.include_evidence);
        let meta = TriageMeta {
            provider: self.client.provider().as_str().to_owned(),
            model: self.client.model().to_owned(),
            effort: self.effort(),
            evidence_sent: self.include_evidence,
            created_at: now_secs(),
        };
        let info = CallInfo {
            purpose: CallPurpose::Triage,
            trigger,
            subject: Some(fingerprint.clone()),
            label: finding
                .get("title")
                .and_then(Value::as_str)
                .map(str::to_owned),
        };
        let result = self
            .ask(
                info,
                triage::SYSTEM_PROMPT,
                &message,
                &triage::answer_schema(),
                |text, usage| triage::parse_answer(text, usage, meta),
            )
            .await?;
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

    /// Reads the logs matching `request` from CLM, has the model review a digest of
    /// them, stores and returns the review.
    pub async fn review_logs(
        &self,
        clm: &ClmClient,
        request: &ReviewRequest,
    ) -> Result<LogReview, AiError> {
        if !self.include_evidence {
            return Err(AiError::Config(
                "log review sends log lines to the provider: enable \"Send sample log lines\" \
                 in the AI settings first"
                    .into(),
            ));
        }
        let (documents, matched) = read_spread(clm, request).await?;
        let (patterns, found) = review::digest(&documents, review::MAX_PATTERNS);
        let scope = ReviewScope {
            query: request.query.clone(),
            window_start: request.window_start,
            window_end: request.window_end,
            matched,
            read: documents.len() as u64,
            patterns: found,
            patterns_sent: patterns.len(),
            schedule: request.schedule.clone(),
        };
        let message = review::user_message(&scope, &patterns);
        let meta = ReviewMeta {
            provider: self.client.provider().as_str().to_owned(),
            model: self.client.model().to_owned(),
            effort: self.effort(),
            created_at: now_secs(),
        };
        // The review id is only known once stored: the journal keeps the query.
        let info = CallInfo {
            purpose: CallPurpose::LogReview,
            trigger: request.trigger,
            subject: None,
            label: Some(match &request.schedule {
                Some(name) => format!("[{name}] {}", request.query),
                None => request.query.clone(),
            }),
        };
        let mut result = self
            .ask(
                info,
                review::SYSTEM_PROMPT,
                &message,
                &review::answer_schema(),
                |text, usage| review::parse_answer(text, usage, scope, meta),
            )
            .await?;
        let payload = serde_json::to_value(&result)
            .map_err(|e| AiError::Decode(format!("cannot serialise the review: {e}")))?;
        result.id = self
            .store
            .save_log_review(result.created_at, &payload)
            .await?;
        tracing::info!(
            id = result.id,
            assessment = ?result.assessment,
            observations = result.observations.len(),
            model = %result.model,
            "logs reviewed"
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

    /// Runs the scheduled log reviews when they are due, one at a time, until
    /// `shutdown` flips. Each run reads the logs of the last period, so a long outage
    /// costs one review, not one per missed period.
    pub async fn run_schedules(
        self: Arc<Self>,
        clm: ClmClient,
        schedules: Vec<ScheduledReview>,
        ingestion_delay: i64,
        mut shutdown: watch::Receiver<bool>,
    ) {
        let mut ticker = tokio::time::interval(SCHEDULE_CHECK);
        ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            tokio::select! {
                _ = ticker.tick() => {}
                _ = shutdown.wait_for(|s| *s) => break,
            }
            let runs = match self.store.schedule_runs().await {
                Ok(runs) => runs,
                Err(error) => {
                    tracing::error!(%error, "cannot read the scheduled review state");
                    continue;
                }
            };
            for schedule in &schedules {
                let now = now_secs();
                let end = now - ingestion_delay;
                let last = runs.iter().find(|r| r.name == schedule.name);
                if next_schedule_run(schedule, last, ingestion_delay).is_some_and(|t| now < t) {
                    continue;
                }
                tokio::select! {
                    () = self.run_schedule(&clm, schedule, last, now, end) => {}
                    _ = shutdown.wait_for(|s| *s) => return,
                }
            }
        }
    }

    /// One run of a scheduled review; its outcome is stored, never returned.
    async fn run_schedule(
        &self,
        clm: &ClmClient,
        schedule: &ScheduledReview,
        last: Option<&ScheduleRun>,
        now: i64,
        end: i64,
    ) {
        let request = ReviewRequest {
            query: schedule.query.clone(),
            window_start: end - crate::timeutil::secs(schedule.every),
            window_end: end,
            max_docs: schedule.max_docs,
            trigger: CallTrigger::Scheduled,
            schedule: Some(schedule.name.clone()),
        };
        let run = match self.review_logs(clm, &request).await {
            Ok(review) => ScheduleRun {
                name: schedule.name.clone(),
                last_run: now,
                last_end: end,
                outcome: "ok".into(),
                review_id: Some(review.id),
                error: None,
            },
            Err(error) => {
                tracing::warn!(schedule = %schedule.name, %error, "scheduled log review failed");
                ScheduleRun {
                    name: schedule.name.clone(),
                    last_run: now,
                    last_end: last.map_or(0, |l| l.last_end),
                    outcome: "error".into(),
                    review_id: last.and_then(|l| l.review_id),
                    error: Some(truncate_chars(&error.to_string(), MAX_JOURNAL_ERROR_CHARS)),
                }
            }
        };
        if let Err(error) = self.store.save_schedule_run(run).await {
            tracing::error!(schedule = %schedule.name, %error, "cannot store the scheduled review state");
        }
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
                r = self.triage(&finding, CallTrigger::Auto) => {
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

    fn analyst(max_per_hour: u32) -> Analyst {
        let mut cfg = AiConfig::template(AiProvider::Anthropic);
        cfg.max_per_hour = max_per_hour;
        Analyst::new(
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
        let analyst = Analyst::new(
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
        let triage = analyst.triage(&finding, CallTrigger::Manual).await.unwrap();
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
        let analyst = Analyst::new(
            &cfg,
            &SecretString::from("wrong"),
            store.clone(),
            &[],
            Arc::new(Metrics::default()),
        )
        .unwrap();
        let err = analyst
            .triage(&serde_json::json!({"fingerprint": "f1"}), CallTrigger::Auto)
            .await
            .unwrap_err();
        assert!(matches!(err, AiError::Auth(401)));
        assert!(!err.to_string().contains("wrong"));
        assert!(store.triage_of("f1").await.unwrap().is_none());
        // The failed call is journaled, without the key.
        let calls = store.ai_calls(10, 0).await.unwrap();
        assert_eq!(calls.len(), 1);
        assert_eq!(calls[0].outcome, "error");
        assert_eq!(calls[0].trigger, "auto");
        assert_eq!(calls[0].subject.as_deref(), Some("f1"));
        assert!(!calls[0].error.as_deref().unwrap().contains("wrong"));
    }

    #[tokio::test]
    async fn budget_refusals_are_journaled_as_skipped() {
        let store = Store::open_in_memory().unwrap();
        let mut cfg = AiConfig::template(AiProvider::Anthropic);
        cfg.max_per_hour = 1;
        let analyst = Analyst::new(
            &cfg,
            &SecretString::from("k"),
            store.clone(),
            &[],
            Arc::new(Metrics::default()),
        )
        .unwrap();
        analyst.take_budget().unwrap();
        let err = analyst
            .triage(
                &serde_json::json!({"fingerprint": "f2", "title": "Probe"}),
                CallTrigger::Manual,
            )
            .await
            .unwrap_err();
        assert!(matches!(err, AiError::Budget(1)));
        let calls = store.ai_calls(10, 0).await.unwrap();
        assert_eq!(calls[0].outcome, "skipped");
        assert_eq!(calls[0].label.as_deref(), Some("Probe"));
    }

    // End to end: both mock servers and the assertions read best in one place.
    #[allow(clippy::too_many_lines)]
    #[tokio::test]
    async fn log_review_reads_clm_asks_the_model_and_stores_the_review() {
        use wiremock::matchers::{body_partial_json, method, path};
        use wiremock::{Mock, MockServer, ResponseTemplate};

        let clm_server = MockServer::start().await;
        let line = |ip: &str| {
            serde_json::json!({
                "timestamp_nanos": 1_000_000_000_i64,
                "service_name": "security",
                "resource_attributes": {"host.name": "web-1"},
                "body": {"message": format!("Invalid user admin from {ip} port 22")}
            })
        };
        Mock::given(method("POST"))
            .and(path("/v1/orgs/acme/logs/search"))
            .and(body_partial_json(
                serde_json::json!({"query": "service_name:security"}),
            ))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "num_hits": 40,
                "hits": [line("203.0.113.1"), line("203.0.113.2")]
            })))
            .mount(&clm_server)
            .await;
        let mut clm_cfg = crate::config::Config::template(std::path::Path::new("/nonexistent")).clm;
        clm_cfg.base_url = clm_server.uri();
        clm_cfg.org = "acme".into();
        clm_cfg.allow_insecure_http = true;
        clm_cfg.max_retries = 0;
        let clm = ClmClient::new(
            &clm_cfg,
            &SecretString::from("clm-key"),
            Arc::new(Metrics::default()),
        )
        .unwrap();

        let ai_server = MockServer::start().await;
        let answer = serde_json::json!({
            "assessment": "suspicious", "summary": "Password guessing on web-1.",
            "observations": [{
                "title": "SSH user enumeration", "severity": "medium",
                "explanation": "2 attempts for admin.", "excerpts": ["Invalid user admin"],
                "attack_techniques": ["T1110.001"]
            }],
            "suggested_queries": ["body.message:invalid AND body.message:admin"]
        });
        Mock::given(method("POST"))
            .and(path("/v1/messages"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "stop_reason": "end_turn",
                "content": [{"type": "text", "text": answer.to_string()}],
                "usage": {"input_tokens": 700, "output_tokens": 90}
            })))
            .expect(1)
            .mount(&ai_server)
            .await;
        let mut cfg = AiConfig::template(AiProvider::Anthropic);
        cfg.base_url = Some(ai_server.uri());
        cfg.allow_insecure_http = true;
        let store = Store::open_in_memory().unwrap();
        let analyst = Analyst::new(
            &cfg,
            &SecretString::from("ai-key"),
            store.clone(),
            &[],
            Arc::new(Metrics::default()),
        )
        .unwrap();

        let review = analyst
            .review_logs(
                &clm,
                &ReviewRequest {
                    query: "service_name:security".into(),
                    window_start: 0,
                    window_end: 600,
                    max_docs: 100,
                    trigger: CallTrigger::Manual,
                    schedule: None,
                },
            )
            .await
            .unwrap();
        assert_eq!(review.assessment, review::Assessment::Suspicious);
        // Ten minutes are read as two five-minute slices, 50 lines each at most.
        let searches = clm_server.received_requests().await.unwrap();
        let bodies: Vec<serde_json::Value> = searches
            .iter()
            .map(|r| serde_json::from_slice(&r.body).unwrap())
            .collect();
        assert_eq!(bodies.len(), 2);
        assert_eq!(
            (bodies[0]["start"].as_i64(), bodies[0]["end"].as_i64()),
            (Some(0), Some(300))
        );
        assert_eq!(
            (bodies[1]["start"].as_i64(), bodies[1]["end"].as_i64()),
            (Some(300), Some(600))
        );
        assert_eq!(bodies[0]["max_hits"], 50);
        assert_eq!((review.matched, review.read, review.patterns), (80, 4, 1));
        assert!(review.id > 0);
        assert_eq!(store.log_reviews(5).await.unwrap()[0]["id"], review.id);

        let sent: serde_json::Value =
            serde_json::from_slice(&ai_server.received_requests().await.unwrap()[0].body).unwrap();
        let user = sent["messages"][0]["content"].as_str().unwrap();
        assert!(user.contains("<logs>") && user.contains("\"count\": 4"));

        let calls = store.ai_calls(10, 0).await.unwrap();
        assert_eq!(calls[0].purpose, "log_review");
        assert_eq!(calls[0].input_tokens, Some(700));
        assert_eq!(calls[0].label.as_deref(), Some("service_name:security"));
    }

    #[tokio::test]
    async fn log_review_needs_consent_to_send_logs() {
        let mut cfg = AiConfig::template(AiProvider::Anthropic);
        cfg.include_evidence = false;
        let analyst = Analyst::new(
            &cfg,
            &SecretString::from("k"),
            Store::open_in_memory().unwrap(),
            &[],
            Arc::new(Metrics::default()),
        )
        .unwrap();
        let mut clm_cfg = crate::config::Config::template(std::path::Path::new("/nonexistent")).clm;
        clm_cfg.org = "acme".into();
        let clm = ClmClient::new(
            &clm_cfg,
            &SecretString::from("k"),
            Arc::new(Metrics::default()),
        )
        .unwrap();
        let request = ReviewRequest {
            query: "*".into(),
            window_start: 0,
            window_end: 1,
            max_docs: 1,
            trigger: CallTrigger::Manual,
            schedule: None,
        };
        assert!(matches!(
            analyst.review_logs(&clm, &request).await,
            Err(AiError::Config(_))
        ));
    }

    #[test]
    fn schedules_run_after_a_period_and_retry_after_a_delay() {
        let schedule = ScheduledReview {
            name: "daily".into(),
            query: "*".into(),
            every: std::time::Duration::from_secs(6 * 3600),
            max_docs: 100,
        };
        let (period, delay) = (6 * 3600, 120);
        // Never ran: due at once.
        assert_eq!(next_schedule_run(&schedule, None, delay), None);
        // After a success: once a full period of ingested logs follows the last window.
        let ok = ScheduleRun {
            name: "daily".into(),
            last_run: 10_000,
            last_end: 9_880,
            outcome: "ok".into(),
            review_id: Some(1),
            error: None,
        };
        assert_eq!(
            next_schedule_run(&schedule, Some(&ok), delay),
            Some(9_880 + period + delay)
        );
        // After a failure: retried after the delay, not at every check...
        let failed = ScheduleRun {
            last_run: 50_000,
            outcome: "error".into(),
            ..ok.clone()
        };
        assert_eq!(
            next_schedule_run(&schedule, Some(&failed), delay),
            Some(50_000 + SCHEDULE_RETRY_SECS)
        );
        // ...and never before the period is over.
        let early_failure = ScheduleRun {
            last_run: 10_100,
            outcome: "error".into(),
            ..ok
        };
        assert_eq!(
            next_schedule_run(&schedule, Some(&early_failure), delay),
            Some(9_880 + period + delay)
        );
    }

    #[test]
    fn budget_is_enforced_per_hour() {
        let t = analyst(2);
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
