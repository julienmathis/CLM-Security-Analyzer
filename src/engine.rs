//! Scheduler: decides which rule runs over which window, then suppresses and delivers
//! findings.
//!
//! Windows are aligned on each rule's interval and lag behind real time by the
//! ingestion delay. Progress is checkpointed per rule only after a successful
//! evaluation, so a failed run is replayed (bounded by `max_catchup`).

use std::collections::HashMap;
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::Duration;

use tokio::sync::watch;
use tokio::task::JoinSet;
use tokio::time::MissedTickBehavior;

use crate::ai::TriageQueue;
use crate::clm::ClmClient;
use crate::config::{EngineConfig, StorageConfig};
use crate::detect::{self, Context, DetectError, RunInfo, Window};
use crate::finding::Finding;
use crate::metrics::Metrics;
use crate::rules::Rule;
use crate::sink::SinkSet;
use crate::store::{RuleState, Store, StoreError};
use crate::timeutil::{align_down, now_secs, secs};

/// Delay before a failed rule is retried.
const RETRY_AFTER_FAILURE_SECS: i64 = 60;
/// How often old data is purged.
const PURGE_EVERY_SECS: i64 = 3600;

/// Outcome of a single evaluation pass over all rules.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct PassReport {
    pub rules_ok: usize,
    pub rules_failed: usize,
    pub findings_emitted: usize,
}

/// The analysis engine.
#[derive(Debug)]
pub struct Engine {
    client: ClmClient,
    store: Store,
    rules: Vec<Arc<Rule>>,
    cfg: EngineConfig,
    storage: StorageConfig,
    sinks: SinkSet,
    metrics: Arc<Metrics>,
    /// Automatic AI triage of new findings, when enabled.
    triage: Option<TriageQueue>,
}

impl Engine {
    #[must_use]
    pub fn new(
        client: ClmClient,
        store: Store,
        rules: Vec<Rule>,
        cfg: EngineConfig,
        storage: StorageConfig,
        sinks: SinkSet,
        metrics: Arc<Metrics>,
    ) -> Self {
        Self {
            client,
            store,
            rules: rules
                .into_iter()
                .filter(|r| r.enabled)
                .map(Arc::new)
                .collect(),
            cfg,
            storage,
            sinks,
            metrics,
            triage: None,
        }
    }

    /// Queues every new finding for AI triage (subject to the queue's own filter).
    #[must_use]
    pub fn with_triage(mut self, queue: TriageQueue) -> Self {
        self.triage = Some(queue);
        self
    }

    /// Number of enabled rules.
    #[must_use]
    pub fn rule_count(&self) -> usize {
        self.rules.len()
    }

    /// Shared metrics handle.
    #[must_use]
    pub fn metrics(&self) -> &Arc<Metrics> {
        &self.metrics
    }

    /// Runs until `shutdown` flips to `true`.
    pub async fn run(self: Arc<Self>, mut shutdown: watch::Receiver<bool>) {
        let mut next_due: HashMap<String, i64> = HashMap::new();
        let mut ticker = tokio::time::interval(self.cfg.tick);
        ticker.set_missed_tick_behavior(MissedTickBehavior::Delay);
        let mut last_purge = 0;
        tracing::info!(rules = self.rules.len(), "engine started");

        loop {
            tokio::select! {
                _ = ticker.tick() => {}
                () = stopped(&mut shutdown) => break,
            }
            let now = now_secs();
            let mut tasks = JoinSet::new();
            for rule in &self.rules {
                if next_due.get(&rule.id).is_some_and(|due| *due > now) {
                    continue;
                }
                next_due.insert(rule.id.clone(), now + secs(rule.interval));
                let engine = Arc::clone(&self);
                let rule = Arc::clone(rule);
                tasks.spawn(async move {
                    let result = engine.evaluate_rule(&rule, now).await;
                    (rule.id.clone(), result)
                });
            }

            loop {
                tokio::select! {
                    joined = tasks.join_next() => match joined {
                        None => break,
                        Some(Ok((id, Err(error)))) => {
                            tracing::error!(rule = %id, %error, "rule evaluation failed; will retry");
                            next_due.insert(id, now + RETRY_AFTER_FAILURE_SECS);
                        }
                        Some(Ok((_, Ok(_)))) => {}
                        Some(Err(error)) => tracing::error!(%error, "rule task panicked or was cancelled"),
                    },
                    () = stopped(&mut shutdown) => {
                        tasks.abort_all();
                        tracing::info!("shutdown requested; in-flight evaluations cancelled");
                        return;
                    }
                }
            }
            self.metrics.last_cycle_at.store(now, Ordering::Relaxed);

            if now - last_purge >= PURGE_EVERY_SECS {
                last_purge = now;
                self.purge(now).await;
            }
        }
        tracing::info!("engine stopped");
    }

    /// Evaluates every rule once (CLI `once` command), concurrently.
    pub async fn run_once(self: Arc<Self>) -> PassReport {
        let now = now_secs();
        let mut tasks = JoinSet::new();
        for rule in &self.rules {
            let engine = Arc::clone(&self);
            let rule = Arc::clone(rule);
            tasks.spawn(async move { (rule.id.clone(), engine.evaluate_rule(&rule, now).await) });
        }
        let mut report = PassReport::default();
        while let Some(joined) = tasks.join_next().await {
            match joined {
                Ok((_, Ok(emitted))) => {
                    report.rules_ok += 1;
                    report.findings_emitted += emitted;
                }
                Ok((id, Err(error))) => {
                    report.rules_failed += 1;
                    tracing::error!(rule = %id, %error, "rule evaluation failed");
                }
                Err(error) => {
                    report.rules_failed += 1;
                    tracing::error!(%error, "rule task panicked");
                }
            }
        }
        self.metrics.last_cycle_at.store(now, Ordering::Relaxed);
        report
    }

    /// Evaluates one rule over its next window. Returns the number of findings delivered.
    async fn evaluate_rule(&self, rule: &Rule, now: i64) -> Result<usize, DetectError> {
        let result = self.evaluate_rule_inner(rule, now).await;
        Metrics::inc(if result.is_ok() {
            &self.metrics.rule_runs_ok
        } else {
            &self.metrics.rule_runs_failed
        });
        result
    }

    async fn evaluate_rule_inner(&self, rule: &Rule, now: i64) -> Result<usize, DetectError> {
        let hash = rule.semantic_hash();
        let mut state = self.store.rule_state(&rule.id).await?;
        if state.as_ref().is_some_and(|s| s.rule_hash != hash) {
            tracing::info!(rule = %rule.id, "rule definition changed: resetting its history");
            self.store.reset_rule(&rule.id).await?;
            state = None;
        }

        let window = plan_window(rule, state.as_ref(), now, &self.cfg);
        let Some((window, info)) = window else {
            return Ok(0);
        };
        if let Some(s) = state.as_ref().filter(|s| s.last_end < window.start) {
            tracing::warn!(
                rule = %rule.id,
                missed_secs = window.start - s.last_end,
                "gap larger than max_catchup: older logs were not analysed"
            );
        }

        let ctx = Context {
            client: &self.client,
            store: &self.store,
            engine: &self.cfg,
            metrics: &self.metrics,
            now,
        };
        let findings = detect::evaluate(rule, window, info, ctx).await?;
        let emitted = self.deliver(rule, findings).await?;
        self.store
            .save_rule_state(
                &rule.id,
                RuleState {
                    rule_hash: hash,
                    first_run: info.first_run_at,
                    last_end: window.end,
                },
            )
            .await?;
        tracing::debug!(rule = %rule.id, start = window.start, end = window.end, emitted, "rule evaluated");
        Ok(emitted)
    }

    /// Applies suppression and deduplication, then hands findings to the sinks.
    async fn deliver(&self, rule: &Rule, findings: Vec<Finding>) -> Result<usize, StoreError> {
        let suppress = secs(rule.suppression());
        let mut emitted = 0;
        for finding in findings {
            if suppress > 0 {
                let last = self
                    .store
                    .last_finding_at(&finding.rule_id, finding.group_key())
                    .await?;
                if last.is_some_and(|t| finding.detected_at - t < suppress) {
                    Metrics::inc(&self.metrics.findings_suppressed);
                    continue;
                }
            }
            // Recording first makes delivery idempotent across restarts (at-least-once).
            if !self.store.record_finding(&finding).await? {
                Metrics::inc(&self.metrics.findings_suppressed);
                continue;
            }
            self.sinks.emit(&finding).await;
            Metrics::inc(&self.metrics.findings_emitted);
            if let Some(queue) = &self.triage {
                queue.offer(&finding);
            }
            emitted += 1;
        }
        Ok(emitted)
    }

    async fn purge(&self, now: i64) {
        let cutoff = now - secs(self.storage.retention);
        match self.store.purge(cutoff).await {
            Ok(removed) => tracing::debug!(removed, "old data purged"),
            Err(error) => tracing::error!(%error, "purge failed"),
        }
    }
}

/// Computes the next window of `rule`, or `None` when it is not due yet.
fn plan_window(
    rule: &Rule,
    state: Option<&RuleState>,
    now: i64,
    cfg: &EngineConfig,
) -> Option<(Window, RunInfo)> {
    let step = secs(rule.interval).max(1);
    let end = align_down(now - secs(cfg.ingestion_delay), step);
    let floor = end
        - secs(
            cfg.max_catchup
                .max(Duration::from_secs(step.unsigned_abs())),
        );
    let (start, info) = match state {
        Some(s) => (
            s.last_end.max(floor),
            RunInfo {
                first_run_at: s.first_run,
                bootstrap: false,
            },
        ),
        None => (
            end - step,
            RunInfo {
                first_run_at: now,
                bootstrap: true,
            },
        ),
    };
    (end > start).then_some((Window { start, end }, info))
}

async fn stopped(rx: &mut watch::Receiver<bool>) {
    // An error means the sender is gone: treat it as a stop request too.
    let _ = rx.wait_for(|stop| *stop).await;
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rule() -> Rule {
        toml::from_str(
            r#"
            id = "r"
            title = "t"
            query = "q"
            interval = "5m"
            severity = "low"
            [detection]
            type = "threshold"
            window = "5m"
            threshold = 1
            "#,
        )
        .unwrap()
    }

    fn state(last_end: i64) -> RuleState {
        RuleState {
            rule_hash: String::new(),
            first_run: 0,
            last_end,
        }
    }

    #[test]
    fn first_window_is_one_interval_behind_the_ingestion_delay() {
        let cfg = EngineConfig::default(); // 120 s delay
        let now = 1_700_000_000; // 22:13:20
        let (w, info) = plan_window(&rule(), None, now, &cfg).unwrap();
        assert_eq!(w.end, align_down(now - 120, 300));
        assert_eq!(w.end - w.start, 300);
        assert!(info.bootstrap);
    }

    #[test]
    fn not_due_until_a_full_interval_elapsed() {
        let cfg = EngineConfig::default();
        let now = 1_700_000_000;
        let (w, _) = plan_window(&rule(), None, now, &cfg).unwrap();
        assert!(plan_window(&rule(), Some(&state(w.end)), now + 60, &cfg).is_none());
        let (next, info) = plan_window(&rule(), Some(&state(w.end)), now + 300, &cfg).unwrap();
        assert_eq!(next.start, w.end);
        assert!(!info.bootstrap);
    }

    #[test]
    fn catch_up_is_bounded() {
        let cfg = EngineConfig::default(); // 24 h
        let now = 1_700_000_000;
        let (w, _) = plan_window(&rule(), Some(&state(now - 10 * 86_400)), now, &cfg).unwrap();
        assert_eq!(w.end - w.start, 86_400);
    }
}
