//! Process metrics, exposed in the Prometheus text format on `/metrics`.

use std::fmt::Write as _;
use std::sync::atomic::{AtomicI64, AtomicU64, Ordering};

/// Engine counters. Cheap to update from any task.
#[derive(Debug, Default)]
pub struct Metrics {
    pub api_requests: AtomicU64,
    pub api_errors: AtomicU64,
    pub api_retries: AtomicU64,
    pub rule_runs_ok: AtomicU64,
    pub rule_runs_failed: AtomicU64,
    pub findings_emitted: AtomicU64,
    pub findings_suppressed: AtomicU64,
    pub sink_errors: AtomicU64,
    /// Fetches that hit the document cap: some logs were not inspected.
    pub truncated_fetches: AtomicU64,
    /// Calls sent to the AI provider.
    pub ai_requests: AtomicU64,
    /// Failed AI triages (transport, refusal, invalid answer...).
    pub ai_errors: AtomicU64,
    /// Findings triaged by the AI provider.
    pub ai_triaged: AtomicU64,
    /// Triages skipped: hourly budget reached or queue full.
    pub ai_skipped: AtomicU64,
    /// Unix time of the last completed scheduling cycle (0 before the first one).
    pub last_cycle_at: AtomicI64,
}

impl Metrics {
    /// Increments a counter by one.
    pub fn inc(counter: &AtomicU64) {
        counter.fetch_add(1, Ordering::Relaxed);
    }

    /// Current value of every counter, keyed by a short name (for the admin API).
    #[must_use]
    pub fn snapshot(&self) -> std::collections::BTreeMap<&'static str, u64> {
        self.counters()
            .into_iter()
            .map(|(name, _, value)| {
                let short = name.trim_start_matches("clmsa_").trim_end_matches("_total");
                (short, value.load(Ordering::Relaxed))
            })
            .collect()
    }

    fn counters(&self) -> [(&'static str, &'static str, &AtomicU64); 13] {
        [
            (
                "clmsa_api_requests_total",
                "Requests sent to the CLM API",
                &self.api_requests,
            ),
            (
                "clmsa_api_errors_total",
                "Failed CLM API requests",
                &self.api_errors,
            ),
            (
                "clmsa_api_retries_total",
                "Retried CLM API requests",
                &self.api_retries,
            ),
            (
                "clmsa_rule_runs_ok_total",
                "Successful rule evaluations",
                &self.rule_runs_ok,
            ),
            (
                "clmsa_rule_runs_failed_total",
                "Failed rule evaluations",
                &self.rule_runs_failed,
            ),
            (
                "clmsa_findings_emitted_total",
                "Findings delivered",
                &self.findings_emitted,
            ),
            (
                "clmsa_findings_suppressed_total",
                "Findings dropped by suppression or deduplication",
                &self.findings_suppressed,
            ),
            (
                "clmsa_sink_errors_total",
                "Failed finding deliveries",
                &self.sink_errors,
            ),
            (
                "clmsa_truncated_fetches_total",
                "Document fetches that hit the configured cap",
                &self.truncated_fetches,
            ),
            (
                "clmsa_ai_requests_total",
                "Calls sent to the AI provider",
                &self.ai_requests,
            ),
            (
                "clmsa_ai_errors_total",
                "Failed AI triages",
                &self.ai_errors,
            ),
            (
                "clmsa_ai_triaged_total",
                "Findings triaged by the AI provider",
                &self.ai_triaged,
            ),
            (
                "clmsa_ai_skipped_total",
                "Triages skipped (hourly budget reached or queue full)",
                &self.ai_skipped,
            ),
        ]
    }

    /// Renders all metrics in the Prometheus exposition format.
    #[must_use]
    pub fn render(&self) -> String {
        let mut out = String::new();
        for (name, help, value) in self.counters() {
            let _ = writeln!(out, "# HELP {name} {help}\n# TYPE {name} counter");
            let _ = writeln!(out, "{name} {}", value.load(Ordering::Relaxed));
        }
        let _ = writeln!(
            out,
            "# HELP clmsa_last_cycle_timestamp_seconds Unix time of the last scheduling cycle\n\
             # TYPE clmsa_last_cycle_timestamp_seconds gauge\n\
             clmsa_last_cycle_timestamp_seconds {}",
            self.last_cycle_at.load(Ordering::Relaxed)
        );
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn render_contains_counters() {
        let m = Metrics::default();
        Metrics::inc(&m.api_requests);
        let text = m.render();
        assert!(text.contains("clmsa_api_requests_total 1"));
        assert!(text.contains("# TYPE clmsa_last_cycle_timestamp_seconds gauge"));
        assert_eq!(m.snapshot().get("api_requests"), Some(&1));
    }
}
