//! Detectors: turn a rule and a time window into findings.
//!
//! Heavy lifting (filtering, counting, bucketing) is pushed to the CLM API through
//! aggregations; documents are only downloaded when values must be inspected
//! (`new_value`) or as evidence.

mod anomaly;
mod new_value;
mod threshold;
mod trend;

use std::collections::BTreeMap;

use serde_json::{Map, Value, json};

use crate::clm::model::{
    AggregationType, SearchRequest, SearchResponse, lookup, scalar_to_string, truncate_chars,
};
use crate::clm::{ClmClient, ClmError, query};
use crate::config::EngineConfig;
use crate::finding::{Finding, FindingKind};
use crate::metrics::Metrics;
use crate::rules::{Detection, Rule};
use crate::store::{Store, StoreError};
use crate::timeutil::{align_down, normalize_epoch_secs, rfc3339};

/// Findings that get evidence attached per evaluation (bounds API calls).
const MAX_EVIDENCE_FINDINGS: usize = 10;

/// Everything a detector needs.
#[derive(Debug, Clone, Copy)]
pub struct Context<'a> {
    pub client: &'a ClmClient,
    pub store: &'a Store,
    pub engine: &'a EngineConfig,
    pub metrics: &'a Metrics,
    /// Evaluation time (Unix seconds).
    pub now: i64,
}

/// Time window under evaluation: `[start, end)` in Unix seconds.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Window {
    pub start: i64,
    pub end: i64,
}

/// Rule progress relevant to detectors.
#[derive(Debug, Clone, Copy)]
pub struct RunInfo {
    /// When the rule first ran (start of the learning period).
    pub first_run_at: i64,
    /// `true` on the first evaluation: detectors may seed their history.
    pub bootstrap: bool,
}

/// Errors raised by detectors.
#[derive(Debug, thiserror::Error)]
pub enum DetectError {
    #[error(transparent)]
    Clm(#[from] ClmError),
    #[error(transparent)]
    Store(#[from] StoreError),
}

/// Evaluates `rule` over `window` and returns the resulting findings, before suppression.
pub async fn evaluate(
    rule: &Rule,
    window: Window,
    info: RunInfo,
    ctx: Context<'_>,
) -> Result<Vec<Finding>, DetectError> {
    let mut findings = match &rule.detection {
        Detection::Threshold(p) => threshold::run(rule, p, window, ctx).await?,
        Detection::Anomaly(p) => anomaly::run(rule, p, window, info, ctx).await?,
        Detection::NewValue(p) => new_value::run(rule, p, window, info, ctx).await?,
        Detection::Trend(p) => trend::run(rule, p, ctx).await?,
    };
    attach_evidence(rule, &mut findings, ctx).await;
    Ok(findings)
}

/// Aggregation matching the rule's grouping.
fn aggregation_type(rule: &Rule) -> AggregationType {
    rule.group_by
        .as_ref()
        .map_or(AggregationType::Count, |field| AggregationType::Custom {
            field: field.clone(),
        })
}

/// Group label → dense series of `bucket`-wide buckets over `[start, end)`.
///
/// Buckets missing from the response are zero-filled so that silences are visible to the
/// statistics. An ungrouped rule with no curve at all yields a single all-zero series.
fn grouped_series(
    resp: &SearchResponse,
    rule: &Rule,
    start: i64,
    end: i64,
    bucket: i64,
) -> BTreeMap<Option<String>, BTreeMap<i64, f64>> {
    let mut out = BTreeMap::new();
    for curve in &resp.curves {
        let group = rule.group_by.as_deref().map(|f| curve.group_label(f));
        let dense = out
            .entry(group)
            .or_insert_with(|| empty_buckets(start, end, bucket));
        for (ts, value) in curve.points() {
            let slot = align_down(ts, bucket);
            if let Some(acc) = dense.get_mut(&slot) {
                *acc += value;
            }
        }
    }
    if rule.group_by.is_none() && out.is_empty() {
        out.insert(None, empty_buckets(start, end, bucket));
    }
    out
}

fn empty_buckets(start: i64, end: i64, bucket: i64) -> BTreeMap<i64, f64> {
    let first = align_down(start, bucket);
    let step = usize::try_from(bucket.max(1)).unwrap_or(1);
    (first..end).step_by(step).map(|t| (t, 0.0)).collect()
}

/// Attaches a few sample log lines to threshold findings and anomaly spikes.
/// Best effort: a failure is logged and the finding is delivered without evidence.
async fn attach_evidence(rule: &Rule, findings: &mut [Finding], ctx: Context<'_>) {
    let samples = ctx.engine.evidence_samples;
    if samples == 0 {
        return;
    }
    let wanted = findings.iter_mut().filter(|f| match f.kind {
        FindingKind::Threshold => true,
        FindingKind::Anomaly => f.observed > f.expected,
        FindingKind::NewValue | FindingKind::Trend => false,
    });
    for finding in wanted.take(MAX_EVIDENCE_FINDINGS) {
        let q = match (&rule.group_by, &finding.group) {
            (Some(field), Some(group)) => query::and(&rule.query, &query::field_eq(field, group)),
            _ => rule.query.clone(),
        };
        let req = SearchRequest {
            query: &q,
            start: finding.window_start,
            end: finding.window_end,
            max_hits: samples,
            start_offset: 0,
            aggregation: None,
        };
        match ctx.client.search(&req).await {
            Ok(resp) => {
                finding.evidence = resp
                    .documents()
                    .into_iter()
                    .map(|d| compact_document(d, ctx.engine.evidence_max_chars))
                    .collect();
            }
            Err(error) => {
                tracing::warn!(rule = %rule.id, %error, "cannot fetch evidence for finding");
            }
        }
    }
}

/// Reduces a log document to a few well-known fields, with a truncated message.
/// Keeps findings small and limits how much raw (possibly personal) data is copied.
pub(crate) fn compact_document(doc: &Value, max_chars: usize) -> Value {
    let mut out = Map::new();
    let timestamp = ["timestamp_nanos", "observed_timestamp_nanos"]
        .iter()
        .find_map(|f| lookup(doc, f).and_then(Value::as_i64));
    if let Some(ts) = timestamp {
        out.insert("time".into(), json!(rfc3339(normalize_epoch_secs(ts))));
    }
    for (key, path) in [
        ("service_name", "service_name"),
        ("severity", "severity_text"),
        ("host", "resource_attributes.host.name"),
    ] {
        if let Some(v) = lookup(doc, path).and_then(scalar_to_string) {
            out.insert(key.into(), json!(v));
        }
    }
    let message = lookup(doc, "body.message")
        .or_else(|| lookup(doc, "body"))
        .map(|v| v.as_str().map_or_else(|| v.to_string(), str::to_owned));
    if let Some(m) = message {
        out.insert("message".into(), json!(truncate_chars(&m, max_chars)));
    }
    Value::Object(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::clm::model::Curve;

    fn rule(group_by: Option<&str>) -> Rule {
        let text = format!(
            r#"
            id = "r"
            title = "t"
            query = "q"
            {}
            interval = "5m"
            severity = "low"
            [detection]
            type = "threshold"
            window = "5m"
            threshold = 1
            "#,
            group_by
                .map(|g| format!("group_by = \"{g}\""))
                .unwrap_or_default()
        );
        toml::from_str(&text).unwrap()
    }

    #[test]
    fn grouped_series_densifies_and_aligns() {
        let base = 1_700_000_100; // multiple of 300
        let resp = SearchResponse {
            hits: Value::Null,
            num_hits: 3,
            curves: vec![Curve {
                metric: "count".into(),
                // milliseconds, second bucket missing, last point not on a boundary
                times: vec![base * 1000, (base + 610) * 1000],
                data: vec![1.0, 2.0],
                attributes: json!({"service_name": "api"}).as_object().cloned().unwrap(),
            }],
        };
        let s = grouped_series(&resp, &rule(Some("service_name")), base, base + 900, 300);
        let api = &s[&Some("api".to_owned())];
        assert_eq!(
            api.iter().map(|(t, v)| (*t - base, *v)).collect::<Vec<_>>(),
            vec![(0, 1.0), (300, 0.0), (600, 2.0)]
        );
    }

    #[test]
    fn ungrouped_without_curves_is_all_zero() {
        let resp = SearchResponse {
            hits: Value::Null,
            num_hits: 0,
            curves: vec![],
        };
        let s = grouped_series(&resp, &rule(None), 0, 600, 300);
        assert_eq!(
            s[&None].values().copied().collect::<Vec<_>>(),
            vec![0.0, 0.0]
        );
    }

    #[test]
    fn compact_document_keeps_known_fields_only() {
        let doc = json!({
            "timestamp_nanos": 1_700_000_000_000_000_000_i64,
            "service_name": "sshd",
            "severity_text": "INFO",
            "resource_attributes": {"host.name": "web-01"},
            "body": {"message": "Failed password for root from 203.0.113.9"},
            "attributes": {"secret": "should not be copied"}
        });
        let c = compact_document(&doc, 15);
        assert_eq!(c["host"], json!("web-01"));
        assert_eq!(c["message"], json!("Failed password…"));
        assert_eq!(c["time"], json!("2023-11-14T22:13:20Z"));
        assert!(c.get("attributes").is_none());
    }
}
