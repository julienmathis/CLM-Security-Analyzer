//! First occurrence of a field value (new user, new source IP, new process...).

use std::collections::BTreeMap;

use serde_json::Value;

use super::{Context, DetectError, RunInfo, Window, compact_document};
use crate::clm::model::{lookup, scalar_to_string};
use crate::finding::{Finding, FindingDraft, FindingKind};
use crate::metrics::Metrics;
use crate::rules::{NewValueParams, Rule};
use crate::timeutil::secs;

/// Separates the group from the value in stored keys (ASCII unit separator).
const KEY_SEPARATOR: char = '\u{1f}';
/// Above this many new values in one evaluation, the rest is summarised in one finding.
const MAX_FINDINGS_PER_RUN: usize = 25;

pub(super) async fn run(
    rule: &Rule,
    p: &NewValueParams,
    window: Window,
    info: RunInfo,
    ctx: Context<'_>,
) -> Result<Vec<Finding>, DetectError> {
    let page = ctx
        .client
        .search_documents(&rule.query, window.start, window.end, p.max_docs)
        .await?;
    if page.truncated {
        Metrics::inc(&ctx.metrics.truncated_fetches);
        tracing::warn!(
            rule = %rule.id,
            total = page.total,
            inspected = page.documents.len(),
            "document cap reached: some values were not inspected; narrow the query or raise max_docs"
        );
    }

    let mut counts: BTreeMap<String, (u64, &Value)> = BTreeMap::new();
    for doc in &page.documents {
        let Some(value) = lookup(doc, &p.field).and_then(scalar_to_string) else {
            continue;
        };
        let key = match &rule.group_by {
            Some(group_field) => {
                let group = lookup(doc, group_field)
                    .and_then(scalar_to_string)
                    .unwrap_or_default();
                format!("{group}{KEY_SEPARATOR}{value}")
            }
            None => value,
        };
        counts.entry(key).or_insert((0, doc)).0 += 1;
    }

    let observed: Vec<(String, u64)> = counts.iter().map(|(k, (n, _))| (k.clone(), *n)).collect();
    let new_keys = ctx
        .store
        .observe_values(&rule.id, observed, ctx.now)
        .await?;

    if ctx.now < info.first_run_at + secs(p.learning_period) {
        tracing::debug!(rule = %rule.id, learned = new_keys.len(), "learning period: values recorded silently");
        return Ok(Vec::new());
    }

    let mut findings: Vec<Finding> = new_keys
        .iter()
        .take(MAX_FINDINGS_PER_RUN)
        .map(|key| {
            let (group, value) = split_key(key);
            let scope = group.map(|g| format!(" on {g}")).unwrap_or_default();
            let (hits, doc) = counts.get(key).map_or((0, None), |(n, d)| (*n, Some(*d)));
            let draft = FindingDraft {
                kind: FindingKind::NewValue,
                summary: format!(
                    "first occurrence of {} = {value:?}{scope} ({hits} logs)",
                    p.field
                ),
                group: Some(display_key(key)),
                window_start: window.start,
                window_end: window.end,
                observed: Some(hits as f64),
                expected: Some(0.0),
                score: None,
            };
            let mut finding = Finding::new(rule, draft, ctx.now);
            finding.evidence = doc
                .map(|d| compact_document(d, ctx.engine.evidence_max_chars))
                .into_iter()
                .collect();
            finding
        })
        .collect();

    if let Some(extra) = new_keys
        .len()
        .checked_sub(MAX_FINDINGS_PER_RUN)
        .filter(|n| *n > 0)
    {
        let draft = FindingDraft {
            kind: FindingKind::NewValue,
            summary: format!(
                "{extra} more new values of {} in this window (not listed)",
                p.field
            ),
            group: Some("(overflow)".into()),
            window_start: window.start,
            window_end: window.end,
            observed: Some(extra as f64),
            expected: Some(0.0),
            score: None,
        };
        findings.push(Finding::new(rule, draft, ctx.now));
    }
    Ok(findings)
}

fn split_key(key: &str) -> (Option<&str>, &str) {
    match key.split_once(KEY_SEPARATOR) {
        Some((group, value)) => (Some(group), value),
        None => (None, key),
    }
}

fn display_key(key: &str) -> String {
    match split_key(key) {
        (Some(group), value) => format!("{group} / {value}"),
        (None, value) => value.to_owned(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn keys_roundtrip() {
        let key = format!("web-01{KEY_SEPARATOR}alice");
        assert_eq!(split_key(&key), (Some("web-01"), "alice"));
        assert_eq!(display_key(&key), "web-01 / alice");
        assert_eq!(split_key("alice"), (None, "alice"));
    }
}
