//! First occurrence of a field value (new user, new source IP, new process...).

use std::collections::BTreeMap;

use serde_json::Value;

use super::{Context, DetectError, RunInfo, Window, compact_document};
use crate::clm::model::{MAX_VALUE_LEN, lookup, scalar_to_string, truncate_chars};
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
        let Some(value) = tracked_value(doc, p) else {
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

/// The value a document contributes: the whole field, or the word after the marker.
fn tracked_value(doc: &Value, p: &NewValueParams) -> Option<String> {
    let field = lookup(doc, &p.field)?;
    match &p.after {
        // Extract from the full text, then truncate: the marker may sit past the cap.
        Some(marker) => field
            .as_str()
            .and_then(|text| word_after(text, marker))
            .map(|word| truncate_chars(word, MAX_VALUE_LEN)),
        None => scalar_to_string(field),
    }
}

/// The word that follows the first occurrence of `marker` in `text`, without a `(...)`
/// suffix (`julien(uid=1000)`) nor surrounding quotes, brackets and punctuation.
fn word_after<'a>(text: &'a str, marker: &str) -> Option<&'a str> {
    let mut words = text.split_whitespace();
    words.by_ref().find(|w| *w == marker)?;
    let word = words.next()?;
    let word = word.split('(').next().unwrap_or_default();
    let word = word.trim_matches(|c: char| "\"'`[]{}<>,;".contains(c));
    let word = word.trim_end_matches([':', '.']);
    (!word.is_empty()).then_some(word)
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
    fn word_after_takes_the_next_word_cleaned() {
        let sshd = "Dec  8 16:50:37 host sshd[1468704]: Accepted publickey for root \
                    from 192.0.2.10 port 62130 ssh2: RSA SHA256:abc";
        assert_eq!(word_after(sshd, "from"), Some("192.0.2.10"));
        assert_eq!(word_after(sshd, "for"), Some("root"));
        let pam = "sudo[42]: pam_unix(sudo:session): session opened for user root(uid=0) \
                   by alice(uid=1000)";
        assert_eq!(word_after(pam, "by"), Some("alice"));
        assert_eq!(word_after("user \"bob\", from x", "user"), Some("bob"));
        // Missing marker, marker at the end, nothing left after cleaning.
        assert_eq!(word_after(sshd, "nowhere"), None);
        assert_eq!(word_after("closed by", "by"), None);
        assert_eq!(word_after("opened by (uid=0)", "by"), None);
        // Whole words only: a marker inside a word does not count.
        assert_eq!(word_after("fromage 1 from 2", "from"), Some("2"));
    }

    #[test]
    fn tracked_value_uses_the_marker_on_the_full_text() {
        let params = |after: Option<&str>| NewValueParams {
            field: "body.message".into(),
            after: after.map(str::to_owned),
            learning_period: std::time::Duration::from_secs(60),
            max_docs: 10,
        };
        let long = format!(
            "{} Accepted password for root from 198.51.100.7 port 22",
            "x ".repeat(400)
        );
        let doc = serde_json::json!({ "body": { "message": long } });
        assert_eq!(
            tracked_value(&doc, &params(Some("from"))).as_deref(),
            Some("198.51.100.7")
        );
        // Without a marker, the whole value (truncated) is tracked.
        let whole = tracked_value(&doc, &params(None)).unwrap();
        assert_eq!(whole.chars().count(), MAX_VALUE_LEN + 1);
        // A marker on a non-text field yields nothing.
        let doc = serde_json::json!({ "body": { "message": 42 } });
        assert_eq!(tracked_value(&doc, &params(Some("from"))), None);
    }

    #[test]
    fn keys_roundtrip() {
        let key = format!("web-01{KEY_SEPARATOR}alice");
        assert_eq!(split_key(&key), (Some("web-01"), "alice"));
        assert_eq!(display_key(&key), "web-01 / alice");
        assert_eq!(split_key("alice"), (None, "alice"));
    }
}
