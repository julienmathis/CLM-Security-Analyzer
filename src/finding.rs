//! Findings: what the engine reports when a detection fires.

use std::fmt;

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::timeutil;

/// Severity of a rule and of the findings it produces.
#[derive(
    Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize,
)]
#[serde(rename_all = "lowercase")]
pub enum Severity {
    #[default]
    Info,
    Low,
    Medium,
    High,
    Critical,
}

impl Severity {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Info => "info",
            Self::Low => "low",
            Self::Medium => "medium",
            Self::High => "high",
            Self::Critical => "critical",
        }
    }
}

impl fmt::Display for Severity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// The detection strategy that produced a finding.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum FindingKind {
    Threshold,
    Anomaly,
    NewValue,
    Trend,
}

/// A security finding. Serialised as-is by the sinks.
#[derive(Debug, Clone, Serialize)]
pub struct Finding {
    /// Stable identifier: the same rule, group and window always give the same value,
    /// which makes delivery idempotent.
    pub fingerprint: String,
    pub rule_id: String,
    pub title: String,
    pub severity: Severity,
    pub kind: FindingKind,
    /// Value of the rule's `group_by` field (host, service, user...), if any.
    pub group: Option<String>,
    pub window_start: i64,
    pub window_end: i64,
    pub detected_at: i64,
    /// RFC 3339 form of `detected_at`, for humans and log pipelines.
    pub time: String,
    pub summary: String,
    pub observed: Option<f64>,
    pub expected: Option<f64>,
    pub score: Option<f64>,
    pub query: String,
    pub tags: Vec<String>,
    /// Truncated sample log lines supporting the finding.
    pub evidence: Vec<serde_json::Value>,
}

/// Fields every detector fills in; the rest is derived.
#[derive(Debug)]
pub struct FindingDraft {
    pub kind: FindingKind,
    pub group: Option<String>,
    pub window_start: i64,
    pub window_end: i64,
    pub summary: String,
    pub observed: Option<f64>,
    pub expected: Option<f64>,
    pub score: Option<f64>,
}

impl Finding {
    /// Builds a finding for `rule` from a detector draft.
    #[must_use]
    pub fn new(rule: &crate::rules::Rule, draft: FindingDraft, detected_at: i64) -> Self {
        let fingerprint = fingerprint(&rule.id, draft.group.as_deref(), draft.window_start);
        Self {
            fingerprint,
            rule_id: rule.id.clone(),
            title: rule.title.clone(),
            severity: rule.severity,
            kind: draft.kind,
            group: draft.group,
            window_start: draft.window_start,
            window_end: draft.window_end,
            detected_at,
            time: timeutil::rfc3339(detected_at),
            summary: draft.summary,
            observed: draft.observed,
            expected: draft.expected,
            score: draft.score,
            query: rule.query.clone(),
            tags: rule.tags.clone(),
            evidence: Vec::new(),
        }
    }

    /// Key used for suppression: one entry per rule and group.
    #[must_use]
    pub fn group_key(&self) -> &str {
        self.group.as_deref().unwrap_or("")
    }
}

/// SHA-256 over the identifying fields, truncated to 128 bits and hex-encoded.
#[must_use]
pub fn fingerprint(rule_id: &str, group: Option<&str>, window_start: i64) -> String {
    let mut hasher = Sha256::new();
    hasher.update(rule_id.as_bytes());
    hasher.update([0u8]);
    hasher.update(group.unwrap_or("").as_bytes());
    hasher.update([0u8]);
    hasher.update(window_start.to_be_bytes());
    let digest = hasher.finalize();
    hex::encode(digest.get(..16).unwrap_or_default())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fingerprint_is_stable_and_discriminating() {
        let a = fingerprint("r", Some("host1"), 100);
        assert_eq!(a, fingerprint("r", Some("host1"), 100));
        assert_ne!(a, fingerprint("r", Some("host2"), 100));
        assert_ne!(a, fingerprint("r", Some("host1"), 160));
        // The separator prevents ambiguous concatenations.
        assert_ne!(
            fingerprint("ab", Some("c"), 0),
            fingerprint("a", Some("bc"), 0)
        );
        assert_eq!(a.len(), 32);
    }

    #[test]
    fn severity_ordering() {
        assert!(Severity::Critical > Severity::High);
        assert!(Severity::Info < Severity::Low);
    }
}
