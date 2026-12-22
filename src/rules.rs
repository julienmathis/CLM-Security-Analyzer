//! Detection rules ("detection as code"), loaded from TOML files.
//!
//! A rule file contains one or more `[[rule]]` tables. See `docs/RULES.md` for the
//! authoring guide and `rules/` for examples.

use std::collections::HashSet;
use std::path::{Path, PathBuf};
use std::time::Duration;

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::clm::model::MAX_CURVE_POINTS;
use crate::clm::query::{MAX_QUERY_LEN, is_valid_field};
use crate::config::{ConfigError, read_bounded};
use crate::finding::Severity;

const DAY: Duration = Duration::from_secs(86_400);
/// Longest marker word accepted by `new_value.after`.
const MAX_MARKER_CHARS: usize = 32;

/// Errors raised while loading rules.
#[derive(Debug, thiserror::Error)]
pub enum RuleError {
    #[error(transparent)]
    Read(#[from] ConfigError),
    #[error("cannot list rules directory {path}: {source}")]
    Dir {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },
    #[error("invalid rule file {path}: {source}")]
    Parse {
        path: PathBuf,
        #[source]
        source: Box<toml::de::Error>,
    },
    #[error("rule {id:?} in {path}: {reason}")]
    Invalid {
        id: String,
        path: PathBuf,
        reason: String,
    },
    #[error("no rule found in {0}")]
    Empty(PathBuf),
}

/// Content of a rule file: a list of `[[rule]]` tables.
#[derive(Debug, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct RuleFile {
    #[serde(default)]
    pub(crate) rule: Vec<Rule>,
}

/// A detection rule.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Rule {
    /// Stable identifier, e.g. `auth.ssh.bruteforce`. Changing it resets the rule's history.
    pub id: String,
    pub title: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub description: String,
    /// Quickwit query selecting the relevant logs.
    pub query: String,
    /// Optional field to split the analysis by (host, service, user...).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub group_by: Option<String>,
    /// How often the rule is evaluated.
    #[serde(with = "crate::duration::as_str")]
    pub interval: Duration,
    pub severity: Severity,
    /// Free-form tags; MITRE ATT&CK references use the `attack.tXXXX` convention.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub tags: Vec<String>,
    #[serde(default = "default_true")]
    pub enabled: bool,
    /// Minimum delay between two findings for the same rule and group.
    #[serde(
        with = "crate::duration::option_as_str",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub suppress_for: Option<Duration>,
    pub detection: Detection,
}

/// Detection strategy of a rule.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum Detection {
    /// Fires when the count over a sliding window reaches a fixed threshold.
    Threshold(ThresholdParams),
    /// Fires when a bucket deviates from its learned (optionally seasonal) baseline.
    Anomaly(AnomalyParams),
    /// Fires the first time a value of a field is seen, after a learning period.
    NewValue(NewValueParams),
    /// Fires when the daily volume shows a steady growth.
    Trend(TrendParams),
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ThresholdParams {
    #[serde(with = "crate::duration::as_str")]
    pub window: Duration,
    pub threshold: f64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AnomalyParams {
    /// Width of the buckets the series is made of.
    #[serde(with = "crate::duration::as_str")]
    pub bucket: Duration,
    /// History used to build the baseline (also the bootstrap depth on first run).
    #[serde(with = "crate::duration::as_str", default = "default_anomaly_lookback")]
    pub lookback: Duration,
    #[serde(default)]
    pub seasonality: Seasonality,
    /// Robust z-score needed to fire.
    #[serde(default = "default_sensitivity")]
    pub sensitivity: f64,
    #[serde(default)]
    pub direction: Direction,
    /// Ignore spikes below this count, and drops from baselines below it.
    #[serde(default = "default_min_count")]
    pub min_count: f64,
    /// Report a drop only when the bucket is at most this share of the baseline
    /// median (0.1 = 10 %): tells a source going silent from a quieter period.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_ratio: Option<f64>,
    /// Minimum number of historical samples before the rule can fire.
    #[serde(default = "default_min_samples")]
    pub min_samples: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NewValueParams {
    /// Field whose values are tracked.
    pub field: String,
    /// Tracks the word that follows this marker word in `field` instead of the whole
    /// value: `after = "from"` takes the source address out of an sshd line kept whole
    /// in `body.message`. A `(...)` suffix and surrounding punctuation are dropped.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub after: Option<String>,
    /// Values seen during this period after the first run are learned silently.
    #[serde(with = "crate::duration::as_str")]
    pub learning_period: Duration,
    /// Maximum number of documents inspected per evaluation.
    #[serde(default = "default_max_docs")]
    pub max_docs: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TrendParams {
    /// Number of complete days fitted.
    #[serde(with = "crate::duration::as_str", default = "default_trend_lookback")]
    pub lookback: Duration,
    /// Minimum growth per day, relative to the mean (0.1 = +10 %/day).
    #[serde(default = "default_min_daily_growth")]
    pub min_daily_growth: f64,
    /// Minimum coefficient of determination of the linear fit.
    #[serde(default = "default_min_r2")]
    pub min_r2: f64,
    /// Ignore series whose daily mean is below this.
    #[serde(default = "default_min_daily_mean")]
    pub min_daily_mean: f64,
}

/// Seasonal period used to compare a bucket with its history.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Seasonality {
    /// Compare with all recent buckets.
    None,
    /// Compare with the same time of day.
    Daily,
    /// Compare with the same time of the week.
    #[default]
    Weekly,
}

impl Seasonality {
    /// Period in seconds, if any.
    #[must_use]
    pub const fn period_secs(self) -> Option<i64> {
        match self {
            Self::None => None,
            Self::Daily => Some(86_400),
            Self::Weekly => Some(7 * 86_400),
        }
    }
}

/// Which deviations an anomaly rule reports.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Direction {
    /// Spikes only.
    #[default]
    Up,
    /// Drops only (e.g. a source that stops logging).
    Down,
    Both,
}

impl Rule {
    /// Effective suppression delay, with a default suited to the detection type.
    #[must_use]
    pub fn suppression(&self) -> Duration {
        self.suppress_for.unwrap_or(match &self.detection {
            Detection::Threshold(p) => p.window,
            Detection::Anomaly(p) => p.bucket,
            Detection::NewValue(_) => Duration::ZERO,
            Detection::Trend(_) => DAY,
        })
    }

    /// Hash of everything that changes the meaning of the stored history. When it
    /// changes, the engine resets the rule's baselines.
    #[must_use]
    pub fn semantic_hash(&self) -> String {
        let detection = serde_json::to_string(&self.detection).unwrap_or_default();
        let mut hasher = Sha256::new();
        for part in [
            self.query.as_str(),
            self.group_by.as_deref().unwrap_or(""),
            detection.as_str(),
        ] {
            hasher.update(part.as_bytes());
            hasher.update([0u8]);
        }
        hex::encode(hasher.finalize())
    }

    /// Checks the rule's internal consistency.
    pub fn validate(&self) -> Result<(), String> {
        if !is_valid_rule_id(&self.id) {
            return Err("id must match ^[a-z0-9][a-z0-9._-]{0,127}$".into());
        }
        if self.title.trim().is_empty() {
            return Err("title must not be empty".into());
        }
        if self.query.trim().is_empty() || self.query.len() > MAX_QUERY_LEN {
            return Err(format!("query must be 1 to {MAX_QUERY_LEN} characters"));
        }
        if let Some(field) = self.group_by.as_ref().filter(|f| !is_valid_field(f)) {
            return Err(format!("group_by {field:?} is not a valid field path"));
        }
        if self.interval < Duration::from_secs(60) {
            return Err("interval must be at least 1m".into());
        }
        match &self.detection {
            Detection::Threshold(p) => {
                if p.window < Duration::from_secs(60) {
                    return Err("threshold window must be at least 1m".into());
                }
                if !(p.threshold.is_finite() && p.threshold > 0.0) {
                    return Err("threshold must be a positive number".into());
                }
            }
            Detection::Anomaly(p) => validate_anomaly(self.interval, p)?,
            Detection::NewValue(p) => {
                if !is_valid_field(&p.field) {
                    return Err(format!("field {:?} is not a valid field path", p.field));
                }
                if !(1..=10_000).contains(&p.max_docs) {
                    return Err("max_docs must be between 1 and 10000".into());
                }
                if let Some(marker) = &p.after
                    && (marker.is_empty()
                        || marker.chars().count() > MAX_MARKER_CHARS
                        || marker.chars().any(|c| c.is_whitespace() || c.is_control()))
                {
                    return Err(format!(
                        "after must be one word of 1 to {MAX_MARKER_CHARS} characters, \
                         got {marker:?}"
                    ));
                }
            }
            Detection::Trend(p) => {
                if p.lookback < 3 * DAY || p.lookback > 365 * DAY {
                    return Err("trend lookback must be between 3d and 365d".into());
                }
                if !(p.min_r2 >= 0.0 && p.min_r2 <= 1.0) {
                    return Err("min_r2 must be within [0, 1]".into());
                }
                if !(p.min_daily_growth.is_finite() && p.min_daily_growth > 0.0) {
                    return Err("min_daily_growth must be a positive number".into());
                }
            }
        }
        Ok(())
    }
}

fn validate_anomaly(interval: Duration, p: &AnomalyParams) -> Result<(), String> {
    let bucket = p.bucket.as_secs();
    if bucket < 60 {
        return Err("anomaly bucket must be at least 1m".into());
    }
    if !interval.as_secs().is_multiple_of(bucket) {
        return Err("interval must be a multiple of the anomaly bucket".into());
    }
    let points = i64::try_from(p.lookback.as_secs() / bucket).unwrap_or(i64::MAX);
    if points > MAX_CURVE_POINTS {
        return Err(format!(
            "lookback / bucket must be at most {MAX_CURVE_POINTS} points"
        ));
    }
    if p.seasonality
        .period_secs()
        .is_some_and(|period| p.lookback.as_secs() < 2 * period.unsigned_abs())
    {
        return Err("lookback must cover at least two seasonal periods".into());
    }
    if !(p.sensitivity.is_finite() && p.sensitivity > 0.0) {
        return Err("sensitivity must be a positive number".into());
    }
    if let Some(ratio) = p.max_ratio {
        if !(0.0..1.0).contains(&ratio) {
            return Err("max_ratio must be at least 0 and below 1".into());
        }
        if p.direction == Direction::Up {
            return Err("max_ratio applies to drops: direction must be down or both".into());
        }
    }
    if p.min_samples < 3 {
        return Err("min_samples must be at least 3".into());
    }
    Ok(())
}

/// Rule identifiers: lowercase, digits, `.`, `_` and `-`.
#[must_use]
pub fn is_valid_rule_id(id: &str) -> bool {
    let mut bytes = id.bytes();
    bytes
        .next()
        .is_some_and(|b| b.is_ascii_lowercase() || b.is_ascii_digit())
        && id.len() <= 128
        && bytes.all(|b| {
            b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'.' | b'_' | b'-')
        })
}

/// Loads and validates every `*.toml` file of `dir`, in file name order. An empty
/// directory is an error: it is almost always a mounting mistake.
pub fn load_dir(dir: &Path) -> Result<Vec<Rule>, RuleError> {
    let rules = load_dir_allow_empty(dir)?;
    if rules.is_empty() {
        return Err(RuleError::Empty(dir.to_path_buf()));
    }
    Ok(rules)
}

/// Like [`load_dir`], but an empty directory yields no rules (the administration
/// interface may legitimately delete them all).
pub fn load_dir_allow_empty(dir: &Path) -> Result<Vec<Rule>, RuleError> {
    Ok(load_files(dir)?
        .into_iter()
        .flat_map(|(_, rules)| rules)
        .collect())
}

/// Loads every rule file of `dir`, keeping track of which file holds which rules.
/// Rule ids must be unique across files.
pub(crate) fn load_files(dir: &Path) -> Result<Vec<(PathBuf, Vec<Rule>)>, RuleError> {
    let dir_err = |source| RuleError::Dir {
        path: dir.to_path_buf(),
        source,
    };
    let mut files: Vec<PathBuf> = std::fs::read_dir(dir)
        .map_err(dir_err)?
        .filter_map(Result::ok)
        .map(|e| e.path())
        .filter(|p| p.is_file() && p.extension().is_some_and(|ext| ext == "toml"))
        .collect();
    files.sort();

    let mut out = Vec::with_capacity(files.len());
    let mut ids = HashSet::new();
    for path in files {
        let rules = parse_file(&path)?;
        if let Some(dup) = rules.iter().find(|r| !ids.insert(r.id.clone())) {
            return Err(RuleError::Invalid {
                id: dup.id.clone(),
                path,
                reason: "duplicate rule id".into(),
            });
        }
        out.push((path, rules));
    }
    Ok(out)
}

fn parse_file(path: &Path) -> Result<Vec<Rule>, RuleError> {
    let text = read_bounded(path)?;
    parse_str(&text).map_err(|e| match e {
        ParseError::Toml(source) => RuleError::Parse {
            path: path.to_path_buf(),
            source: Box::new(source),
        },
        ParseError::Invalid { id, reason } => RuleError::Invalid {
            id,
            path: path.to_path_buf(),
            reason,
        },
    })
}

#[derive(Debug)]
enum ParseError {
    Toml(toml::de::Error),
    Invalid { id: String, reason: String },
}

fn parse_str(text: &str) -> Result<Vec<Rule>, ParseError> {
    let file: RuleFile = toml::from_str(text).map_err(ParseError::Toml)?;
    for rule in &file.rule {
        rule.validate().map_err(|reason| ParseError::Invalid {
            id: rule.id.clone(),
            reason,
        })?;
    }
    Ok(file.rule)
}

fn default_true() -> bool {
    true
}
fn default_anomaly_lookback() -> Duration {
    28 * DAY
}
fn default_sensitivity() -> f64 {
    4.0
}
fn default_min_count() -> f64 {
    10.0
}
fn default_min_samples() -> usize {
    8
}
fn default_max_docs() -> usize {
    5_000
}
fn default_trend_lookback() -> Duration {
    14 * DAY
}
fn default_min_daily_growth() -> f64 {
    0.1
}
fn default_min_r2() -> f64 {
    0.6
}
fn default_min_daily_mean() -> f64 {
    100.0
}

#[cfg(test)]
mod tests {
    use super::*;

    const SAMPLE: &str = r#"
        [[rule]]
        id = "auth.ssh.bruteforce"
        title = "SSH brute force"
        query = 'body.message:"Failed password"'
        group_by = "resource_attributes.host.name"
        interval = "5m"
        severity = "high"
        tags = ["attack.t1110"]
        [rule.detection]
        type = "threshold"
        window = "15m"
        threshold = 50

        [[rule]]
        id = "logs.volume.drop"
        title = "Log source went silent"
        query = "service_name:*"
        group_by = "service_name"
        interval = "10m"
        severity = "medium"
        [rule.detection]
        type = "anomaly"
        bucket = "5m"
        direction = "down"
    "#;

    #[test]
    fn parses_and_applies_defaults() {
        let rules = parse_str(SAMPLE).unwrap();
        assert_eq!(rules.len(), 2);
        assert_eq!(rules[0].suppression(), Duration::from_secs(900));
        let Detection::Anomaly(p) = &rules[1].detection else {
            panic!("expected anomaly");
        };
        assert_eq!(p.seasonality, Seasonality::Weekly);
        assert_eq!(p.direction, Direction::Down);
        assert_eq!(p.lookback, 28 * DAY);
    }

    #[test]
    fn unknown_detection_field_is_refused() {
        let text = SAMPLE.replace("threshold = 50", "threshold = 50\nthreshhold = 3");
        assert!(matches!(parse_str(&text), Err(ParseError::Toml(_))));
    }

    #[test]
    fn invalid_values_are_refused() {
        let text = SAMPLE.replace(r#"interval = "10m""#, r#"interval = "7m""#);
        assert!(matches!(parse_str(&text), Err(ParseError::Invalid { .. })));
        let text = SAMPLE.replace("auth.ssh.bruteforce", "Auth SSH");
        assert!(matches!(parse_str(&text), Err(ParseError::Invalid { .. })));
        let text = SAMPLE.replace(
            r#"group_by = "service_name""#,
            r#"group_by = "service_name OR x""#,
        );
        assert!(matches!(parse_str(&text), Err(ParseError::Invalid { .. })));
    }

    #[test]
    fn semantic_hash_tracks_meaningful_changes() {
        let rules = parse_str(SAMPLE).unwrap();
        let mut r = rules[0].clone();
        let h = r.semantic_hash();
        r.title = "renamed".into();
        assert_eq!(h, r.semantic_hash());
        r.query = "other".into();
        assert_ne!(h, r.semantic_hash());
    }

    #[test]
    fn max_ratio_is_checked_and_left_out_when_unset() {
        let rule = |direction: &str, extra: &str| {
            toml::from_str::<Rule>(&format!(
                "id = \"a.b\"\ntitle = \"t\"\nquery = \"*\"\ninterval = \"10m\"\n\
                 severity = \"low\"\n[detection]\ntype = \"anomaly\"\nbucket = \"10m\"\n\
                 direction = \"{direction}\"\n{extra}"
            ))
            .unwrap()
        };
        assert!(rule("down", "max_ratio = 0.1").validate().is_ok());
        assert!(rule("both", "max_ratio = 0.0").validate().is_ok());
        assert!(rule("up", "max_ratio = 0.1").validate().is_err());
        for bad in ["1.0", "-0.1", "nan"] {
            let r = rule("down", &format!("max_ratio = {bad}"));
            assert!(r.validate().is_err(), "{bad}");
        }
        // Unset, it must not change the semantic hash (stored baselines are kept).
        let plain = serde_json::to_string(&rule("down", "").detection).unwrap();
        assert!(!plain.contains("max_ratio"));
    }

    #[test]
    fn shipped_rules_are_valid() {
        let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("rules");
        let rules = load_dir(&dir).unwrap();
        assert!(!rules.is_empty());
    }

    /// Rules ported from Sigma carry what the Detection Rule License 1.1 requires: the
    /// authors (also copied into every finding, through the tags), a link to the
    /// upstream rule and the license.
    #[test]
    fn sigma_rules_keep_their_attribution() {
        let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("rules");
        let sigma: Vec<Rule> = load_dir(&dir)
            .unwrap()
            .into_iter()
            .filter(|r| r.tags.iter().any(|t| t == "sigma"))
            .collect();
        assert!(sigma.len() >= 20, "Sigma-derived rules are shipped");
        for r in &sigma {
            let tag = |prefix: &str| r.tags.iter().filter(|t| t.starts_with(prefix)).count();
            assert_eq!(tag("sigma.id="), 1, "{}: upstream id", r.id);
            assert!(tag("sigma.author=") >= 1, "{}: authors", r.id);
            assert!(
                r.description
                    .contains("https://github.com/SigmaHQ/sigma/blob/"),
                "{}: link to the upstream rule",
                r.id
            );
            assert!(
                r.description.contains("Detection Rule License 1.1")
                    && r.description
                        .contains("https://github.com/SigmaHQ/Detection-Rule-License"),
                "{}: license",
                r.id
            );
        }
    }
}
