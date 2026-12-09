//! Engine configuration, loaded from a TOML file.
//!
//! Secrets (the CLM API key, webhook URLs) are never read from the configuration file
//! itself: only from environment variables or mounted secret files.

use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::time::Duration;

use secrecy::SecretString;
use serde::{Deserialize, Serialize};

use crate::finding::Severity;

/// Maximum size accepted for configuration and rule files.
pub const MAX_CONFIG_FILE_BYTES: u64 = 1024 * 1024;

/// Default CLM API endpoint (EU West region).
pub const DEFAULT_BASE_URL: &str = "https://api.euwest1.obs.mycentreon.com";

/// Environment variable holding the CLM API key.
pub const API_KEY_ENV: &str = "CLM_API_KEY";
/// Environment variable naming a file that holds the CLM API key (e.g. a Docker secret).
pub const API_KEY_FILE_ENV: &str = "CLM_API_KEY_FILE";
/// Environment variable holding the AI provider API key.
pub const AI_KEY_ENV: &str = "CLM_SA_AI_API_KEY";
/// Environment variable naming a file that holds the AI provider API key.
pub const AI_KEY_FILE_ENV: &str = "CLM_SA_AI_API_KEY_FILE";

/// Errors raised while loading or validating the configuration.
#[derive(Debug, thiserror::Error)]
pub enum ConfigError {
    #[error("cannot read {path}: {source}")]
    Io {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },
    #[error("{path} is larger than {MAX_CONFIG_FILE_BYTES} bytes")]
    TooLarge { path: PathBuf },
    #[error("invalid TOML in {path}: {source}")]
    Parse {
        path: PathBuf,
        #[source]
        source: Box<toml::de::Error>,
    },
    #[error("invalid configuration: {0}")]
    Invalid(String),
    #[error("CLM API key not found: set {API_KEY_ENV}, {API_KEY_FILE_ENV} or clm.api_key_file")]
    MissingApiKey,
    #[error(
        "AI provider API key not found: set {AI_KEY_ENV}, {AI_KEY_FILE_ENV} or ai.api_key_file"
    )]
    MissingAiKey,
}

/// Root of the configuration file.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    pub clm: ClmConfig,
    #[serde(default)]
    pub engine: EngineConfig,
    #[serde(default)]
    pub storage: StorageConfig,
    #[serde(default)]
    pub server: ServerConfig,
    #[serde(default = "default_sinks")]
    pub sinks: Vec<SinkConfig>,
    /// AI-assisted triage of findings. Absent means disabled.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ai: Option<AiConfig>,
}

/// Connection to the CLM REST API.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ClmConfig {
    /// API base URL, e.g. `https://api.euwest1.obs.mycentreon.com`.
    pub base_url: String,
    /// Organization identifier (`^[a-zA-Z0-9-_]{1,50}$`).
    pub org: String,
    /// Optional path of a file holding the API key. `CLM_API_KEY_FILE` takes precedence.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub api_key_file: Option<PathBuf>,
    #[serde(with = "crate::duration::as_str", default = "default_http_timeout")]
    pub timeout: Duration,
    /// Maximum number of concurrent requests sent to the API.
    #[serde(default = "default_max_concurrency")]
    pub max_concurrency: usize,
    /// Retries on 429, 5xx, timeouts and connection errors.
    #[serde(default = "default_max_retries")]
    pub max_retries: u32,
    /// Allows a plain `http://` base URL. Only meant for local mocks in tests.
    #[serde(default, skip_serializing_if = "is_false")]
    pub allow_insecure_http: bool,
}

/// Scheduling and analysis settings.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EngineConfig {
    #[serde(default = "default_rules_dir")]
    pub rules_dir: PathBuf,
    /// How often the scheduler wakes up to look for due rules.
    #[serde(with = "crate::duration::as_str", default = "default_tick")]
    pub tick: Duration,
    /// Logs younger than this are not analysed yet, to let ingestion catch up.
    #[serde(with = "crate::duration::as_str", default = "default_ingestion_delay")]
    pub ingestion_delay: Duration,
    /// After a downtime, how far back the engine replays missed windows.
    #[serde(with = "crate::duration::as_str", default = "default_max_catchup")]
    pub max_catchup: Duration,
    /// Number of sample log lines attached to a finding.
    #[serde(default = "default_evidence_samples")]
    pub evidence_samples: u32,
    /// Maximum characters kept from each evidence message.
    #[serde(default = "default_evidence_max_chars")]
    pub evidence_max_chars: usize,
}

/// Local state store.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StorageConfig {
    #[serde(default = "default_db_path")]
    pub path: PathBuf,
    /// Series points, seen values and findings older than this are purged.
    #[serde(with = "crate::duration::as_str", default = "default_retention")]
    pub retention: Duration,
}

/// Health and metrics HTTP endpoint.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ServerConfig {
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default = "default_listen")]
    pub listen: SocketAddr,
    /// Serves the administration interface (`/` and `/api`), protected by the admin token.
    #[serde(default = "default_true")]
    pub ui: bool,
}

/// Where findings are delivered.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
pub enum SinkConfig {
    /// JSON lines on standard output.
    Stdout {
        #[serde(default)]
        min_severity: Severity,
    },
    /// HTTP POST of each finding as JSON. The URL often embeds a token: it is read from
    /// the environment variable `url_env` or from the file `url_file`, never from here.
    Webhook {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        url_env: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        url_file: Option<PathBuf>,
        #[serde(default)]
        min_severity: Severity,
        #[serde(with = "crate::duration::as_str", default = "default_webhook_timeout")]
        timeout: Duration,
        #[serde(default, skip_serializing_if = "is_false")]
        allow_insecure_http: bool,
    },
}

/// Large language model provider used to triage findings.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum AiProvider {
    /// Anthropic Claude (Messages API).
    Anthropic,
    /// `OpenAI` (Responses API).
    Openai,
    /// Mistral AI (Chat Completions API).
    Mistral,
}

impl AiProvider {
    /// Every provider, in display order.
    pub const ALL: [Self; 3] = [Self::Anthropic, Self::Openai, Self::Mistral];

    /// Identifier used in configuration files and file names.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Anthropic => "anthropic",
            Self::Openai => "openai",
            Self::Mistral => "mistral",
        }
    }

    /// Public API endpoint of the provider.
    #[must_use]
    pub const fn default_base_url(self) -> &'static str {
        match self {
            Self::Anthropic => "https://api.anthropic.com",
            Self::Openai => "https://api.openai.com",
            Self::Mistral => "https://api.mistral.ai",
        }
    }

    /// Suggested model when none is chosen yet (`OpenAI` has none: pick one from the
    /// list the provider returns).
    #[must_use]
    pub const fn default_model(self) -> &'static str {
        match self {
            Self::Anthropic => "claude-opus-5-5",
            Self::Openai => "",
            Self::Mistral => "mistral-medium-latest",
        }
    }
}

/// How much reasoning the model spends. `Default` sends nothing and lets the provider
/// decide, which is the only value models without a reasoning control accept.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum AiEffort {
    #[default]
    Default,
    Low,
    Medium,
    High,
}

impl AiEffort {
    /// Wire value, `None` for [`AiEffort::Default`].
    #[must_use]
    pub const fn as_param(self) -> Option<&'static str> {
        match self {
            Self::Default => None,
            Self::Low => Some("low"),
            Self::Medium => Some("medium"),
            Self::High => Some("high"),
        }
    }
}

/// AI-assisted triage of findings. The model only adds an advisory assessment to a
/// finding: it never creates, changes or suppresses one.
#[allow(clippy::struct_excessive_bools)] // independent switches of a configuration file
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AiConfig {
    #[serde(default)]
    pub enabled: bool,
    pub provider: AiProvider,
    /// Model identifier, as listed by the provider.
    pub model: String,
    #[serde(default)]
    pub effort: AiEffort,
    /// Overrides the provider endpoint (proxy, regional or compatible gateway).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub base_url: Option<String>,
    /// File holding the provider API key. `CLM_SA_AI_API_KEY_FILE` takes precedence.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub api_key_file: Option<PathBuf>,
    /// Triage new findings automatically (otherwise only on demand, from the interface).
    #[serde(default = "default_true")]
    pub auto_triage: bool,
    /// Findings below this severity are not triaged automatically.
    #[serde(default = "default_ai_min_severity")]
    pub min_severity: Severity,
    /// Sends the sample log lines along with the finding. Without them the model only
    /// sees the rule, the counts and the group.
    #[serde(default = "default_true")]
    pub include_evidence: bool,
    /// Budget: provider calls allowed per rolling hour (automatic and manual).
    #[serde(default = "default_ai_max_per_hour")]
    pub max_per_hour: u32,
    #[serde(with = "crate::duration::as_str", default = "default_ai_timeout")]
    pub timeout: Duration,
    /// Upper bound on the tokens the model may generate, reasoning included.
    #[serde(default = "default_ai_max_output_tokens")]
    pub max_output_tokens: u32,
    /// Allows a plain `http://` endpoint. Only meant for local mocks in tests.
    #[serde(default, skip_serializing_if = "is_false")]
    pub allow_insecure_http: bool,
    /// Log reviews run automatically, each on its own period.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub scheduled_reviews: Vec<ScheduledReview>,
}

/// Most scheduled log reviews accepted in the configuration.
pub const MAX_SCHEDULED_REVIEWS: usize = 10;
/// Bounds of a scheduled review period.
pub const MIN_SCHEDULE_PERIOD: Duration = Duration::from_secs(3600);
pub const MAX_SCHEDULE_PERIOD: Duration = Duration::from_secs(7 * 86_400);
/// Longest query accepted for a log review.
pub const MAX_REVIEW_QUERY_CHARS: usize = 2000;
/// Most log lines a review reads.
pub const MAX_REVIEW_DOCS: usize = 1000;

/// A log review run every `every`, over the logs of the last `every`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ScheduledReview {
    /// Identifier, shown in the interface and the AI journal: `[a-z0-9_-]`, 1 to 40.
    pub name: String,
    /// CLM query selecting the logs to review.
    pub query: String,
    /// Run period, between 1h and 7d.
    #[serde(with = "crate::duration::as_str")]
    pub every: Duration,
    /// Log lines read per run, at most.
    #[serde(default = "default_scheduled_review_docs")]
    pub max_docs: usize,
}

impl ScheduledReview {
    fn validate(&self) -> Result<(), String> {
        if !is_valid_schedule_name(&self.name) {
            return Err(format!(
                "name must match ^[a-z0-9][a-z0-9_-]{{0,39}}$, got {:?}",
                self.name
            ));
        }
        check_review_query(&self.query)?;
        if self.every < MIN_SCHEDULE_PERIOD || self.every > MAX_SCHEDULE_PERIOD {
            return Err("every must be between 1h and 7d".into());
        }
        if !(1..=MAX_REVIEW_DOCS).contains(&self.max_docs) {
            return Err(format!("max_docs must be between 1 and {MAX_REVIEW_DOCS}"));
        }
        Ok(())
    }
}

/// Names of scheduled reviews: lowercase letters, digits, `_` and `-`.
#[must_use]
pub fn is_valid_schedule_name(name: &str) -> bool {
    let mut bytes = name.bytes();
    bytes
        .next()
        .is_some_and(|b| b.is_ascii_lowercase() || b.is_ascii_digit())
        && name.len() <= 40
        && bytes.all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_' || b == b'-')
}

/// A log review query is one line of 1 to [`MAX_REVIEW_QUERY_CHARS`] characters. CLM
/// checks the syntax itself.
pub fn check_review_query(query: &str) -> Result<(), String> {
    let query = query.trim();
    if query.is_empty()
        || query.chars().count() > MAX_REVIEW_QUERY_CHARS
        || query.chars().any(char::is_control)
    {
        return Err(format!(
            "the query must be one line of 1 to {MAX_REVIEW_QUERY_CHARS} characters"
        ));
    }
    Ok(())
}

fn default_scheduled_review_docs() -> usize {
    500
}

/// Where the AI provider key comes from, in resolution order.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum AiKeySource {
    EnvFile,
    ConfigFile,
    Env,
    None,
}

impl AiConfig {
    /// Settings proposed when the AI section is first enabled.
    #[must_use]
    pub fn template(provider: AiProvider) -> Self {
        Self {
            enabled: false,
            provider,
            model: provider.default_model().to_owned(),
            effort: AiEffort::Default,
            base_url: None,
            api_key_file: None,
            auto_triage: true,
            min_severity: default_ai_min_severity(),
            include_evidence: true,
            max_per_hour: default_ai_max_per_hour(),
            timeout: default_ai_timeout(),
            max_output_tokens: default_ai_max_output_tokens(),
            allow_insecure_http: false,
            scheduled_reviews: Vec::new(),
        }
    }

    /// Endpoint actually used.
    #[must_use]
    pub fn endpoint(&self) -> &str {
        self.base_url
            .as_deref()
            .unwrap_or_else(|| self.provider.default_base_url())
    }

    /// Reports which source would provide the key, without reading it.
    #[must_use]
    pub fn api_key_source(&self) -> AiKeySource {
        if std::env::var_os(AI_KEY_FILE_ENV).is_some() {
            AiKeySource::EnvFile
        } else if self.api_key_file.as_ref().is_some_and(|p| p.is_file()) {
            AiKeySource::ConfigFile
        } else if std::env::var_os(AI_KEY_ENV).is_some() {
            AiKeySource::Env
        } else {
            AiKeySource::None
        }
    }

    /// Resolves the key from `CLM_SA_AI_API_KEY_FILE`, then `ai.api_key_file`, then
    /// `CLM_SA_AI_API_KEY`.
    pub fn resolve_api_key(&self) -> Result<SecretString, ConfigError> {
        let file = std::env::var_os(AI_KEY_FILE_ENV)
            .map(PathBuf::from)
            .or_else(|| self.api_key_file.clone());
        let raw = match file {
            Some(path) => read_bounded(&path)?,
            None => std::env::var(AI_KEY_ENV).map_err(|_| ConfigError::MissingAiKey)?,
        };
        let key = raw.trim();
        if key.is_empty() {
            return Err(ConfigError::MissingAiKey);
        }
        Ok(SecretString::from(key.to_owned()))
    }

    fn validate(&self) -> Result<(), ConfigError> {
        let invalid = |msg: &str| Err(ConfigError::Invalid(format!("ai: {msg}")));
        if self.enabled && self.model.is_empty() {
            return invalid("choose a model");
        }
        if !is_valid_model(&self.model) {
            return invalid("model must be at most 128 characters among [A-Za-z0-9._:/@-]");
        }
        if let Some(url) = &self.base_url {
            let ok = url.starts_with("https://")
                || (self.allow_insecure_http && url.starts_with("http://"));
            if !ok {
                return invalid("base_url must use https://");
            }
        }
        if !(1..=1000).contains(&self.max_per_hour) {
            return invalid("max_per_hour must be between 1 and 1000");
        }
        if !(256..=64_000).contains(&self.max_output_tokens) {
            return invalid("max_output_tokens must be between 256 and 64000");
        }
        if self.timeout < Duration::from_secs(5) || self.timeout > Duration::from_secs(600) {
            return invalid("timeout must be between 5s and 10m");
        }
        if self.scheduled_reviews.len() > MAX_SCHEDULED_REVIEWS {
            return invalid(&format!(
                "at most {MAX_SCHEDULED_REVIEWS} scheduled reviews"
            ));
        }
        let mut names = std::collections::HashSet::new();
        for review in &self.scheduled_reviews {
            review
                .validate()
                .map_err(|e| ConfigError::Invalid(format!("ai.scheduled_reviews: {e}")))?;
            if !names.insert(review.name.as_str()) {
                return invalid(&format!(
                    "scheduled review {:?} is defined twice",
                    review.name
                ));
            }
        }
        Ok(())
    }
}

/// Model identifiers are copied into request bodies and shown in the interface: keep
/// them to a conservative character set.
#[must_use]
pub fn is_valid_model(model: &str) -> bool {
    model.len() <= 128
        && model.bytes().all(|b| {
            b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b':' | b'/' | b'@' | b'-')
        })
}

impl Config {
    /// Reads, parses and validates the configuration file.
    pub fn load(path: &Path) -> Result<Self, ConfigError> {
        let text = read_bounded(path)?;
        let cfg: Self = toml::from_str(&text).map_err(|source| ConfigError::Parse {
            path: path.to_path_buf(),
            source: Box::new(source),
        })?;
        cfg.validate()?;
        Ok(cfg)
    }

    /// Starting point of a configuration created from the administration interface:
    /// defaults, with every path under `data_dir` (the directory of the config file).
    #[must_use]
    pub fn template(data_dir: &Path) -> Self {
        Self {
            clm: ClmConfig {
                base_url: DEFAULT_BASE_URL.to_owned(),
                org: String::new(),
                api_key_file: None,
                timeout: default_http_timeout(),
                max_concurrency: default_max_concurrency(),
                max_retries: default_max_retries(),
                allow_insecure_http: false,
            },
            engine: EngineConfig {
                rules_dir: data_dir.join("rules"),
                ..EngineConfig::default()
            },
            storage: StorageConfig {
                path: data_dir.join("state.db"),
                ..StorageConfig::default()
            },
            server: ServerConfig::default(),
            sinks: default_sinks(),
            ai: None,
        }
    }

    /// Serialises the configuration to TOML.
    pub fn to_toml(&self) -> Result<String, ConfigError> {
        toml::to_string_pretty(self).map_err(|e| ConfigError::Invalid(e.to_string()))
    }

    /// Checks semantic constraints that the types alone do not express.
    pub fn validate(&self) -> Result<(), ConfigError> {
        let invalid = |msg: String| Err(ConfigError::Invalid(msg));
        if !is_valid_org(&self.clm.org) {
            return invalid(format!(
                "clm.org must match ^[a-zA-Z0-9-_]{{1,50}}$, got {:?}",
                self.clm.org
            ));
        }
        let scheme_ok = self.clm.base_url.starts_with("https://")
            || (self.clm.allow_insecure_http && self.clm.base_url.starts_with("http://"));
        if !scheme_ok {
            return invalid("clm.base_url must use https://".to_owned());
        }
        if !(1..=32).contains(&self.clm.max_concurrency) {
            return invalid("clm.max_concurrency must be between 1 and 32".to_owned());
        }
        if self.clm.max_retries > 10 {
            return invalid("clm.max_retries must be at most 10".to_owned());
        }
        if self.clm.timeout.is_zero() || self.engine.tick.is_zero() {
            return invalid("clm.timeout and engine.tick must be greater than zero".to_owned());
        }
        if self.engine.evidence_samples > 20 {
            return invalid("engine.evidence_samples must be at most 20".to_owned());
        }
        if self.storage.retention < Duration::from_secs(86_400) {
            return invalid("storage.retention must be at least 1d".to_owned());
        }
        if self.sinks.is_empty() {
            return invalid("at least one sink is required".to_owned());
        }
        for sink in &self.sinks {
            if let SinkConfig::Webhook {
                url_env, url_file, ..
            } = sink
                && url_env.is_some() == url_file.is_some()
            {
                return invalid("a webhook sink needs exactly one of url_env and url_file".into());
            }
        }
        if let Some(ai) = &self.ai {
            ai.validate()?;
        }
        Ok(())
    }
}

/// Where the CLM API key comes from, in resolution order.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ApiKeySource {
    /// `CLM_API_KEY_FILE` (read-only from the interface's point of view).
    EnvFile,
    /// `clm.api_key_file` (the file the interface writes).
    ConfigFile,
    /// `CLM_API_KEY`.
    Env,
    None,
}

impl ClmConfig {
    /// Reports which source would provide the API key, without reading it.
    #[must_use]
    pub fn api_key_source(&self) -> ApiKeySource {
        if std::env::var_os(API_KEY_FILE_ENV).is_some() {
            ApiKeySource::EnvFile
        } else if self.api_key_file.as_ref().is_some_and(|p| p.is_file()) {
            ApiKeySource::ConfigFile
        } else if std::env::var_os(API_KEY_ENV).is_some() {
            ApiKeySource::Env
        } else {
            ApiKeySource::None
        }
    }

    /// Resolves the API key from `CLM_API_KEY_FILE`, then `clm.api_key_file`, then `CLM_API_KEY`.
    pub fn resolve_api_key(&self) -> Result<SecretString, ConfigError> {
        let file = std::env::var_os(API_KEY_FILE_ENV)
            .map(PathBuf::from)
            .or_else(|| self.api_key_file.clone());
        let raw = match file {
            Some(path) => read_bounded(&path)?,
            None => std::env::var(API_KEY_ENV).map_err(|_| ConfigError::MissingApiKey)?,
        };
        let key = raw.trim();
        if key.is_empty() {
            return Err(ConfigError::MissingApiKey);
        }
        Ok(SecretString::from(key.to_owned()))
    }
}

/// Reads a UTF-8 file, refusing anything larger than [`MAX_CONFIG_FILE_BYTES`].
pub fn read_bounded(path: &Path) -> Result<String, ConfigError> {
    let io_err = |source| ConfigError::Io {
        path: path.to_path_buf(),
        source,
    };
    let len = std::fs::metadata(path).map_err(io_err)?.len();
    if len > MAX_CONFIG_FILE_BYTES {
        return Err(ConfigError::TooLarge {
            path: path.to_path_buf(),
        });
    }
    std::fs::read_to_string(path).map_err(io_err)
}

/// Organization identifiers as accepted by the CLM API (auth0 format).
#[must_use]
pub fn is_valid_org(org: &str) -> bool {
    (1..=50).contains(&org.len())
        && org
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

impl Default for EngineConfig {
    fn default() -> Self {
        Self {
            rules_dir: default_rules_dir(),
            tick: default_tick(),
            ingestion_delay: default_ingestion_delay(),
            max_catchup: default_max_catchup(),
            evidence_samples: default_evidence_samples(),
            evidence_max_chars: default_evidence_max_chars(),
        }
    }
}

impl Default for StorageConfig {
    fn default() -> Self {
        Self {
            path: default_db_path(),
            retention: default_retention(),
        }
    }
}

impl Default for ServerConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            listen: default_listen(),
            ui: true,
        }
    }
}

fn default_sinks() -> Vec<SinkConfig> {
    vec![SinkConfig::Stdout {
        min_severity: Severity::default(),
    }]
}
fn default_http_timeout() -> Duration {
    Duration::from_secs(30)
}
fn default_webhook_timeout() -> Duration {
    Duration::from_secs(10)
}
fn default_max_concurrency() -> usize {
    4
}
fn default_max_retries() -> u32 {
    3
}
fn default_rules_dir() -> PathBuf {
    PathBuf::from("/var/lib/clm-sa/rules")
}
fn default_tick() -> Duration {
    Duration::from_secs(30)
}
fn default_ingestion_delay() -> Duration {
    Duration::from_secs(120)
}
fn default_max_catchup() -> Duration {
    Duration::from_secs(24 * 3600)
}
fn default_evidence_samples() -> u32 {
    3
}
fn default_evidence_max_chars() -> usize {
    512
}
fn default_db_path() -> PathBuf {
    PathBuf::from("/var/lib/clm-sa/state.db")
}
fn default_retention() -> Duration {
    Duration::from_secs(90 * 86_400)
}
fn default_listen() -> SocketAddr {
    SocketAddr::from(([0, 0, 0, 0], 8080))
}
fn default_ai_min_severity() -> Severity {
    Severity::Medium
}
fn default_ai_max_per_hour() -> u32 {
    30
}
fn default_ai_timeout() -> Duration {
    Duration::from_secs(120)
}
fn default_ai_max_output_tokens() -> u32 {
    16_000
}
fn default_true() -> bool {
    true
}
#[allow(clippy::trivially_copy_pass_by_ref)] // signature imposed by serde
fn is_false(b: &bool) -> bool {
    !*b
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse(text: &str) -> Result<Config, ConfigError> {
        let cfg: Config = toml::from_str(text).map_err(|e| ConfigError::Invalid(e.to_string()))?;
        cfg.validate()?;
        Ok(cfg)
    }

    #[test]
    fn minimal_config_gets_defaults() {
        let cfg = parse(
            r#"
            [clm]
            base_url = "https://api.euwest1.obs.mycentreon.com"
            org = "my-org_123"
            "#,
        )
        .unwrap();
        assert_eq!(cfg.clm.max_concurrency, 4);
        assert_eq!(cfg.engine.ingestion_delay, Duration::from_secs(120));
        assert_eq!(cfg.sinks.len(), 1);
    }

    #[test]
    fn plain_http_is_refused_by_default() {
        let err = parse(
            r#"
            [clm]
            base_url = "http://api.example.test"
            org = "org"
            "#,
        )
        .unwrap_err();
        assert!(err.to_string().contains("https"));
    }

    #[test]
    fn unknown_keys_are_refused() {
        assert!(
            parse(
                r#"
            [clm]
            base_url = "https://x.test"
            org = "org"
            api_key = "do-not-put-secrets-here"
            "#,
            )
            .is_err()
        );
    }

    #[test]
    fn template_roundtrips_through_toml() {
        let mut cfg = Config::template(Path::new("/data"));
        cfg.clm.org = "my-org".into();
        cfg.clm.api_key_file = Some(PathBuf::from("/data/secrets/clm_api_key"));
        cfg.sinks.push(SinkConfig::Webhook {
            url_env: None,
            url_file: Some(PathBuf::from("/data/secrets/webhook_url")),
            min_severity: Severity::High,
            timeout: Duration::from_secs(10),
            allow_insecure_http: false,
        });
        let text = cfg.to_toml().unwrap();
        let back = parse(&text).unwrap();
        assert_eq!(back.engine.rules_dir, PathBuf::from("/data/rules"));
        assert_eq!(back.storage.path, PathBuf::from("/data/state.db"));
        assert_eq!(back.sinks.len(), 2);
        assert!(!text.contains("allow_insecure_http"));
    }

    #[test]
    fn webhook_needs_exactly_one_url_source() {
        let base = r#"
            [clm]
            base_url = "https://x.test"
            org = "org"
            [[sinks]]
            type = "webhook"
        "#;
        assert!(parse(base).is_err());
        assert!(parse(&format!("{base}url_env = \"HOOK\"\n")).is_ok());
        assert!(parse(&format!("{base}url_env = \"HOOK\"\nurl_file = \"/f\"\n")).is_err());
    }

    #[test]
    fn ai_section_roundtrips_and_is_validated() {
        let mut cfg = Config::template(Path::new("/data"));
        cfg.clm.org = "my-org".into();
        let mut ai = AiConfig::template(AiProvider::Mistral);
        ai.enabled = true;
        ai.effort = AiEffort::High;
        ai.api_key_file = Some(PathBuf::from("/data/secrets/ai_mistral_key"));
        cfg.ai = Some(ai);
        let text = cfg.to_toml().unwrap();
        assert!(text.contains("[ai]") && text.contains("provider = \"mistral\""));
        let back = parse(&text).unwrap();
        let ai = back.ai.unwrap();
        assert_eq!(ai.effort, AiEffort::High);
        assert_eq!(ai.endpoint(), "https://api.mistral.ai");
        assert_eq!(ai.max_per_hour, 30);

        let base = "[clm]\nbase_url = \"https://x.test\"\norg = \"o\"\n[ai]\n";
        assert!(
            parse(&format!(
                "{base}enabled = true\nprovider = \"openai\"\nmodel = \"\"\n"
            ))
            .is_err()
        );
        assert!(
            parse(&format!(
                "{base}provider = \"openai\"\nmodel = \"gpt\\\"x\"\n"
            ))
            .is_err()
        );
        assert!(
            parse(&format!(
                "{base}provider = \"anthropic\"\nmodel = \"m\"\nbase_url = \"http://x\"\n"
            ))
            .is_err()
        );
        assert!(parse(&format!("{base}provider = \"other\"\nmodel = \"m\"\n")).is_err());
        assert!(
            parse(&format!(
                "{base}provider = \"anthropic\"\nmodel = \"m\"\napi_key = \"k\"\n"
            ))
            .is_err()
        );
        assert!(
            parse(&format!(
                "{base}provider = \"anthropic\"\nmodel = \"claude-opus-5-5\"\n"
            ))
            .is_ok()
        );
    }

    #[test]
    fn org_validation() {
        assert!(is_valid_org("my-org_123"));
        assert!(!is_valid_org(""));
        assert!(!is_valid_org("../admin"));
        assert!(!is_valid_org(&"a".repeat(51)));
    }
}
