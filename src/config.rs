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
    fn org_validation() {
        assert!(is_valid_org("my-org_123"));
        assert!(!is_valid_org(""));
        assert!(!is_valid_org("../admin"));
        assert!(!is_valid_org(&"a".repeat(51)));
    }
}
