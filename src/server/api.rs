//! JSON API behind the administration interface. Every route requires the admin token
//! (see `auth`).
//!
//! Secrets are write-only: the API accepts a new CLM API key or webhook URL, stores it
//! in `<data dir>/secrets/` (mode 0600), and only ever reports whether one is set.

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, Instant};

use axum::Json;
use axum::extract::{Path, Query, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use reqwest::Url;
use secrecy::SecretString;
use serde::{Deserialize, Serialize};
use serde_json::Value;

use super::AppState;
use crate::ai::{
    AiClient, AiError, AiStatus, Analyst, CallPurpose, CallTrigger, LogReview, MAX_REVIEW_DOCS,
    ModelInfo, ReviewRequest, journal_entry, next_schedule_run, record,
};
use crate::clm::ClmClient;
use crate::clm::model::{Aggregation, AggregationType, SearchRequest};
use crate::config::{
    AI_KEY_ENV, AI_KEY_FILE_ENV, AiConfig, AiEffort, AiProvider, ApiKeySource, Config,
    ScheduledReview, SinkConfig, check_review_query,
};
use crate::finding::Severity;
use crate::fsutil::{CONFIG_MODE, SECRET_MODE, create_private_dir, write_atomic};
use crate::metrics::Metrics;
use crate::rulebook::{RuleEntry, Rulebook, RulebookError};
use crate::rules::Rule;
use crate::runtime::{EngineStatus, Live, Shared};
use crate::store::{AiCallRecord, AiCallTotals, DayCount, RuleActivity, ScheduleRun};
use crate::timeutil::{align_down, now_secs, secs};

const MAX_SECRET_LEN: usize = 4096;
const PREVIEW_SPAN_SECS: i64 = 86_400;
const PREVIEW_BUCKET_SECS: i64 = 1_800;
const PREVIEW_MAX_SERIES: usize = 8;

// ---------------------------------------------------------------------------- errors

#[derive(Debug)]
pub(super) struct ApiError {
    status: StatusCode,
    message: String,
}

impl ApiError {
    fn new(status: StatusCode, message: impl Into<String>) -> Self {
        Self {
            status,
            message: message.into(),
        }
    }
    fn invalid(message: impl Into<String>) -> Self {
        Self::new(StatusCode::UNPROCESSABLE_ENTITY, message)
    }
    fn not_ready() -> Self {
        Self::new(
            StatusCode::CONFLICT,
            "the CLM connection is not configured yet (see Settings)",
        )
    }
    fn internal(context: &str, error: &dyn std::fmt::Display) -> Self {
        tracing::error!(%error, "{context}");
        Self::new(
            StatusCode::INTERNAL_SERVER_ERROR,
            format!("{context}: {error}"),
        )
    }
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        (
            self.status,
            Json(serde_json::json!({ "error": self.message })),
        )
            .into_response()
    }
}

impl From<RulebookError> for ApiError {
    fn from(e: RulebookError) -> Self {
        let status = match e {
            RulebookError::Invalid(_) | RulebookError::Load(_) => StatusCode::UNPROCESSABLE_ENTITY,
            RulebookError::NotFound(_) => StatusCode::NOT_FOUND,
            RulebookError::Conflict(_) => StatusCode::CONFLICT,
            RulebookError::Io(_) => StatusCode::INTERNAL_SERVER_ERROR,
        };
        Self::new(status, e.to_string())
    }
}

type ApiResult<T> = Result<Json<T>, ApiError>;

// ---------------------------------------------------------------------------- status

#[derive(Debug, Serialize)]
pub(super) struct StatusView {
    version: &'static str,
    now: i64,
    engine: EngineStatus,
    ready: bool,
    org: Option<String>,
    config_path: String,
    last_cycle_at: i64,
    counters: BTreeMap<&'static str, u64>,
    ai: AiStatus,
}

async fn status_view(shared: &Shared) -> StatusView {
    let live = shared.live().await;
    let org = live.as_ref().map(|l| l.config.clm.org.clone());
    let ai = live.map_or(AiStatus::Disabled, |l| l.ai.clone());
    StatusView {
        version: env!("CARGO_PKG_VERSION"),
        now: now_secs(),
        engine: shared.status().await,
        ready: shared.is_ready().await,
        org,
        config_path: shared.config_path.display().to_string(),
        last_cycle_at: shared
            .metrics
            .last_cycle_at
            .load(std::sync::atomic::Ordering::Relaxed),
        counters: shared.metrics.snapshot(),
        ai,
    }
}

pub(super) async fn status(State(state): State<AppState>) -> Json<StatusView> {
    Json(status_view(&state.shared).await)
}

// -------------------------------------------------------------------------- settings

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct ClmSection {
    base_url: String,
    org: String,
    #[serde(with = "crate::duration::as_str")]
    timeout: Duration,
    max_concurrency: usize,
    max_retries: u32,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct EngineSection {
    #[serde(with = "crate::duration::as_str")]
    tick: Duration,
    #[serde(with = "crate::duration::as_str")]
    ingestion_delay: Duration,
    #[serde(with = "crate::duration::as_str")]
    max_catchup: Duration,
    evidence_samples: u32,
    evidence_max_chars: usize,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct StorageSection {
    #[serde(with = "crate::duration::as_str")]
    retention: Duration,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct StdoutSection {
    enabled: bool,
    min_severity: Severity,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct WebhookSection {
    enabled: bool,
    min_severity: Severity,
    #[serde(with = "crate::duration::as_str")]
    timeout: Duration,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct AiSection {
    enabled: bool,
    provider: AiProvider,
    model: String,
    effort: AiEffort,
    /// Empty or absent: the provider's public endpoint.
    #[serde(default)]
    base_url: Option<String>,
    auto_triage: bool,
    min_severity: Severity,
    include_evidence: bool,
    max_per_hour: u32,
    #[serde(with = "crate::duration::as_str")]
    timeout: Duration,
}

impl From<&AiConfig> for AiSection {
    fn from(ai: &AiConfig) -> Self {
        Self {
            enabled: ai.enabled,
            provider: ai.provider,
            model: ai.model.clone(),
            effort: ai.effort,
            base_url: ai.base_url.clone(),
            auto_triage: ai.auto_triage,
            min_severity: ai.min_severity,
            include_evidence: ai.include_evidence,
            max_per_hour: ai.max_per_hour,
            timeout: ai.timeout,
        }
    }
}

#[derive(Debug, Serialize)]
pub(super) struct SettingsView {
    clm: ClmSection,
    engine: EngineSection,
    storage: StorageSection,
    stdout: StdoutSection,
    webhook: WebhookSection,
    ai: AiSection,
    /// Providers whose key is stored in the data directory.
    ai_keys: BTreeMap<&'static str, bool>,
    /// A key provided by the environment overrides the stored ones.
    ai_key_from_env: bool,
    api_key_source: ApiKeySource,
    webhook_url_set: bool,
    /// Sinks configured by hand (e.g. webhooks reading `url_env`), kept as they are.
    other_sinks: usize,
    config_exists: bool,
    config_error: Option<String>,
    data_dir: String,
}

/// New settings. `api_key` and `webhook_url` are optional: when absent, the stored
/// secret is kept. Deliberately not `Debug`: it may hold secrets.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct SettingsInput {
    clm: ClmSection,
    engine: EngineSection,
    storage: StorageSection,
    stdout: StdoutSection,
    webhook: WebhookSection,
    #[serde(default)]
    api_key: Option<String>,
    #[serde(default)]
    webhook_url: Option<String>,
    /// Absent: the AI settings are left as they are.
    #[serde(default)]
    ai: Option<AiSection>,
    /// Key for the provider named in `ai`.
    #[serde(default)]
    ai_api_key: Option<String>,
}

fn secrets_dir(shared: &Shared) -> PathBuf {
    shared.data_dir.join("secrets")
}
fn api_key_path(shared: &Shared) -> PathBuf {
    secrets_dir(shared).join("clm_api_key")
}
fn webhook_url_path(shared: &Shared) -> PathBuf {
    secrets_dir(shared).join("webhook_url")
}
/// One key file per provider, so that switching provider keeps the other keys.
fn ai_key_path(shared: &Shared, provider: AiProvider) -> PathBuf {
    secrets_dir(shared).join(format!("ai_{}_key", provider.as_str()))
}
fn ai_key_from_env() -> bool {
    std::env::var_os(AI_KEY_FILE_ENV).is_some() || std::env::var_os(AI_KEY_ENV).is_some()
}

fn is_managed_webhook(sink: &SinkConfig, managed: &std::path::Path) -> bool {
    matches!(sink, SinkConfig::Webhook { url_file: Some(f), .. } if f == managed)
}

pub(super) async fn get_settings(State(state): State<AppState>) -> Json<SettingsView> {
    let shared = &state.shared;
    let (cfg, config_error) = shared.config_or_template();
    let managed = webhook_url_path(shared);
    let stdout = cfg.sinks.iter().find_map(|s| match s {
        SinkConfig::Stdout { min_severity } => Some(*min_severity),
        SinkConfig::Webhook { .. } => None,
    });
    let webhook = cfg.sinks.iter().find_map(|s| match s {
        SinkConfig::Webhook {
            min_severity,
            timeout,
            ..
        } if is_managed_webhook(s, &managed) => Some((*min_severity, *timeout)),
        _ => None,
    });
    let other_sinks = cfg
        .sinks
        .iter()
        .filter(|s| matches!(s, SinkConfig::Webhook { .. }) && !is_managed_webhook(s, &managed))
        .count();
    Json(SettingsView {
        api_key_source: cfg.clm.api_key_source(),
        clm: ClmSection {
            base_url: cfg.clm.base_url,
            org: cfg.clm.org,
            timeout: cfg.clm.timeout,
            max_concurrency: cfg.clm.max_concurrency,
            max_retries: cfg.clm.max_retries,
        },
        engine: EngineSection {
            tick: cfg.engine.tick,
            ingestion_delay: cfg.engine.ingestion_delay,
            max_catchup: cfg.engine.max_catchup,
            evidence_samples: cfg.engine.evidence_samples,
            evidence_max_chars: cfg.engine.evidence_max_chars,
        },
        storage: StorageSection {
            retention: cfg.storage.retention,
        },
        stdout: StdoutSection {
            enabled: stdout.is_some(),
            min_severity: stdout.unwrap_or_default(),
        },
        webhook: WebhookSection {
            enabled: webhook.is_some(),
            min_severity: webhook.map_or(Severity::Medium, |w| w.0),
            timeout: webhook.map_or(Duration::from_secs(10), |w| w.1),
        },
        webhook_url_set: managed.is_file(),
        ai: AiSection::from(
            cfg.ai
                .as_ref()
                .unwrap_or(&AiConfig::template(AiProvider::Anthropic)),
        ),
        ai_keys: AiProvider::ALL
            .iter()
            .map(|p| (p.as_str(), ai_key_path(shared, *p).is_file()))
            .collect(),
        ai_key_from_env: ai_key_from_env(),
        other_sinks,
        config_exists: shared.config_path.exists(),
        config_error,
        data_dir: shared.data_dir.display().to_string(),
    })
}

/// Validates a secret typed in the interface. Returns it trimmed.
fn clean_secret(raw: &str, what: &str) -> Result<String, ApiError> {
    let value = raw.trim();
    if value.is_empty() || value.len() > MAX_SECRET_LEN {
        return Err(ApiError::invalid(format!(
            "{what} must be 1 to {MAX_SECRET_LEN} characters"
        )));
    }
    if !value.bytes().all(|b| b.is_ascii_graphic()) {
        return Err(ApiError::invalid(format!(
            "{what} must only contain printable ASCII characters"
        )));
    }
    Ok(value.to_owned())
}

fn check_https(url: &str, allow_http: bool, what: &str) -> Result<(), ApiError> {
    let parsed =
        Url::parse(url).map_err(|_| ApiError::invalid(format!("{what} is not a valid URL")))?;
    let ok = parsed.scheme() == "https" || (allow_http && parsed.scheme() == "http");
    if !ok || parsed.host_str().is_none() {
        return Err(ApiError::invalid(format!("{what} must be an https:// URL")));
    }
    Ok(())
}

pub(super) async fn put_settings(
    State(state): State<AppState>,
    Json(input): Json<SettingsInput>,
) -> ApiResult<StatusView> {
    let shared = &state.shared;
    {
        let _guard = shared.edit_lock.lock().await;
        let (mut cfg, _) = shared.config_or_template();

        let base_url = input.clm.base_url.trim().trim_end_matches('/').to_owned();
        check_https(&base_url, cfg.clm.allow_insecure_http, "the CLM API URL")?;
        cfg.clm.base_url = base_url;
        input.clm.org.trim().clone_into(&mut cfg.clm.org);
        cfg.clm.timeout = input.clm.timeout;
        cfg.clm.max_concurrency = input.clm.max_concurrency;
        cfg.clm.max_retries = input.clm.max_retries;
        cfg.engine.tick = input.engine.tick;
        cfg.engine.ingestion_delay = input.engine.ingestion_delay;
        cfg.engine.max_catchup = input.engine.max_catchup;
        cfg.engine.evidence_samples = input.engine.evidence_samples;
        cfg.engine.evidence_max_chars = input.engine.evidence_max_chars;
        cfg.storage.retention = input.storage.retention;

        let api_key = input
            .api_key
            .as_deref()
            .filter(|k| !k.trim().is_empty())
            .map(|k| clean_secret(k, "the API key"))
            .transpose()?;
        if api_key.is_some() {
            cfg.clm.api_key_file = Some(api_key_path(shared));
        } else if cfg.clm.api_key_source() == ApiKeySource::None {
            return Err(ApiError::invalid("an API key is required"));
        }

        let webhook_url = input
            .webhook_url
            .as_deref()
            .filter(|u| !u.trim().is_empty())
            .map(|u| clean_secret(u, "the webhook URL"))
            .transpose()?;
        if let Some(url) = &webhook_url {
            check_https(url, false, "the webhook URL")?;
        }
        let managed = webhook_url_path(shared);
        apply_delivery(
            &mut cfg,
            &input.stdout,
            &input.webhook,
            webhook_url.is_some(),
            &managed,
        )?;

        let provider_key = input
            .ai_api_key
            .as_deref()
            .filter(|k| !k.trim().is_empty())
            .map(|k| clean_secret(k, "the AI API key"))
            .transpose()?;
        let ai_key_target = match input.ai {
            Some(section) => Some(apply_ai_section(
                shared,
                &mut cfg,
                &section,
                provider_key.is_some(),
            )?),
            None if provider_key.is_some() => {
                return Err(ApiError::invalid("an AI API key needs the AI settings"));
            }
            None => None,
        };

        cfg.validate()
            .map_err(|e| ApiError::invalid(e.to_string()))?;
        let text = cfg
            .to_toml()
            .map_err(|e| ApiError::internal("cannot serialise the configuration", &e))?;

        // Everything is valid: write the secrets first, then the configuration.
        let io = |e: std::io::Error| ApiError::internal("cannot save the settings", &e);
        if api_key.is_some() || webhook_url.is_some() || provider_key.is_some() {
            create_private_dir(&secrets_dir(shared)).map_err(io)?;
        }
        if let (Some(key), Some(path)) = (&provider_key, &ai_key_target) {
            write_atomic(path, key.as_bytes(), SECRET_MODE).map_err(io)?;
        }
        if let Some(key) = &api_key {
            write_atomic(&api_key_path(shared), key.as_bytes(), SECRET_MODE).map_err(io)?;
        }
        if let Some(url) = &webhook_url {
            write_atomic(&managed, url.as_bytes(), SECRET_MODE).map_err(io)?;
        }
        write_atomic(&shared.config_path, text.as_bytes(), CONFIG_MODE).map_err(io)?;
        tracing::info!(org = %cfg.clm.org, "settings saved from the administration interface");
    }
    shared.reload_and_wait().await;
    Ok(Json(status_view(shared).await))
}

/// Rebuilds the sinks managed by the interface; hand-written webhooks are kept.
fn apply_delivery(
    cfg: &mut crate::config::Config,
    stdout: &StdoutSection,
    webhook: &WebhookSection,
    new_url: bool,
    managed: &std::path::Path,
) -> Result<(), ApiError> {
    let mut sinks: Vec<SinkConfig> = Vec::new();
    if stdout.enabled {
        sinks.push(SinkConfig::Stdout {
            min_severity: stdout.min_severity,
        });
    }
    if webhook.enabled {
        if !new_url && !managed.is_file() {
            return Err(ApiError::invalid("the webhook needs a URL"));
        }
        sinks.push(SinkConfig::Webhook {
            url_env: None,
            url_file: Some(managed.to_path_buf()),
            min_severity: webhook.min_severity,
            timeout: webhook.timeout,
            allow_insecure_http: false,
        });
    }
    sinks.extend(
        cfg.sinks
            .drain(..)
            .filter(|s| matches!(s, SinkConfig::Webhook { .. }) && !is_managed_webhook(s, managed)),
    );
    cfg.sinks = sinks;
    Ok(())
}

/// Applies the AI settings to `cfg`. Returns the key file of the chosen provider, where
/// a new key is to be written.
fn apply_ai_section(
    shared: &Shared,
    cfg: &mut crate::config::Config,
    section: &AiSection,
    new_key: bool,
) -> Result<PathBuf, ApiError> {
    let previous = cfg.ai.take();
    let scheduled_reviews = previous
        .as_ref()
        .map(|p| p.scheduled_reviews.clone())
        .unwrap_or_default();
    let mut ai = previous
        .filter(|p| p.provider == section.provider)
        .unwrap_or_else(|| AiConfig::template(section.provider));
    // Scheduled reviews do not depend on the provider: keep them across a switch.
    ai.scheduled_reviews = scheduled_reviews;
    let base_url = section
        .base_url
        .as_deref()
        .map(|u| u.trim().trim_end_matches('/'))
        .filter(|u| !u.is_empty())
        .map(str::to_owned);
    if let Some(url) = &base_url {
        check_https(url, ai.allow_insecure_http, "the AI endpoint")?;
    }
    let key_path = ai_key_path(shared, section.provider);
    if section.enabled && !new_key && !key_path.is_file() && !ai_key_from_env() {
        return Err(ApiError::invalid(format!(
            "an API key is required for {}",
            section.provider.as_str()
        )));
    }
    ai.enabled = section.enabled;
    section.model.trim().clone_into(&mut ai.model);
    ai.effort = section.effort;
    ai.base_url = base_url;
    ai.auto_triage = section.auto_triage;
    ai.min_severity = section.min_severity;
    ai.include_evidence = section.include_evidence;
    ai.max_per_hour = section.max_per_hour;
    ai.timeout = section.timeout;
    if new_key || key_path.is_file() {
        ai.api_key_file = Some(key_path.clone());
    }
    cfg.ai = Some(ai);
    Ok(key_path)
}

// ------------------------------------------------------------------- connection test

/// Deliberately not `Debug`: it may hold the API key.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct ConnectionTest {
    base_url: String,
    org: String,
    #[serde(default)]
    api_key: Option<String>,
}

#[derive(Debug, Serialize)]
pub(super) struct ConnectionResult {
    ok: bool,
    message: String,
    num_hits: Option<u64>,
    latency_ms: u64,
}

pub(super) async fn test_connection(
    State(state): State<AppState>,
    Json(input): Json<ConnectionTest>,
) -> ApiResult<ConnectionResult> {
    let (cfg, _) = state.shared.config_or_template();
    let mut clm = cfg.clm;
    clm.base_url = input.base_url.trim().trim_end_matches('/').to_owned();
    clm.org = input.org.trim().to_owned();
    clm.max_retries = 0;
    check_https(&clm.base_url, clm.allow_insecure_http, "the CLM API URL")?;
    let key = match input.api_key.as_deref().filter(|k| !k.trim().is_empty()) {
        Some(raw) => SecretString::from(clean_secret(raw, "the API key")?),
        None => clm
            .resolve_api_key()
            .map_err(|_| ApiError::invalid("enter an API key to test the connection"))?,
    };
    let client = ClmClient::new(&clm, &key, Arc::new(Metrics::default()))
        .map_err(|e| ApiError::invalid(e.to_string()))?;
    let end = now_secs();
    let started = Instant::now();
    let result = client
        .search(&SearchRequest {
            query: "*",
            start: end - 3600,
            end,
            max_hits: 0,
            start_offset: 0,
            aggregation: None,
        })
        .await;
    let latency_ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);
    Ok(Json(match result {
        Ok(resp) => ConnectionResult {
            ok: true,
            message: format!("Connected: {} logs in the last hour", resp.num_hits),
            num_hits: Some(resp.num_hits),
            latency_ms,
        },
        Err(e) => ConnectionResult {
            ok: false,
            message: e.to_string(),
            num_hits: None,
            latency_ms,
        },
    }))
}

// ----------------------------------------------------------------------------- rules

#[derive(Debug, Serialize)]
pub(super) struct RuleView {
    #[serde(flatten)]
    entry: RuleEntry,
    activity: Option<RuleActivity>,
}

#[derive(Debug, Serialize)]
pub(super) struct RulesView {
    dir: String,
    rules: Vec<RuleView>,
    error: Option<String>,
}

fn rulebook(shared: &Shared) -> Rulebook {
    Rulebook::new(&shared.config_or_template().0.engine.rules_dir)
}

pub(super) async fn list_rules(State(state): State<AppState>) -> ApiResult<RulesView> {
    let shared = &state.shared;
    let (cfg, _) = shared.config_or_template();
    let book = Rulebook::new(&cfg.engine.rules_dir);
    let mut activity = match shared.live().await {
        Some(live) => live.store.rule_activity().await.unwrap_or_else(|error| {
            tracing::warn!(%error, "cannot read rule activity");
            std::collections::HashMap::new()
        }),
        None => std::collections::HashMap::new(),
    };
    let (rules, error) = match book.list() {
        Ok(entries) => (
            entries
                .into_iter()
                .map(|entry| RuleView {
                    activity: activity.remove(&entry.rule.id),
                    entry,
                })
                .collect(),
            None,
        ),
        Err(e) => (Vec::new(), Some(e.to_string())),
    };
    Ok(Json(RulesView {
        dir: cfg.engine.rules_dir.display().to_string(),
        rules,
        error,
    }))
}

#[derive(Debug, Serialize)]
pub(super) struct RuleChange {
    entry: Option<RuleEntry>,
    status: StatusView,
}

async fn apply_rule_change(
    shared: &Shared,
    change: impl FnOnce(&Rulebook) -> Result<Option<RuleEntry>, RulebookError>,
) -> ApiResult<RuleChange> {
    let entry = {
        let _guard = shared.edit_lock.lock().await;
        change(&rulebook(shared))?
    };
    shared.reload_and_wait().await;
    Ok(Json(RuleChange {
        entry,
        status: status_view(shared).await,
    }))
}

pub(super) async fn create_rule(
    State(state): State<AppState>,
    Json(rule): Json<Rule>,
) -> ApiResult<RuleChange> {
    tracing::info!(rule = %rule.id, "rule created from the administration interface");
    apply_rule_change(&state.shared, |book| book.upsert(None, rule).map(Some)).await
}

pub(super) async fn update_rule(
    State(state): State<AppState>,
    Path(id): Path<String>,
    Json(rule): Json<Rule>,
) -> ApiResult<RuleChange> {
    tracing::info!(rule = %id, "rule updated from the administration interface");
    apply_rule_change(&state.shared, |book| book.upsert(Some(&id), rule).map(Some)).await
}

pub(super) async fn delete_rule(
    State(state): State<AppState>,
    Path(id): Path<String>,
) -> ApiResult<RuleChange> {
    tracing::info!(rule = %id, "rule deleted from the administration interface");
    apply_rule_change(&state.shared, |book| book.delete(&id).map(|()| None)).await
}

#[derive(Debug, Serialize)]
pub(super) struct PreviewSeries {
    label: String,
    total: f64,
    points: Vec<(i64, f64)>,
}

#[derive(Debug, Serialize)]
pub(super) struct Preview {
    num_hits: u64,
    start: i64,
    end: i64,
    bucket: i64,
    series: Vec<PreviewSeries>,
    latency_ms: u64,
}

async fn require_live(shared: &Shared) -> Result<Arc<Live>, ApiError> {
    shared.live().await.ok_or_else(ApiError::not_ready)
}

/// Runs a rule's query over the last 24 hours, as a time series (per group when the
/// rule has `group_by`), to check it matches what is expected before saving it.
pub(super) async fn preview_rule(
    State(state): State<AppState>,
    Json(rule): Json<Rule>,
) -> ApiResult<Preview> {
    rule.validate().map_err(ApiError::invalid)?;
    let live = require_live(&state.shared).await?;
    let end = align_down(
        now_secs() - secs(live.config.engine.ingestion_delay),
        PREVIEW_BUCKET_SECS,
    );
    let start = end - PREVIEW_SPAN_SECS;
    let aggregation_type = rule
        .group_by
        .clone()
        .map_or(AggregationType::Count, |field| AggregationType::Custom {
            field,
        });
    let started = Instant::now();
    let resp = live
        .client
        .search(&SearchRequest {
            query: &rule.query,
            start,
            end,
            max_hits: 0,
            start_offset: 0,
            aggregation: Some(Aggregation::new(
                aggregation_type,
                start,
                end,
                PREVIEW_BUCKET_SECS,
            )),
        })
        .await
        .map_err(|e| ApiError::new(StatusCode::BAD_GATEWAY, e.to_string()))?;
    let field = rule.group_by.as_deref().unwrap_or("");
    let mut series: Vec<PreviewSeries> = resp
        .curves
        .iter()
        .map(|curve| {
            let points: Vec<(i64, f64)> = curve.points().collect();
            PreviewSeries {
                label: if field.is_empty() {
                    "all".to_owned()
                } else {
                    curve.group_label(field)
                },
                total: points.iter().map(|(_, v)| v).sum(),
                points,
            }
        })
        .collect();
    series.sort_by(|a, b| b.total.total_cmp(&a.total));
    series.truncate(PREVIEW_MAX_SERIES);
    Ok(Json(Preview {
        num_hits: resp.num_hits,
        start,
        end,
        bucket: PREVIEW_BUCKET_SECS,
        series,
        latency_ms: u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX),
    }))
}

// ---------------------------------------------------------------------------- fields

#[derive(Debug, Deserialize)]
pub(super) struct FieldsQuery {
    filter: Option<String>,
}

pub(super) async fn fields(
    State(state): State<AppState>,
    Query(query): Query<FieldsQuery>,
) -> ApiResult<Value> {
    let filter = query.filter.filter(|f| !f.is_empty());
    if let Some(f) = &filter {
        let ok = f.len() <= 512
            && f.bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"._-*,@".contains(&b));
        if !ok {
            return Err(ApiError::invalid("invalid field filter"));
        }
    }
    let live = require_live(&state.shared).await?;
    let fields = live
        .client
        .field_capabilities(filter.as_deref())
        .await
        .map_err(|e| ApiError::new(StatusCode::BAD_GATEWAY, e.to_string()))?;
    Ok(Json(fields))
}

// -------------------------------------------------------------------------- findings

#[derive(Debug, Deserialize)]
pub(super) struct FindingsQuery {
    days: Option<u32>,
    limit: Option<u32>,
}

#[derive(Debug, Serialize)]
pub(super) struct FindingsView {
    findings: Vec<Value>,
    histogram: Vec<DayCount>,
    since: i64,
}

pub(super) async fn findings(
    State(state): State<AppState>,
    Query(query): Query<FindingsQuery>,
) -> ApiResult<FindingsView> {
    let days = i64::from(query.days.unwrap_or(14).clamp(1, 365));
    let limit = query.limit.unwrap_or(200).clamp(1, 1000);
    let since = align_down(now_secs(), 86_400) - (days - 1) * 86_400;
    let Some(live) = state.shared.live().await else {
        return Ok(Json(FindingsView {
            findings: Vec::new(),
            histogram: Vec::new(),
            since,
        }));
    };
    let store_err = |e: crate::store::StoreError| ApiError::internal("cannot read findings", &e);
    Ok(Json(FindingsView {
        findings: live
            .store
            .recent_findings(limit, since)
            .await
            .map_err(store_err)?,
        histogram: live
            .store
            .finding_histogram(since)
            .await
            .map_err(store_err)?,
        since,
    }))
}

// -------------------------------------------------------------------------------- AI

/// Deliberately not `Debug`: it may hold the API key.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct ModelsRequest {
    provider: AiProvider,
    #[serde(default)]
    base_url: Option<String>,
    #[serde(default)]
    api_key: Option<String>,
}

#[derive(Debug, Serialize)]
pub(super) struct ModelsView {
    ok: bool,
    message: String,
    models: Vec<ModelInfo>,
    latency_ms: u64,
}

/// Lists the provider's models with the given key (or the stored one): both a
/// connection test and the source of the model picker.
pub(super) async fn ai_models(
    State(state): State<AppState>,
    Json(input): Json<ModelsRequest>,
) -> ApiResult<ModelsView> {
    let shared = &state.shared;
    let mut cfg = AiConfig::template(input.provider);
    cfg.timeout = Duration::from_secs(20);
    cfg.base_url = input
        .base_url
        .as_deref()
        .map(|u| u.trim().trim_end_matches('/'))
        .filter(|u| !u.is_empty())
        .map(str::to_owned);
    if let Some(url) = &cfg.base_url {
        check_https(url, false, "the AI endpoint")?;
    }
    let key = if let Some(raw) = input.api_key.as_deref().filter(|k| !k.trim().is_empty()) {
        SecretString::from(clean_secret(raw, "the AI API key")?)
    } else {
        let path = ai_key_path(shared, input.provider);
        cfg.api_key_file = path.is_file().then_some(path);
        cfg.resolve_api_key()
            .map_err(|_| ApiError::invalid("enter an API key to list the models"))?
    };
    let client = AiClient::new(&cfg, &key).map_err(|e| ApiError::invalid(e.to_string()))?;
    let started = Instant::now();
    let started_at = now_secs();
    let result = client.list_models().await;
    let latency_ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);
    if let Some(live) = shared.live().await {
        let mut entry = journal_entry(
            &client,
            CallPurpose::ModelList,
            CallTrigger::Manual,
            (started_at, started),
            0,
            result.as_ref().map(|_| crate::ai::Usage::default()),
        );
        // Listing involves no model and no reasoning.
        entry.model.clear();
        entry.effort.clear();
        record(&live.store, entry).await;
    }
    Ok(Json(match result {
        Ok(models) => ModelsView {
            ok: true,
            message: format!("Connected: {} models available", models.len()),
            models,
            latency_ms,
        },
        Err(e) => ModelsView {
            ok: false,
            message: e.to_string(),
            models: Vec::new(),
            latency_ms,
        },
    }))
}

#[derive(Debug, Serialize)]
pub(super) struct TriageView {
    triage: crate::ai::Triage,
}

/// The analyst, or why there is none.
fn require_analyst(live: &Live) -> Result<Arc<Analyst>, ApiError> {
    live.analyst.clone().ok_or_else(|| {
        ApiError::new(
            StatusCode::CONFLICT,
            match &live.ai {
                AiStatus::Error { message } => format!("AI is unavailable: {message}"),
                _ => "AI is not enabled (see Settings)".to_owned(),
            },
        )
    })
}

/// Maps an AI failure to an HTTP error.
fn ai_error(context: &str, e: &AiError) -> ApiError {
    match e {
        AiError::Budget(_) => ApiError::new(StatusCode::TOO_MANY_REQUESTS, e.to_string()),
        AiError::Config(_) => ApiError::new(StatusCode::CONFLICT, e.to_string()),
        AiError::Store(_) => ApiError::internal(context, e),
        _ => {
            tracing::warn!(error = %e, "{context}");
            ApiError::new(StatusCode::BAD_GATEWAY, e.to_string())
        }
    }
}

/// Triages one finding now, with the configured provider.
pub(super) async fn triage_finding(
    State(state): State<AppState>,
    Path(fingerprint): Path<String>,
) -> ApiResult<TriageView> {
    if fingerprint.is_empty()
        || fingerprint.len() > 128
        || !fingerprint.bytes().all(|b| b.is_ascii_alphanumeric())
    {
        return Err(ApiError::invalid("invalid finding id"));
    }
    let live = state.shared.live().await.ok_or_else(ApiError::not_ready)?;
    let analyst = require_analyst(&live)?;
    let finding = live
        .store
        .finding(&fingerprint)
        .await
        .map_err(|e| ApiError::internal("cannot read the finding", &e))?
        .ok_or_else(|| ApiError::new(StatusCode::NOT_FOUND, "no such finding"))?;
    analyst
        .triage(&finding, CallTrigger::Manual)
        .await
        .map(|triage| Json(TriageView { triage }))
        .map_err(|e| ai_error("on-demand AI triage failed", &e))
}

/// Shortest and longest window a log review may cover.
const MIN_REVIEW_WINDOW_SECS: i64 = 300;
const MAX_REVIEW_WINDOW_SECS: i64 = 7 * 86_400;
const DEFAULT_REVIEW_DOCS: u32 = 500;

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct ReviewInput {
    query: String,
    /// How far back to read, like `1h` (5 minutes to 7 days).
    window: String,
    #[serde(default)]
    max_docs: Option<u32>,
}

#[derive(Debug, Serialize)]
pub(super) struct ReviewView {
    review: LogReview,
}

/// Reviews recent logs with the configured provider.
pub(super) async fn create_review(
    State(state): State<AppState>,
    Json(input): Json<ReviewInput>,
) -> ApiResult<ReviewView> {
    let query = input.query.trim().to_owned();
    check_review_query(&query).map_err(ApiError::invalid)?;
    let window = crate::duration::parse(input.window.trim())
        .map(secs)
        .map_err(|e| ApiError::invalid(format!("invalid window: {e}")))?;
    if !(MIN_REVIEW_WINDOW_SECS..=MAX_REVIEW_WINDOW_SECS).contains(&window) {
        return Err(ApiError::invalid(
            "the window must be between 5 minutes and 7 days",
        ));
    }
    let max_docs = input.max_docs.unwrap_or(DEFAULT_REVIEW_DOCS);
    if max_docs == 0 || max_docs as usize > MAX_REVIEW_DOCS {
        return Err(ApiError::invalid(format!(
            "max_docs must be between 1 and {MAX_REVIEW_DOCS}"
        )));
    }
    let live = require_live(&state.shared).await?;
    let analyst = require_analyst(&live)?;
    let end = now_secs() - secs(live.config.engine.ingestion_delay);
    let request = ReviewRequest {
        query,
        window_start: end - window,
        window_end: end,
        max_docs: max_docs as usize,
        trigger: CallTrigger::Manual,
        schedule: None,
    };
    analyst
        .review_logs(&live.client, &request)
        .await
        .map(|review| Json(ReviewView { review }))
        .map_err(|e| ai_error("AI log review failed", &e))
}

#[derive(Debug, Deserialize)]
pub(super) struct ListQuery {
    days: Option<u32>,
    limit: Option<u32>,
}

#[derive(Debug, Serialize)]
pub(super) struct ReviewsView {
    reviews: Vec<Value>,
}

/// Latest log reviews.
pub(super) async fn list_reviews(
    State(state): State<AppState>,
    Query(query): Query<ListQuery>,
) -> ApiResult<ReviewsView> {
    let Some(live) = state.shared.live().await else {
        return Ok(Json(ReviewsView {
            reviews: Vec::new(),
        }));
    };
    let reviews = live
        .store
        .log_reviews(query.limit.unwrap_or(20).clamp(1, 200))
        .await
        .map_err(|e| ApiError::internal("cannot read the log reviews", &e))?;
    Ok(Json(ReviewsView { reviews }))
}

#[derive(Debug, Serialize)]
pub(super) struct ScheduleView {
    #[serde(flatten)]
    schedule: ScheduledReview,
    /// Last attempt, if any.
    last: Option<ScheduleRun>,
    /// Earliest time of the next run (Unix seconds); absent when due now.
    next_run: Option<i64>,
}

#[derive(Debug, Serialize)]
pub(super) struct SchedulesView {
    schedules: Vec<ScheduleView>,
    /// AI is ready, so the schedules actually run.
    running: bool,
}

/// The scheduled log reviews and their last runs.
pub(super) async fn list_schedules(State(state): State<AppState>) -> ApiResult<SchedulesView> {
    Ok(Json(schedules_view(&state.shared).await?))
}

async fn schedules_view(shared: &Shared) -> Result<SchedulesView, ApiError> {
    let (cfg, _) = shared.config_or_template();
    let schedules = cfg.ai.map(|ai| ai.scheduled_reviews).unwrap_or_default();
    let delay = secs(cfg.engine.ingestion_delay);
    let live = shared.live().await;
    let runs = match &live {
        Some(live) => live
            .store
            .schedule_runs()
            .await
            .map_err(|e| ApiError::internal("cannot read the scheduled reviews", &e))?,
        None => Vec::new(),
    };
    Ok(SchedulesView {
        running: live.is_some_and(|l| l.analyst.is_some()),
        schedules: schedules
            .into_iter()
            .map(|schedule| {
                let last = runs.iter().find(|r| r.name == schedule.name).cloned();
                let next_run = next_schedule_run(&schedule, last.as_ref(), delay);
                ScheduleView {
                    schedule,
                    last,
                    next_run,
                }
            })
            .collect(),
    })
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct ScheduleInput {
    name: String,
    query: String,
    /// Period, like `6h` (1 hour to 7 days).
    every: String,
    #[serde(default)]
    max_docs: Option<usize>,
}

/// Adds a scheduled log review to the configuration.
pub(super) async fn create_schedule(
    State(state): State<AppState>,
    Json(input): Json<ScheduleInput>,
) -> ApiResult<SchedulesView> {
    let every = crate::duration::parse(input.every.trim())
        .map_err(|e| ApiError::invalid(format!("invalid period: {e}")))?;
    let schedule = ScheduledReview {
        name: input.name.trim().to_owned(),
        query: input.query.trim().to_owned(),
        every,
        max_docs: input.max_docs.unwrap_or(DEFAULT_REVIEW_DOCS as usize),
    };
    let shared = &state.shared;
    edit_config(shared, |cfg| {
        let ai = cfg
            .ai
            .as_mut()
            .ok_or_else(|| ApiError::invalid("set up AI in Settings first"))?;
        if ai.scheduled_reviews.iter().any(|s| s.name == schedule.name) {
            return Err(ApiError::new(
                StatusCode::CONFLICT,
                format!(
                    "a scheduled review named {:?} already exists",
                    schedule.name
                ),
            ));
        }
        ai.scheduled_reviews.push(schedule.clone());
        Ok(())
    })
    .await?;
    tracing::info!(schedule = %schedule.name, "scheduled log review added from the administration interface");
    shared.reload_and_wait().await;
    Ok(Json(schedules_view(shared).await?))
}

/// Removes a scheduled log review from the configuration, and forgets its runs.
pub(super) async fn delete_schedule(
    State(state): State<AppState>,
    Path(name): Path<String>,
) -> ApiResult<SchedulesView> {
    let shared = &state.shared;
    edit_config(shared, |cfg| {
        let ai = cfg.ai.as_mut().ok_or_else(|| {
            ApiError::new(StatusCode::NOT_FOUND, "no scheduled review by that name")
        })?;
        let before = ai.scheduled_reviews.len();
        ai.scheduled_reviews.retain(|s| s.name != name);
        if ai.scheduled_reviews.len() == before {
            return Err(ApiError::new(
                StatusCode::NOT_FOUND,
                "no scheduled review by that name",
            ));
        }
        Ok(())
    })
    .await?;
    if let Some(live) = shared.live().await
        && let Err(error) = live.store.forget_schedule(&name).await
    {
        tracing::warn!(%error, "cannot forget the runs of a deleted scheduled review");
    }
    tracing::info!(schedule = %name, "scheduled log review deleted from the administration interface");
    shared.reload_and_wait().await;
    Ok(Json(schedules_view(shared).await?))
}

/// Applies `change` to the configuration on disk, validates and writes it. Does not
/// reload the engine.
async fn edit_config(
    shared: &Shared,
    change: impl FnOnce(&mut Config) -> Result<(), ApiError>,
) -> Result<(), ApiError> {
    let _guard = shared.edit_lock.lock().await;
    if !shared.config_path.exists() {
        return Err(ApiError::invalid("save the settings first"));
    }
    let (mut cfg, error) = shared.config_or_template();
    if let Some(error) = error {
        return Err(ApiError::new(
            StatusCode::CONFLICT,
            format!("the configuration file is not valid, fix it first: {error}"),
        ));
    }
    change(&mut cfg)?;
    cfg.validate()
        .map_err(|e| ApiError::invalid(e.to_string()))?;
    let text = cfg
        .to_toml()
        .map_err(|e| ApiError::internal("cannot serialise the configuration", &e))?;
    write_atomic(&shared.config_path, text.as_bytes(), CONFIG_MODE)
        .map_err(|e| ApiError::internal("cannot save the configuration", &e))
}

#[derive(Debug, Serialize)]
pub(super) struct CallsView {
    calls: Vec<AiCallRecord>,
    totals: AiCallTotals,
    last_hour: AiCallTotals,
    /// `ai.max_per_hour`, when AI is configured.
    max_per_hour: Option<u32>,
    since: i64,
}

/// Journal of the AI calls.
pub(super) async fn list_calls(
    State(state): State<AppState>,
    Query(query): Query<ListQuery>,
) -> ApiResult<CallsView> {
    let days = i64::from(query.days.unwrap_or(30).clamp(1, 365));
    let limit = query.limit.unwrap_or(500).clamp(1, 2000);
    let now = now_secs();
    let since = align_down(now, 86_400) - (days - 1) * 86_400;
    let Some(live) = state.shared.live().await else {
        return Ok(Json(CallsView {
            calls: Vec::new(),
            totals: AiCallTotals::default(),
            last_hour: AiCallTotals::default(),
            max_per_hour: None,
            since,
        }));
    };
    let err = |e: crate::store::StoreError| ApiError::internal("cannot read the AI journal", &e);
    Ok(Json(CallsView {
        calls: live.store.ai_calls(limit, since).await.map_err(err)?,
        totals: live.store.ai_call_totals(since).await.map_err(err)?,
        last_hour: live.store.ai_call_totals(now - 3600).await.map_err(err)?,
        max_per_hour: live.config.ai.as_ref().map(|ai| ai.max_per_hour),
        since,
    }))
}
