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
use crate::clm::ClmClient;
use crate::clm::model::{Aggregation, AggregationType, SearchRequest};
use crate::config::{ApiKeySource, SinkConfig};
use crate::finding::Severity;
use crate::fsutil::{CONFIG_MODE, SECRET_MODE, create_private_dir, write_atomic};
use crate::metrics::Metrics;
use crate::rulebook::{RuleEntry, Rulebook, RulebookError};
use crate::rules::Rule;
use crate::runtime::{EngineStatus, Live, Shared};
use crate::store::{DayCount, RuleActivity};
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
}

async fn status_view(shared: &Shared) -> StatusView {
    let org = shared.live().await.map(|l| l.config.clm.org.clone());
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

#[derive(Debug, Serialize)]
pub(super) struct SettingsView {
    clm: ClmSection,
    engine: EngineSection,
    storage: StorageSection,
    stdout: StdoutSection,
    webhook: WebhookSection,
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
        let mut sinks: Vec<SinkConfig> = Vec::new();
        if input.stdout.enabled {
            sinks.push(SinkConfig::Stdout {
                min_severity: input.stdout.min_severity,
            });
        }
        if input.webhook.enabled {
            if webhook_url.is_none() && !managed.is_file() {
                return Err(ApiError::invalid("the webhook needs a URL"));
            }
            sinks.push(SinkConfig::Webhook {
                url_env: None,
                url_file: Some(managed.clone()),
                min_severity: input.webhook.min_severity,
                timeout: input.webhook.timeout,
                allow_insecure_http: false,
            });
        }
        sinks.extend(cfg.sinks.drain(..).filter(|s| {
            matches!(s, SinkConfig::Webhook { .. }) && !is_managed_webhook(s, &managed)
        }));
        cfg.sinks = sinks;
        cfg.validate()
            .map_err(|e| ApiError::invalid(e.to_string()))?;
        let text = cfg
            .to_toml()
            .map_err(|e| ApiError::internal("cannot serialise the configuration", &e))?;

        // Everything is valid: write the secrets first, then the configuration.
        let io = |e: std::io::Error| ApiError::internal("cannot save the settings", &e);
        if api_key.is_some() || webhook_url.is_some() {
            create_private_dir(&secrets_dir(shared)).map_err(io)?;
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
