//! Supervision of the engine: builds it from the files on disk, runs it, and rebuilds it
//! when the administration interface changes the configuration or the rules.
//!
//! The process keeps serving the interface whatever the engine's state: before the
//! first configuration (`unconfigured`), with a broken configuration (`error`), or
//! while it runs.

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicI64, Ordering};
use std::time::Duration;

use serde::Serialize;
use tokio::sync::{Mutex, Notify, RwLock, mpsc, watch};

use crate::ai::{AiStatus, Analyst};
use crate::clm::ClmClient;
use crate::config::{Config, ScheduledReview};
use crate::engine::Engine;
use crate::metrics::Metrics;
use crate::rulebook::Rulebook;
use crate::rules;
use crate::sink::SinkSet;
use crate::store::Store;
use crate::timeutil::{now_secs, secs};

/// How long an API call that changed the configuration waits for the engine restart.
const RELOAD_WAIT: Duration = Duration::from_secs(10);

/// State of the engine, as shown by the interface.
#[derive(Debug, Clone, Serialize)]
#[serde(tag = "state", rename_all = "snake_case")]
pub enum EngineStatus {
    /// Starting up.
    Starting,
    /// No configuration file yet: waiting for the setup through the interface.
    Unconfigured,
    /// The configuration or the rules cannot be used.
    Error { message: String },
    /// The engine runs.
    Running { since: i64, rules_enabled: usize },
}

/// Handles the interface needs while the configuration is valid enough.
#[derive(Debug)]
pub struct Live {
    pub config: Config,
    pub client: ClmClient,
    pub store: Store,
    pub ai: AiStatus,
    /// Set when `ai` is ready: serves on-demand triage and log reviews.
    pub analyst: Option<Arc<Analyst>>,
}

/// State shared between the supervisor and the HTTP server.
#[derive(Debug)]
pub struct Shared {
    pub config_path: PathBuf,
    pub data_dir: PathBuf,
    pub metrics: Arc<Metrics>,
    /// Serialises changes made through the interface.
    pub edit_lock: Mutex<()>,
    status: RwLock<EngineStatus>,
    live: RwLock<Option<Arc<Live>>>,
    reload: Notify,
    /// Incremented each time the supervisor (re)built the engine.
    generation: watch::Sender<u64>,
    /// `/readyz` fails when no cycle completed for this long.
    stale_after_secs: AtomicI64,
}

impl Shared {
    #[must_use]
    pub fn new(config_path: &Path, data_dir: &Path, metrics: Arc<Metrics>) -> Arc<Self> {
        Arc::new(Self {
            config_path: config_path.to_path_buf(),
            data_dir: data_dir.to_path_buf(),
            metrics,
            edit_lock: Mutex::new(()),
            status: RwLock::new(EngineStatus::Starting),
            live: RwLock::new(None),
            reload: Notify::new(),
            generation: watch::Sender::new(0),
            stale_after_secs: AtomicI64::new(600),
        })
    }

    pub async fn status(&self) -> EngineStatus {
        self.status.read().await.clone()
    }

    pub async fn live(&self) -> Option<Arc<Live>> {
        self.live.read().await.clone()
    }

    /// Whether the engine runs and completed a cycle recently.
    pub async fn is_ready(&self) -> bool {
        let running = matches!(*self.status.read().await, EngineStatus::Running { .. });
        let last = self.metrics.last_cycle_at.load(Ordering::Relaxed);
        running && last > 0 && now_secs() - last <= self.stale_after_secs.load(Ordering::Relaxed)
    }

    /// Asks the supervisor to rebuild the engine and waits (bounded) until it did.
    pub async fn reload_and_wait(&self) -> EngineStatus {
        let mut rx = self.generation.subscribe();
        let before = *rx.borrow_and_update();
        self.reload.notify_one();
        let _ = tokio::time::timeout(RELOAD_WAIT, rx.wait_for(|g| *g != before)).await;
        self.status().await
    }

    /// Configuration currently on disk, or the template when there is none yet.
    /// The error, if any, explains why the file could not be used.
    #[must_use]
    pub fn config_or_template(&self) -> (Config, Option<String>) {
        if !self.config_path.exists() {
            return (Config::template(&self.data_dir), None);
        }
        match Config::load(&self.config_path) {
            Ok(cfg) => (cfg, None),
            Err(e) => (Config::template(&self.data_dir), Some(e.to_string())),
        }
    }

    async fn set(&self, status: EngineStatus, live: Option<Live>) {
        *self.live.write().await = live.map(Arc::new);
        *self.status.write().await = status;
    }
}

/// Runs the engine until `shutdown` flips to `true`, rebuilding it on every reload
/// request.
pub async fn supervise(shared: Arc<Shared>, mut shutdown: watch::Receiver<bool>) {
    loop {
        let (stop_tx, stop_rx) = watch::channel(false);
        let mut tasks = Vec::new();
        if let Some(started) = start(&shared).await {
            tasks.push(tokio::spawn(Arc::new(started.engine).run(stop_rx.clone())));
            if let Some((analyst, queue)) = started.triage {
                tasks.push(tokio::spawn(analyst.run(queue, stop_rx.clone())));
            }
            if let Some(s) = started.schedules {
                tasks.push(tokio::spawn(s.analyst.run_schedules(
                    s.clm,
                    s.reviews,
                    s.ingestion_delay,
                    stop_rx,
                )));
            }
        }
        shared.generation.send_modify(|g| *g += 1);

        let stop = tokio::select! {
            () = shared.reload.notified() => false,
            _ = shutdown.wait_for(|s| *s) => true,
        };
        let _ = stop_tx.send(true);
        for task in tasks {
            if let Err(error) = task.await {
                tracing::error!(%error, "engine task failed");
            }
        }
        if stop {
            break;
        }
        tracing::info!("reloading configuration");
    }
}

/// What a successful start hands to the supervisor.
struct Started {
    engine: Engine,
    /// The triage worker and its queue, when AI triage runs automatically.
    triage: Option<(Arc<Analyst>, mpsc::Receiver<serde_json::Value>)>,
    /// The scheduled log reviews, when AI is ready and some are configured.
    schedules: Option<Schedules>,
}

/// What the scheduled review task needs.
struct Schedules {
    analyst: Arc<Analyst>,
    clm: ClmClient,
    reviews: Vec<ScheduledReview>,
    ingestion_delay: i64,
}

/// Builds the engine from disk and publishes the resulting status.
async fn start(shared: &Shared) -> Option<Started> {
    if !shared.config_path.exists() {
        let template = Config::template(&shared.data_dir);
        seed_rules(&template.engine.rules_dir);
        tracing::warn!(
            config = %shared.config_path.display(),
            "no configuration yet: open the administration interface to set up the engine"
        );
        shared.set(EngineStatus::Unconfigured, None).await;
        return None;
    }
    match build(shared) {
        Ok((started, live)) => {
            let rules_enabled = started.engine.rule_count();
            let stale = (live.config.engine.tick * 10).max(Duration::from_secs(600));
            shared.stale_after_secs.store(
                i64::try_from(stale.as_secs()).unwrap_or(i64::MAX),
                Ordering::Relaxed,
            );
            tracing::info!(rules = rules_enabled, org = %live.config.clm.org, "engine configured");
            shared
                .set(
                    EngineStatus::Running {
                        since: now_secs(),
                        rules_enabled,
                    },
                    Some(live),
                )
                .await;
            Some(started)
        }
        Err((message, live)) => {
            tracing::error!(error = %message, "engine not started");
            shared
                .set(EngineStatus::Error { message }, live.map(|l| *l))
                .await;
            None
        }
    }
}

type BuildFailure = (String, Option<Box<Live>>);

/// Builds the engine. On failure, still returns the parts that could be built, so that
/// the interface can test queries even when, say, a rule file is broken.
fn build(shared: &Shared) -> Result<(Started, Live), BuildFailure> {
    let fail = |e: &dyn std::fmt::Display| (e.to_string(), None);
    let config = Config::load(&shared.config_path).map_err(|e| fail(&e))?;
    let key = config.clm.resolve_api_key().map_err(|e| fail(&e))?;
    let client =
        ClmClient::new(&config.clm, &key, Arc::clone(&shared.metrics)).map_err(|e| fail(&e))?;
    let store = Store::open(&config.storage.path).map_err(|e| {
        fail(&format!(
            "cannot open state database {}: {e}",
            config.storage.path.display()
        ))
    })?;
    let mut live = Live {
        config,
        client,
        store,
        ai: AiStatus::Disabled,
        analyst: None,
    };

    seed_rules(&live.config.engine.rules_dir);
    let rules = match rules::load_dir_allow_empty(&live.config.engine.rules_dir) {
        Ok(rules) => rules,
        Err(e) => return Err((e.to_string(), Some(Box::new(live)))),
    };
    let sinks = match SinkSet::from_config(&live.config.sinks, Arc::clone(&shared.metrics)) {
        Ok(sinks) => sinks,
        Err(e) => return Err((e.to_string(), Some(Box::new(live)))),
    };
    // An unusable AI setup is reported but never stops detection.
    let ai = live.config.ai.clone().filter(|ai| ai.enabled);
    let analyst = ai.as_ref().map(|ai| {
        ai.resolve_api_key()
            .map_err(|e| e.to_string())
            .and_then(|key| {
                Analyst::new(
                    ai,
                    &key,
                    live.store.clone(),
                    &rules,
                    Arc::clone(&shared.metrics),
                )
                .map_err(|e| e.to_string())
            })
    });
    let mut engine = Engine::new(
        live.client.clone(),
        live.store.clone(),
        rules,
        live.config.engine.clone(),
        live.config.storage.clone(),
        sinks,
        Arc::clone(&shared.metrics),
    );
    let mut triage = None;
    let mut schedules = None;
    match (ai, analyst) {
        (Some(ai), Some(Ok(analyst))) => {
            let analyst = Arc::new(analyst);
            tracing::info!(provider = ai.provider.as_str(), model = %ai.model, "AI triage enabled");
            if ai.auto_triage {
                let (queue, rx) = Analyst::queue(&ai, Arc::clone(&shared.metrics));
                engine = engine.with_triage(queue);
                triage = Some((Arc::clone(&analyst), rx));
            }
            if !ai.scheduled_reviews.is_empty() {
                tracing::info!(
                    count = ai.scheduled_reviews.len(),
                    "scheduled log reviews enabled"
                );
                schedules = Some(Schedules {
                    analyst: Arc::clone(&analyst),
                    clm: live.client.clone(),
                    reviews: ai.scheduled_reviews.clone(),
                    ingestion_delay: secs(live.config.engine.ingestion_delay),
                });
            }
            live.ai = AiStatus::ready(&ai);
            live.analyst = Some(analyst);
        }
        (_, Some(Err(message))) => {
            tracing::error!(error = %message, "AI triage unavailable; detection continues without it");
            live.ai = AiStatus::Error { message };
        }
        _ => {}
    }
    Ok((
        Started {
            engine,
            triage,
            schedules,
        },
        live,
    ))
}

fn seed_rules(dir: &Path) {
    match Rulebook::new(dir).seed_defaults() {
        Ok(true) => tracing::info!(dir = %dir.display(), "default rules installed"),
        Ok(false) => {}
        Err(error) => {
            tracing::warn!(%error, dir = %dir.display(), "cannot install the default rules");
        }
    }
}
