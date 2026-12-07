//! `clm-sa`: command-line entry point of the CLM Security Analyzer.

use std::io::Write as _;
use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context as _, Result, bail};
use clap::{Parser, Subcommand, ValueEnum};
use tokio::sync::watch;
use tracing_subscriber::EnvFilter;

use clm_security_analyzer::clm::ClmClient;
use clm_security_analyzer::config::Config;
use clm_security_analyzer::engine::Engine;
use clm_security_analyzer::metrics::Metrics;
use clm_security_analyzer::runtime::{self, Shared};
use clm_security_analyzer::server::auth;
use clm_security_analyzer::sink::SinkSet;
use clm_security_analyzer::store::Store;
use clm_security_analyzer::{rules, server};
use secrecy::ExposeSecret as _;

#[derive(Debug, Parser)]
#[command(
    version,
    about = "Periodic security analysis of Centreon Log Management logs"
)]
struct Cli {
    /// Data directory: state database, configuration and rules written by the
    /// administration interface, generated secrets.
    #[arg(long, env = "CLM_SA_DATA_DIR", default_value = "/var/lib/clm-sa")]
    data_dir: PathBuf,
    /// Configuration file [default: <data-dir>/config.toml].
    #[arg(short, long, env = "CLM_SA_CONFIG")]
    config: Option<PathBuf>,
    /// Listen address of the HTTP endpoint, overriding `server.listen`.
    #[arg(long, env = "CLM_SA_LISTEN")]
    listen: Option<std::net::SocketAddr>,
    /// Format of operational logs (written to stderr).
    #[arg(long, env = "CLM_SA_LOG_FORMAT", value_enum, default_value_t = LogFormat::Json)]
    log_format: LogFormat,
    #[command(subcommand)]
    command: Command,
}

#[derive(Debug, Clone, Copy, ValueEnum)]
enum LogFormat {
    Json,
    Text,
}

#[derive(Debug, Subcommand)]
enum Command {
    /// Run the engine until SIGTERM / Ctrl-C.
    Run,
    /// Evaluate every rule once and exit (non-zero if a rule failed).
    Once,
    /// Validate the configuration and the rules, without calling the API.
    Validate,
    /// List the log fields known to CLM, to help write rules.
    Fields {
        /// Comma-separated field filter; `*` wildcards allowed.
        #[arg(long)]
        filter: Option<String>,
    },
    /// Print the administration interface token (generated on first use).
    AdminToken,
    /// Probe the local health endpoint (used as the container health check).
    Healthcheck {
        #[arg(long, default_value = "http://127.0.0.1:8080/healthz")]
        url: String,
    },
}

#[tokio::main]
async fn main() -> ExitCode {
    let cli = Cli::parse();
    init_tracing(cli.log_format);
    match dispatch(cli).await {
        Ok(code) => code,
        Err(error) => {
            tracing::error!(error = format!("{error:#}"), "fatal error");
            ExitCode::FAILURE
        }
    }
}

fn init_tracing(format: LogFormat) {
    let filter = EnvFilter::try_from_env("CLM_SA_LOG")
        .unwrap_or_else(|_| EnvFilter::new("info,clm_security_analyzer=info"));
    let builder = tracing_subscriber::fmt()
        .with_env_filter(filter)
        .with_writer(std::io::stderr);
    match format {
        LogFormat::Json => builder.json().flatten_event(true).init(),
        LogFormat::Text => builder.init(),
    }
}

impl Cli {
    fn config_path(&self) -> PathBuf {
        self.config
            .clone()
            .unwrap_or_else(|| self.data_dir.join("config.toml"))
    }
}

async fn dispatch(cli: Cli) -> Result<ExitCode> {
    match &cli.command {
        Command::Healthcheck { url } => healthcheck(url).await,
        Command::AdminToken => {
            let (token, _) = auth::resolve_admin_token(&cli.data_dir)
                .context("cannot read or create the admin token")?;
            let mut out = std::io::stdout().lock();
            writeln!(out, "{}", token.expose_secret())?;
            Ok(ExitCode::SUCCESS)
        }
        Command::Validate => {
            let config = Config::load(&cli.config_path())?;
            let rules = rules::load_dir(&config.engine.rules_dir)?;
            tracing::info!(rules = rules.len(), "configuration and rules are valid");
            Ok(ExitCode::SUCCESS)
        }
        Command::Fields { filter } => {
            let config = Config::load(&cli.config_path())?;
            let client = build_client(&config, Arc::new(Metrics::default()))?;
            let fields = client.field_capabilities(filter.as_deref()).await?;
            let mut out = std::io::stdout().lock();
            writeln!(out, "{}", serde_json::to_string_pretty(&fields)?)?;
            Ok(ExitCode::SUCCESS)
        }
        Command::Once => {
            let (engine, _) = build_engine(&cli)?;
            let report = Arc::new(engine).run_once().await;
            tracing::info!(?report, "single pass complete");
            Ok(if report.rules_failed == 0 {
                ExitCode::SUCCESS
            } else {
                ExitCode::FAILURE
            })
        }
        Command::Run => run(&cli).await,
    }
}

fn build_client(config: &Config, metrics: Arc<Metrics>) -> Result<ClmClient> {
    let key = config.clm.resolve_api_key()?;
    ClmClient::new(&config.clm, &key, metrics).context("cannot build the CLM API client")
}

fn build_engine(cli: &Cli) -> Result<(Engine, Config)> {
    let config = Config::load(&cli.config_path())?;
    let rules = rules::load_dir(&config.engine.rules_dir)?;
    let metrics = Arc::new(Metrics::default());
    let client = build_client(&config, Arc::clone(&metrics))?;
    let store = Store::open(&config.storage.path).with_context(|| {
        format!(
            "cannot open state database {}",
            config.storage.path.display()
        )
    })?;
    let sinks = SinkSet::from_config(&config.sinks, Arc::clone(&metrics))?;
    tracing::info!(rules = rules.len(), org = %config.clm.org, "configuration loaded");
    let engine = Engine::new(
        client,
        store,
        rules,
        config.engine.clone(),
        config.storage.clone(),
        sinks,
        metrics,
    );
    Ok((engine, config))
}

async fn run(cli: &Cli) -> Result<ExitCode> {
    let config_path = cli.config_path();
    let shared = Shared::new(&config_path, &cli.data_dir, Arc::new(Metrics::default()));
    // Server settings are read once: changing them needs a restart.
    let (config, config_error) = shared.config_or_template();
    if let Some(error) = config_error {
        tracing::error!(%error, config = %config_path.display(), "configuration unusable");
    }
    let (stop_tx, stop_rx) = watch::channel(false);

    let server = if config.server.enabled {
        let admin_token = if config.server.ui {
            let (token, source) = auth::resolve_admin_token(&cli.data_dir)
                .context("cannot read or create the admin token")?;
            match source {
                auth::TokenSource::DataDir(path, true) => tracing::warn!(
                    path = %path.display(),
                    "administration token generated: print it with `clm-sa admin-token`"
                ),
                auth::TokenSource::DataDir(path, false) => {
                    tracing::info!(path = %path.display(), "administration token loaded");
                }
                auth::TokenSource::EnvFile(_) | auth::TokenSource::Env => {
                    tracing::info!("administration token read from the environment");
                }
            }
            Some(token)
        } else {
            None
        };
        let listen = cli.listen.unwrap_or(config.server.listen);
        let listener = server::bind(listen)
            .await
            .with_context(|| format!("cannot listen on {listen}"))?;
        Some(tokio::spawn(server::serve(
            listener,
            Arc::clone(&shared),
            admin_token,
            stop_rx.clone(),
        )))
    } else {
        None
    };

    let supervisor = tokio::spawn(runtime::supervise(shared, stop_rx));
    shutdown_signal().await?;
    tracing::info!("stop signal received");
    let _ = stop_tx.send(true);

    supervisor.await.context("supervisor task failed")?;
    if let Some(server) = server {
        server.await.context("server task failed")??;
    }
    Ok(ExitCode::SUCCESS)
}

async fn shutdown_signal() -> Result<()> {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{SignalKind, signal};
        let mut term = signal(SignalKind::terminate()).context("cannot install SIGTERM handler")?;
        tokio::select! {
            res = tokio::signal::ctrl_c() => res.context("cannot listen for Ctrl-C")?,
            _ = term.recv() => {}
        }
    }
    #[cfg(not(unix))]
    tokio::signal::ctrl_c()
        .await
        .context("cannot listen for Ctrl-C")?;
    Ok(())
}

async fn healthcheck(url: &str) -> Result<ExitCode> {
    let parsed = reqwest::Url::parse(url).context("invalid health check URL")?;
    if !matches!(
        parsed.host_str(),
        Some("127.0.0.1" | "localhost" | "::1" | "[::1]")
    ) {
        bail!("the health check only probes the local host");
    }
    let resp = reqwest::Client::builder()
        .timeout(Duration::from_secs(3))
        .build()?
        .get(parsed)
        .send()
        .await;
    Ok(match resp {
        Ok(r) if r.status().is_success() => ExitCode::SUCCESS,
        _ => ExitCode::FAILURE,
    })
}
