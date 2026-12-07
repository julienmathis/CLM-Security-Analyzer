//! AI-assisted triage of findings with a hosted large language model (Anthropic,
//! `OpenAI` or Mistral).
//!
//! Detection stays rule-based. A model only adds an advisory assessment to a finding
//! that already exists (verdict, confidence, summary, next steps, ATT&CK ids); it never
//! creates, changes, suppresses or delivers one. Triage runs in its own task, after the
//! finding was recorded and delivered, under an hourly call budget. See `docs/AI.md`.

pub mod provider;
pub mod triage;
mod worker;

pub use provider::{AiClient, ModelInfo, Usage};
pub use triage::{Triage, Verdict};
pub use worker::{TriageQueue, Triager};

use serde::Serialize;

use crate::config::{AiConfig, AiProvider};
use crate::store::StoreError;

/// Errors raised by the AI integration. None of them carries the key or the URL.
#[derive(Debug, thiserror::Error)]
pub enum AiError {
    #[error("invalid AI configuration: {0}")]
    Config(String),
    #[error("cannot reach the AI provider: {0}")]
    Transport(String),
    #[error("the AI provider rejected the API key (HTTP {0}): check the key and its permissions")]
    Auth(u16),
    #[error("the AI provider returned HTTP {status}: {message}")]
    Api { status: u16, message: String },
    #[error("the model declined to answer ({0})")]
    Refused(String),
    #[error("incomplete answer: {0}")]
    Incomplete(String),
    #[error("unusable answer: {0}")]
    Decode(String),
    #[error("AI budget reached: {0} calls in the last hour (see ai.max_per_hour)")]
    Budget(u32),
    #[error("cannot read or store the triage: {0}")]
    Store(#[from] StoreError),
}

/// State of the AI integration, as shown by the interface.
#[derive(Debug, Clone, Serialize)]
#[serde(tag = "state", rename_all = "snake_case")]
pub enum AiStatus {
    /// No `[ai]` section, or `enabled = false`.
    Disabled,
    /// Ready to triage.
    Ready {
        provider: AiProvider,
        model: String,
        effort: &'static str,
        auto_triage: bool,
    },
    /// Enabled but unusable (missing key, invalid endpoint...). Detection still runs.
    Error { message: String },
}

impl AiStatus {
    /// Status of a configuration that built successfully.
    #[must_use]
    pub fn ready(cfg: &AiConfig) -> Self {
        Self::Ready {
            provider: cfg.provider,
            model: cfg.model.clone(),
            effort: cfg.effort.as_param().unwrap_or("default"),
            auto_triage: cfg.auto_triage,
        }
    }
}
