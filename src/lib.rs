//! CLM Security Analyzer.
//!
//! A long-running engine that periodically queries the Centreon Log Management (CLM)
//! REST API, evaluates security detection rules against the logs, keeps a local
//! history of aggregated statistics and raises findings when a rule fires, when a
//! series deviates from its learned baseline, when a never-seen value appears, or
//! when a slow trend builds up.
//!
//! See `docs/ARCHITECTURE.md` for the overall design.

pub mod ai;
pub mod clm;
pub mod config;
pub mod detect;
pub mod duration;
pub mod engine;
pub mod finding;
pub mod fsutil;
pub mod metrics;
pub mod rulebook;
pub mod rules;
pub mod runtime;
pub mod server;
pub mod sink;
pub mod stats;
pub mod store;
pub mod timeutil;
