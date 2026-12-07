//! Client for the Centreon Log Management REST API.
//!
//! Reference: <https://docs-api.centreon.com/api/centreon-log-management/> (`OpenAPI` 3.1).
//! Only the read endpoints the engine needs are wrapped.

mod client;
pub mod model;
pub mod query;

pub use client::{ClmClient, ClmError};
