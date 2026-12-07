//! Integration tests against a mocked CLM API.

// Test helpers (not `#[test]` functions themselves) may unwrap: a failure is a test failure.
#![allow(clippy::unwrap_used)]

use std::sync::Arc;
use std::time::Duration;

use clm_security_analyzer::clm::ClmClient;
use clm_security_analyzer::clm::model::SearchRequest;
use clm_security_analyzer::config::{ClmConfig, EngineConfig, SinkConfig, StorageConfig};
use clm_security_analyzer::engine::Engine;
use clm_security_analyzer::finding::Severity;
use clm_security_analyzer::metrics::Metrics;
use clm_security_analyzer::rules::Rule;
use clm_security_analyzer::sink::SinkSet;
use clm_security_analyzer::store::Store;
use secrecy::SecretString;
use serde_json::json;
use wiremock::matchers::{body_partial_json, header, method, path};
use wiremock::{Mock, MockServer, ResponseTemplate};

const SEARCH_PATH: &str = "/v1/orgs/test-org/logs/search";

fn clm_config(server: &MockServer) -> ClmConfig {
    toml::from_str(&format!(
        r#"
        base_url = "{}"
        org = "test-org"
        timeout = "5s"
        max_retries = 2
        allow_insecure_http = true
        "#,
        server.uri()
    ))
    .unwrap()
}

fn client(server: &MockServer, metrics: Arc<Metrics>) -> ClmClient {
    ClmClient::new(
        &clm_config(server),
        &SecretString::from("test-key"),
        metrics,
    )
    .unwrap()
}

fn request(query: &str) -> SearchRequest<'_> {
    SearchRequest {
        query,
        start: 1_700_000_000,
        end: 1_700_000_300,
        max_hits: 0,
        start_offset: 0,
        aggregation: None,
    }
}

#[tokio::test]
async fn search_sends_key_header_and_json_body() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path(SEARCH_PATH))
        .and(header("X-Api-Key", "test-key"))
        .and(body_partial_json(
            json!({"query": "service_name:sshd", "max_hits": 0}),
        ))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({"hits": [], "num_hits": 42})))
        .expect(1)
        .mount(&server)
        .await;

    let resp = client(&server, Arc::default())
        .search(&request("service_name:sshd"))
        .await
        .unwrap();
    assert_eq!(resp.num_hits, 42);
}

#[tokio::test]
async fn transient_errors_are_retried() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path(SEARCH_PATH))
        .respond_with(ResponseTemplate::new(429).insert_header("Retry-After", "0"))
        .up_to_n_times(1)
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path(SEARCH_PATH))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({"hits": [], "num_hits": 1})))
        .mount(&server)
        .await;

    let metrics = Arc::new(Metrics::default());
    let resp = client(&server, Arc::clone(&metrics))
        .search(&request("q"))
        .await
        .unwrap();
    assert_eq!(resp.num_hits, 1);
    assert_eq!(
        metrics
            .api_retries
            .load(std::sync::atomic::Ordering::Relaxed),
        1
    );
}

#[tokio::test]
async fn auth_errors_are_not_retried_and_do_not_leak_the_key() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path(SEARCH_PATH))
        .respond_with(ResponseTemplate::new(401))
        .expect(1)
        .mount(&server)
        .await;

    let c = client(&server, Arc::default());
    let err = c.search(&request("q")).await.unwrap_err();
    assert!(err.to_string().contains("401"));
    assert!(
        !format!("{c:?}").contains("test-key"),
        "the API key must not appear in Debug output"
    );
}

#[tokio::test]
async fn documents_are_paginated_and_capped() {
    let server = MockServer::start().await;
    let page = |n: usize| json!({"hits": (0..n).map(|i| json!({"i": i})).collect::<Vec<_>>(), "num_hits": 2500});
    Mock::given(method("POST"))
        .and(path(SEARCH_PATH))
        .and(body_partial_json(json!({"max_hits": 1000})))
        .respond_with(ResponseTemplate::new(200).set_body_json(page(1000)))
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path(SEARCH_PATH))
        .and(body_partial_json(
            json!({"max_hits": 500, "start_offset": 1000}),
        ))
        .respond_with(ResponseTemplate::new(200).set_body_json(page(500)))
        .mount(&server)
        .await;

    let docs = client(&server, Arc::default())
        .search_documents("q", 0, 60, 1500)
        .await
        .unwrap();
    assert_eq!(docs.documents.len(), 1500);
    assert_eq!(docs.total, 2500);
    assert!(docs.truncated);
}

#[tokio::test]
async fn engine_pass_emits_threshold_finding_once() {
    let server = MockServer::start().await;
    // Aggregated count per host: web-01 is above the threshold, web-02 is not.
    Mock::given(method("POST"))
        .and(path(SEARCH_PATH))
        .and(body_partial_json(json!({"max_hits": 0})))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "hits": [],
            "num_hits": 130,
            "curves": [
                {"metric": "count", "times": [1_700_000_000_000_i64], "data": [120.0],
                 "attributes": {"resource_attributes.host.name": "web-01"}},
                {"metric": "count", "times": [1_700_000_000_000_i64], "data": [10.0],
                 "attributes": {"resource_attributes.host.name": "web-02"}}
            ]
        })))
        .mount(&server)
        .await;
    // Evidence request.
    Mock::given(method("POST"))
        .and(path(SEARCH_PATH))
        .and(body_partial_json(json!({"max_hits": 3})))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "hits": [{"service_name": "sshd", "body": {"message": "Failed password for root"}}],
            "num_hits": 120
        })))
        .mount(&server)
        .await;

    let rule: Rule = toml::from_str(
        r#"
        id = "auth.ssh.burst"
        title = "SSH brute force"
        query = 'body.message:"Failed password"'
        group_by = "resource_attributes.host.name"
        interval = "5m"
        severity = "high"
        [detection]
        type = "threshold"
        window = "15m"
        threshold = 50
        "#,
    )
    .unwrap();

    let metrics = Arc::new(Metrics::default());
    let store = Store::open_in_memory().unwrap();
    let make_engine = |store: Store| {
        let sinks = SinkSet::from_config(
            &[SinkConfig::Stdout {
                min_severity: Severity::Info,
            }],
            Arc::clone(&metrics),
        )
        .unwrap();
        Arc::new(Engine::new(
            client(&server, Arc::clone(&metrics)),
            store,
            vec![rule.clone()],
            EngineConfig {
                ingestion_delay: Duration::ZERO,
                ..EngineConfig::default()
            },
            StorageConfig::default(),
            sinks,
            Arc::clone(&metrics),
        ))
    };

    let report = make_engine(store.clone()).run_once().await;
    assert_eq!(report.rules_failed, 0);
    assert_eq!(report.findings_emitted, 1);
    assert!(
        store
            .last_finding_at("auth.ssh.burst", "web-01")
            .await
            .unwrap()
            .is_some()
    );
    assert!(
        store
            .last_finding_at("auth.ssh.burst", "web-02")
            .await
            .unwrap()
            .is_none()
    );

    // Same window again: the checkpoint makes the rule not due, nothing is re-emitted.
    let report = make_engine(store).run_once().await;
    assert_eq!(report.findings_emitted, 0);
}
