//! End-to-end tests of the HTTP server and the supervisor, over a real socket.

use std::sync::Arc;

use reqwest::{Client, StatusCode};
use secrecy::SecretString;
use serde_json::{Value, json};
use tokio::sync::watch;

use super::{bind, serve};
use crate::metrics::Metrics;
use crate::runtime::{Shared, supervise};

const TOKEN: &str = "test-admin-token-0123456789";

struct Harness {
    base: String,
    http: Client,
    shared: Arc<Shared>,
    _dir: tempfile::TempDir,
    _stop: watch::Sender<bool>,
}

impl Harness {
    async fn start() -> Self {
        let dir = tempfile::tempdir().unwrap();
        let shared = Shared::new(
            &dir.path().join("config.toml"),
            dir.path(),
            Arc::new(Metrics::default()),
        );
        let (stop, rx) = watch::channel(false);
        let listener = bind("127.0.0.1:0".parse().unwrap()).await.unwrap();
        let base = format!("http://{}", listener.local_addr().unwrap());
        tokio::spawn(serve(
            listener,
            Arc::clone(&shared),
            Some(SecretString::from(TOKEN)),
            rx.clone(),
        ));
        tokio::spawn(supervise(Arc::clone(&shared), rx));
        Self {
            base,
            http: Client::new(),
            shared,
            _dir: dir,
            _stop: stop,
        }
    }

    fn url(&self, path: &str) -> String {
        format!("{}{path}", self.base)
    }

    async fn call(
        &self,
        method: reqwest::Method,
        path: &str,
        body: Option<Value>,
    ) -> (StatusCode, Value) {
        let mut req = self.http.request(method, self.url(path)).bearer_auth(TOKEN);
        if let Some(body) = body {
            req = req.json(&body);
        }
        let resp = req.send().await.unwrap();
        let status = resp.status();
        let text = resp.text().await.unwrap();
        (
            status,
            serde_json::from_str(&text).unwrap_or(Value::String(text)),
        )
    }

    /// Waits until the supervisor published a first status.
    async fn settled(&self) {
        for _ in 0..100 {
            let (_, v) = self.call(reqwest::Method::GET, "/api/status", None).await;
            if v["engine"]["state"] != "starting" {
                return;
            }
            tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        }
        panic!("supervisor did not start");
    }
}

fn settings(org: &str, api_key: Option<&str>) -> Value {
    let mut v = json!({
        "clm": {
            "base_url": "https://api.euwest1.obs.mycentreon.com/",
            "org": org,
            "timeout": "30s",
            "max_concurrency": 4,
            "max_retries": 3
        },
        "engine": {
            "tick": "30s",
            "ingestion_delay": "2m",
            "max_catchup": "1d",
            "evidence_samples": 3,
            "evidence_max_chars": 512
        },
        "storage": { "retention": "90d" },
        "stdout": { "enabled": true, "min_severity": "low" },
        "webhook": { "enabled": false, "min_severity": "medium", "timeout": "10s" }
    });
    if let Some(key) = api_key {
        v["api_key"] = json!(key);
    }
    v
}

#[tokio::test]
async fn api_requires_the_admin_token_and_pages_carry_security_headers() {
    let h = Harness::start().await;
    let health = h.http.get(h.url("/healthz")).send().await.unwrap();
    assert_eq!(health.status(), StatusCode::OK);
    let csp = health.headers()["content-security-policy"]
        .to_str()
        .unwrap();
    assert!(csp.contains("script-src 'self'") && csp.contains("frame-ancestors 'none'"));

    let anonymous = h.http.get(h.url("/api/status")).send().await.unwrap();
    assert_eq!(anonymous.status(), StatusCode::UNAUTHORIZED);
    let wrong = h
        .http
        .get(h.url("/api/status"))
        .bearer_auth("not-the-token")
        .send()
        .await
        .unwrap();
    assert_eq!(wrong.status(), StatusCode::UNAUTHORIZED);

    let index = h.http.get(h.url("/")).send().await.unwrap();
    assert_eq!(index.status(), StatusCode::OK);
    assert!(index.text().await.unwrap().contains("/assets/app.js"));
    let js = h.http.get(h.url("/assets/app.js")).send().await.unwrap();
    assert!(
        js.headers()["content-type"]
            .to_str()
            .unwrap()
            .starts_with("text/javascript")
    );
    let missing = h
        .http
        .get(h.url("/assets/../Cargo.toml"))
        .send()
        .await
        .unwrap();
    assert_ne!(missing.status(), StatusCode::OK);
}

#[tokio::test]
async fn setup_through_the_interface_starts_the_engine() {
    let h = Harness::start().await;
    h.settled().await;
    let (_, status) = h.call(reqwest::Method::GET, "/api/status", None).await;
    assert_eq!(status["engine"]["state"], "unconfigured");
    assert_eq!(
        h.call(reqwest::Method::GET, "/readyz", None).await.0,
        StatusCode::SERVICE_UNAVAILABLE
    );

    // Default rules are installed before the setup, so they can be reviewed.
    let (_, rules) = h.call(reqwest::Method::GET, "/api/rules", None).await;
    assert!(rules["rules"].as_array().unwrap().len() >= 8);

    // A key is mandatory, plain HTTP is refused.
    let (code, _) = h
        .call(
            reqwest::Method::PUT,
            "/api/settings",
            Some(settings("acme", None)),
        )
        .await;
    assert_eq!(code, StatusCode::UNPROCESSABLE_ENTITY);
    let mut insecure = settings("acme", Some("k"));
    insecure["clm"]["base_url"] = json!("http://api.example.test");
    let (code, _) = h
        .call(reqwest::Method::PUT, "/api/settings", Some(insecure))
        .await;
    assert_eq!(code, StatusCode::UNPROCESSABLE_ENTITY);

    let secret = "super-secret-api-key-value";
    let (code, status) = h
        .call(
            reqwest::Method::PUT,
            "/api/settings",
            Some(settings("acme", Some(secret))),
        )
        .await;
    assert_eq!(code, StatusCode::OK, "{status}");
    assert_eq!(status["engine"]["state"], "running", "{status}");
    assert_eq!(status["org"], "acme");

    let (_, view) = h.call(reqwest::Method::GET, "/api/settings", None).await;
    assert_eq!(view["api_key_source"], "config_file");
    assert_eq!(
        view["clm"]["base_url"],
        "https://api.euwest1.obs.mycentreon.com"
    );
    assert!(
        !view.to_string().contains(secret),
        "the key must never be sent back"
    );

    let key_file = h.shared.data_dir.join("secrets").join("clm_api_key");
    assert_eq!(std::fs::read_to_string(&key_file).unwrap(), secret);
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        let mode = std::fs::metadata(&key_file).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o600);
    }
    let config = std::fs::read_to_string(&h.shared.config_path).unwrap();
    assert!(!config.contains(secret));

    // Saving again without a key keeps the stored one.
    let (code, status) = h
        .call(
            reqwest::Method::PUT,
            "/api/settings",
            Some(settings("acme-2", None)),
        )
        .await;
    assert_eq!(code, StatusCode::OK, "{status}");
    assert_eq!(status["org"], "acme-2");
}

#[tokio::test]
async fn rules_can_be_created_toggled_and_deleted() {
    let h = Harness::start().await;
    h.settled().await;
    let rule = json!({
        "id": "test.custom.rule",
        "title": "Custom rule",
        "query": "body.message:\"denied\"",
        "interval": "5m",
        "severity": "high",
        "tags": ["attack.t1078"],
        "enabled": true,
        "detection": { "type": "threshold", "window": "10m", "threshold": 5 }
    });
    let (code, body) = h
        .call(reqwest::Method::POST, "/api/rules", Some(rule.clone()))
        .await;
    assert_eq!(code, StatusCode::OK, "{body}");
    assert_eq!(body["entry"]["file"], "test.custom.rule.toml");

    let (code, _) = h
        .call(reqwest::Method::POST, "/api/rules", Some(rule.clone()))
        .await;
    assert_eq!(code, StatusCode::CONFLICT);

    let mut disabled = rule.clone();
    disabled["enabled"] = json!(false);
    let (code, _) = h
        .call(
            reqwest::Method::PUT,
            "/api/rules/test.custom.rule",
            Some(disabled),
        )
        .await;
    assert_eq!(code, StatusCode::OK);
    let (_, rules) = h.call(reqwest::Method::GET, "/api/rules", None).await;
    let stored = rules["rules"]
        .as_array()
        .unwrap()
        .iter()
        .find(|r| r["rule"]["id"] == "test.custom.rule")
        .unwrap();
    assert_eq!(stored["rule"]["enabled"], false);

    let mut invalid = rule.clone();
    invalid["interval"] = json!("10s");
    let (code, _) = h
        .call(
            reqwest::Method::PUT,
            "/api/rules/test.custom.rule",
            Some(invalid),
        )
        .await;
    assert_eq!(code, StatusCode::UNPROCESSABLE_ENTITY);

    let (code, _) = h
        .call(reqwest::Method::DELETE, "/api/rules/test.custom.rule", None)
        .await;
    assert_eq!(code, StatusCode::OK);
    let (code, _) = h
        .call(reqwest::Method::DELETE, "/api/rules/test.custom.rule", None)
        .await;
    assert_eq!(code, StatusCode::NOT_FOUND);

    // Preview needs a configured connection.
    let (code, _) = h
        .call(reqwest::Method::POST, "/api/rules/preview", Some(rule))
        .await;
    assert_eq!(code, StatusCode::CONFLICT);
}

#[tokio::test]
async fn ai_settings_keep_keys_write_only() {
    let h = Harness::start().await;
    h.settled().await;
    let mut body = settings("acme", Some("clm-key-value"));
    body["ai"] = json!({
        "enabled": true, "provider": "mistral", "model": "mistral-medium-latest",
        "effort": "high", "base_url": "", "auto_triage": true, "min_severity": "high",
        "include_evidence": false, "max_per_hour": 10, "timeout": "60s"
    });
    // Enabling AI without a key is refused.
    let (code, _) = h
        .call(reqwest::Method::PUT, "/api/settings", Some(body.clone()))
        .await;
    assert_eq!(code, StatusCode::UNPROCESSABLE_ENTITY);

    let ai_secret = "mistral-secret-key-value";
    body["ai_api_key"] = json!(ai_secret);
    let (code, status) = h
        .call(reqwest::Method::PUT, "/api/settings", Some(body.clone()))
        .await;
    assert_eq!(code, StatusCode::OK, "{status}");
    assert_eq!(status["ai"]["state"], "ready", "{status}");
    assert_eq!(status["ai"]["provider"], "mistral");
    assert_eq!(status["ai"]["effort"], "high");

    let (_, view) = h.call(reqwest::Method::GET, "/api/settings", None).await;
    assert_eq!(view["ai"]["model"], "mistral-medium-latest");
    assert_eq!(view["ai"]["include_evidence"], false);
    assert_eq!(view["ai_keys"]["mistral"], true);
    assert_eq!(view["ai_keys"]["anthropic"], false);
    assert!(!view.to_string().contains(ai_secret));
    let key_file = h.shared.data_dir.join("secrets").join("ai_mistral_key");
    assert_eq!(std::fs::read_to_string(&key_file).unwrap(), ai_secret);
    let config = std::fs::read_to_string(&h.shared.config_path).unwrap();
    assert!(config.contains("[ai]") && !config.contains(ai_secret));

    // Plain HTTP endpoints are refused.
    body["ai"]["base_url"] = json!("http://llm.example.test");
    let (code, _) = h
        .call(reqwest::Method::PUT, "/api/settings", Some(body))
        .await;
    assert_eq!(code, StatusCode::UNPROCESSABLE_ENTITY);

    // Unknown findings and malformed ids.
    let (code, _) = h
        .call(reqwest::Method::POST, "/api/findings/abc/triage", None)
        .await;
    assert_eq!(code, StatusCode::NOT_FOUND);
    let (code, _) = h
        .call(reqwest::Method::POST, "/api/findings/a%2Fb/triage", None)
        .await;
    assert_eq!(code, StatusCode::UNPROCESSABLE_ENTITY);

    // Listing models needs a key for that provider.
    let (code, _) = h
        .call(
            reqwest::Method::POST,
            "/api/ai/models",
            Some(json!({"provider": "openai"})),
        )
        .await;
    assert_eq!(code, StatusCode::UNPROCESSABLE_ENTITY);
}

#[tokio::test]
async fn triage_is_refused_while_ai_is_disabled() {
    let h = Harness::start().await;
    h.settled().await;
    let (code, status) = h
        .call(
            reqwest::Method::PUT,
            "/api/settings",
            Some(settings("acme", Some("k"))),
        )
        .await;
    assert_eq!(code, StatusCode::OK);
    assert_eq!(status["ai"]["state"], "disabled");
    let (code, body) = h
        .call(reqwest::Method::POST, "/api/findings/abc/triage", None)
        .await;
    assert_eq!(code, StatusCode::CONFLICT);
    assert!(body["error"].as_str().unwrap().contains("not enabled"));
}

#[tokio::test]
async fn log_reviews_need_ai_and_the_journal_starts_empty() {
    let h = Harness::start().await;
    h.settled().await;
    let (code, _) = h
        .call(
            reqwest::Method::PUT,
            "/api/settings",
            Some(settings("acme", Some("k"))),
        )
        .await;
    assert_eq!(code, StatusCode::OK);

    let review =
        |query: &str, window: &str| Some(serde_json::json!({ "query": query, "window": window }));
    let (code, body) = h
        .call(reqwest::Method::POST, "/api/ai/reviews", review("*", "1h"))
        .await;
    assert_eq!(code, StatusCode::CONFLICT);
    assert!(body["error"].as_str().unwrap().contains("not enabled"));
    // Input is validated first.
    let (code, _) = h
        .call(reqwest::Method::POST, "/api/ai/reviews", review("*", "1m"))
        .await;
    assert_eq!(code, StatusCode::UNPROCESSABLE_ENTITY);
    let (code, _) = h
        .call(
            reqwest::Method::POST,
            "/api/ai/reviews",
            review("a\nb", "1h"),
        )
        .await;
    assert_eq!(code, StatusCode::UNPROCESSABLE_ENTITY);

    let (code, body) = h.call(reqwest::Method::GET, "/api/ai/reviews", None).await;
    assert_eq!(code, StatusCode::OK);
    assert_eq!(body["reviews"], serde_json::json!([]));
    let (code, body) = h.call(reqwest::Method::GET, "/api/ai/calls", None).await;
    assert_eq!(code, StatusCode::OK);
    assert_eq!(body["calls"], serde_json::json!([]));
    assert_eq!(body["totals"]["calls"], 0);
}

#[tokio::test]
async fn scheduled_reviews_are_added_kept_and_deleted() {
    let h = Harness::start().await;
    h.settled().await;
    let mut body = settings("acme", Some("clm-key-value"));
    let (code, _) = h
        .call(reqwest::Method::PUT, "/api/settings", Some(body.clone()))
        .await;
    assert_eq!(code, StatusCode::OK);
    let schedule = |name: &str, every: &str| {
        Some(json!({ "name": name, "query": "service_name:security", "every": every }))
    };
    // AI must be set up first.
    let (code, _) = h
        .call(
            reqwest::Method::POST,
            "/api/ai/schedules",
            schedule("daily", "24h"),
        )
        .await;
    assert_eq!(code, StatusCode::UNPROCESSABLE_ENTITY);

    // Without consent to send log lines, runs fail locally: no provider is called.
    body["ai"] = json!({
        "enabled": true, "provider": "mistral", "model": "mistral-medium-latest",
        "effort": "default", "base_url": "", "auto_triage": false, "min_severity": "high",
        "include_evidence": false, "max_per_hour": 10, "timeout": "60s"
    });
    body["ai_api_key"] = json!("mistral-key-value");
    let (code, _) = h
        .call(reqwest::Method::PUT, "/api/settings", Some(body.clone()))
        .await;
    assert_eq!(code, StatusCode::OK);

    let (code, view) = h
        .call(
            reqwest::Method::POST,
            "/api/ai/schedules",
            schedule("daily", "24h"),
        )
        .await;
    assert_eq!(code, StatusCode::OK, "{view}");
    assert_eq!(view["running"], true);
    assert_eq!(view["schedules"][0]["name"], "daily");
    assert_eq!(view["schedules"][0]["every"], "1d");
    assert_eq!(view["schedules"][0]["max_docs"], 500);
    let config = std::fs::read_to_string(&h.shared.config_path).unwrap();
    assert!(config.contains("[[ai.scheduled_reviews]]"), "{config}");

    // Duplicates, bad names and periods out of range are refused.
    for (input, expected) in [
        (schedule("daily", "6h"), StatusCode::CONFLICT),
        (schedule("Bad name", "6h"), StatusCode::UNPROCESSABLE_ENTITY),
        (schedule("short", "10m"), StatusCode::UNPROCESSABLE_ENTITY),
        (schedule("long", "8d"), StatusCode::UNPROCESSABLE_ENTITY),
    ] {
        let (code, _) = h
            .call(reqwest::Method::POST, "/api/ai/schedules", input)
            .await;
        assert_eq!(code, expected);
    }

    // Switching provider keeps the schedules.
    body["ai"]["provider"] = json!("anthropic");
    body["ai"]["model"] = json!("claude-haiku-5-5");
    body["ai_api_key"] = json!("anthropic-key-value");
    let (code, _) = h
        .call(reqwest::Method::PUT, "/api/settings", Some(body))
        .await;
    assert_eq!(code, StatusCode::OK);
    let (_, view) = h
        .call(reqwest::Method::GET, "/api/ai/schedules", None)
        .await;
    assert_eq!(view["schedules"].as_array().unwrap().len(), 1);

    let (code, view) = h
        .call(reqwest::Method::DELETE, "/api/ai/schedules/daily", None)
        .await;
    assert_eq!(code, StatusCode::OK);
    assert_eq!(view["schedules"], json!([]));
    let (code, _) = h
        .call(reqwest::Method::DELETE, "/api/ai/schedules/daily", None)
        .await;
    assert_eq!(code, StatusCode::NOT_FOUND);
}
