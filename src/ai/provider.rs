//! HTTP clients for the supported providers: one request shape per provider, one
//! common interface ([`AiClient::complete_json`], [`AiClient::list_models`]).
//!
//! - Anthropic: `POST /v1/messages`, structured output through `output_config.format`,
//!   reasoning depth through `output_config.effort`.
//! - `OpenAI`: `POST /v1/responses` with `store: false`, structured output through
//!   `text.format`, reasoning depth through `reasoning.effort`.
//! - Mistral: `POST /v1/chat/completions`, structured output through
//!   `response_format`, reasoning depth through `reasoning_effort`.
//!
//! The key travels in a header flagged as sensitive; redirects are refused; bodies are
//! bounded; errors never carry the URL or the key.

use std::time::Duration;

use reqwest::header::{self, HeaderMap, HeaderValue};
use reqwest::{Client, Response, StatusCode, Url};
use secrecy::{ExposeSecret, SecretString};
use serde::Serialize;
use serde_json::{Value, json};

use super::AiError;
use crate::config::{AiConfig, AiEffort, AiProvider};

/// API version sent to Anthropic.
const ANTHROPIC_VERSION: &str = "2026-10-21";
/// Beta enabling server-side fallbacks when a model declines a request.
const ANTHROPIC_FALLBACK_BETA: &str = "server-side-fallback-2026-07-01";
/// Anthropic models that accept `fallbacks: "default"`.
const ANTHROPIC_FALLBACK_MODELS: &[&str] = &[
    "claude-fable-5-2",
    "claude-fable-5-1",
    "claude-opus-5-5",
    "claude-opus-5",
    "claude-sonnet-5-5",
];
/// Responses larger than this are rejected.
const MAX_RESPONSE_BYTES: usize = 4 * 1024 * 1024;
/// Error bodies are truncated to this length.
const MAX_ERROR_CHARS: usize = 400;
/// Retries on 429 and 5xx.
const MAX_RETRIES: u32 = 2;
/// Upper bound on a single backoff sleep.
const MAX_BACKOFF: Duration = Duration::from_secs(30);
/// Models listed at most.
const MAX_MODELS: usize = 300;

/// Token usage reported by the provider.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize)]
pub struct Usage {
    pub input_tokens: Option<u64>,
    pub output_tokens: Option<u64>,
}

/// A model offered by the provider.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ModelInfo {
    pub id: String,
    pub label: String,
}

/// Client for one provider, model and effort.
#[derive(Debug, Clone)]
pub struct AiClient {
    http: Client,
    provider: AiProvider,
    base: Url,
    model: String,
    effort: AiEffort,
    max_output_tokens: u32,
}

impl AiClient {
    /// Builds a client. The model may be empty when the client only lists models.
    pub fn new(cfg: &AiConfig, key: &SecretString) -> Result<Self, AiError> {
        let mut base = Url::parse(cfg.endpoint())
            .map_err(|e| AiError::Config(format!("invalid AI endpoint: {e}")))?;
        let scheme_ok =
            base.scheme() == "https" || (cfg.allow_insecure_http && base.scheme() == "http");
        if !scheme_ok || base.host_str().is_none() {
            return Err(AiError::Config(
                "the AI endpoint must be an https:// URL".into(),
            ));
        }
        if !base.path().ends_with('/') {
            base.set_path(&format!("{}/", base.path()));
        }
        let mut headers = HeaderMap::new();
        let secret = |value: String| {
            let mut v = HeaderValue::from_str(&value)
                .map_err(|_| AiError::Config("the API key contains invalid characters".into()))?;
            v.set_sensitive(true);
            Ok::<_, AiError>(v)
        };
        match cfg.provider {
            AiProvider::Anthropic => {
                headers.insert("x-api-key", secret(key.expose_secret().to_owned())?);
                headers.insert(
                    "anthropic-version",
                    HeaderValue::from_static(ANTHROPIC_VERSION),
                );
            }
            AiProvider::Openai | AiProvider::Mistral => {
                headers.insert(
                    header::AUTHORIZATION,
                    secret(format!("Bearer {}", key.expose_secret()))?,
                );
            }
        }
        headers.insert(header::ACCEPT, HeaderValue::from_static("application/json"));
        let http = Client::builder()
            .user_agent(concat!("clm-security-analyzer/", env!("CARGO_PKG_VERSION")))
            .default_headers(headers)
            .timeout(cfg.timeout)
            .connect_timeout(Duration::from_secs(10))
            .https_only(!cfg.allow_insecure_http)
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .map_err(|e| AiError::Config(e.without_url().to_string()))?;
        Ok(Self {
            http,
            provider: cfg.provider,
            base,
            model: cfg.model.clone(),
            effort: cfg.effort,
            max_output_tokens: cfg.max_output_tokens,
        })
    }

    #[must_use]
    pub fn provider(&self) -> AiProvider {
        self.provider
    }

    #[must_use]
    pub fn model(&self) -> &str {
        &self.model
    }

    #[must_use]
    pub fn effort(&self) -> AiEffort {
        self.effort
    }

    /// Sends one system + user exchange and returns the text of a JSON answer that
    /// the provider constrained to `schema`.
    pub async fn complete_json(
        &self,
        system: &str,
        user: &str,
        schema: &Value,
    ) -> Result<(String, Usage), AiError> {
        if self.model.is_empty() {
            return Err(AiError::Config("no model selected".into()));
        }
        let (path, body) = self.request_body(system, user, schema);
        let url = self.url(path)?;
        let mut builder = self.http.post(url.clone()).json(&body);
        if self.provider == AiProvider::Anthropic && self.uses_fallbacks() {
            builder = builder.header("anthropic-beta", ANTHROPIC_FALLBACK_BETA);
        }
        let request = builder
            .build()
            .map_err(|e| AiError::Config(e.without_url().to_string()))?;
        let reply = self.send(request).await?;
        match self.provider {
            AiProvider::Anthropic => parse_anthropic(&reply),
            AiProvider::Openai => parse_openai(&reply),
            AiProvider::Mistral => parse_mistral(&reply),
        }
    }

    /// Models the key gives access to, as reported by the provider. Also proves that
    /// the key and the endpoint work.
    pub async fn list_models(&self) -> Result<Vec<ModelInfo>, AiError> {
        let path = match self.provider {
            AiProvider::Anthropic => "v1/models?limit=1000",
            AiProvider::Openai | AiProvider::Mistral => "v1/models",
        };
        let request = self
            .http
            .get(self.url(path)?)
            .build()
            .map_err(|e| AiError::Config(e.without_url().to_string()))?;
        let reply = self.send(request).await?;
        Ok(parse_models(self.provider, &reply))
    }

    fn url(&self, path: &str) -> Result<Url, AiError> {
        self.base
            .join(path)
            .map_err(|e| AiError::Config(format!("cannot build the AI endpoint URL: {e}")))
    }

    fn uses_fallbacks(&self) -> bool {
        ANTHROPIC_FALLBACK_MODELS.contains(&self.model.as_str())
    }

    /// Endpoint path and JSON body of a completion request.
    fn request_body(&self, system: &str, user: &str, schema: &Value) -> (&'static str, Value) {
        let effort = self.effort.as_param();
        match self.provider {
            AiProvider::Anthropic => {
                let mut output = json!({ "format": { "type": "json_schema", "schema": schema } });
                if let Some(e) = effort {
                    set(&mut output, "effort", json!(e));
                }
                let mut body = json!({
                    "model": self.model,
                    "max_tokens": self.max_output_tokens,
                    "system": system,
                    "messages": [{ "role": "user", "content": user }],
                    "output_config": output,
                });
                if self.uses_fallbacks() {
                    set(&mut body, "fallbacks", json!("default"));
                }
                ("v1/messages", body)
            }
            AiProvider::Openai => {
                let mut body = json!({
                    "model": self.model,
                    "instructions": system,
                    "input": user,
                    "max_output_tokens": self.max_output_tokens,
                    "store": false,
                    "text": { "format": {
                        "type": "json_schema", "name": "finding_triage",
                        "schema": schema, "strict": true
                    } },
                });
                if let Some(e) = effort {
                    set(&mut body, "reasoning", json!({ "effort": e }));
                }
                ("v1/responses", body)
            }
            AiProvider::Mistral => {
                let mut body = json!({
                    "model": self.model,
                    "max_tokens": self.max_output_tokens,
                    "messages": [
                        { "role": "system", "content": system },
                        { "role": "user", "content": user }
                    ],
                    "response_format": { "type": "json_schema", "json_schema": {
                        "name": "finding_triage", "schema": schema, "strict": true
                    } },
                });
                if let Some(e) = effort {
                    set(&mut body, "reasoning_effort", json!(e));
                }
                ("v1/chat/completions", body)
            }
        }
    }

    /// Sends a request with bounded retries on 429 and 5xx, and parses the JSON reply.
    async fn send(&self, request: reqwest::Request) -> Result<Value, AiError> {
        let mut attempt = 0;
        loop {
            let req = request
                .try_clone()
                .ok_or_else(|| AiError::Config("request body cannot be retried".into()))?;
            let resp = self
                .http
                .execute(req)
                .await
                .map_err(|e| AiError::Transport(e.without_url().to_string()))?;
            let status = resp.status();
            if status.is_success() {
                let body = read_limited(resp).await?;
                return serde_json::from_slice(&body)
                    .map_err(|e| AiError::Decode(format!("invalid JSON from the provider: {e}")));
            }
            let retryable = status == StatusCode::TOO_MANY_REQUESTS || status.is_server_error();
            if !retryable || attempt >= MAX_RETRIES {
                return Err(error_from(resp).await);
            }
            let delay = retry_after(&resp).unwrap_or_else(|| {
                Duration::from_secs(2u64.saturating_pow(attempt + 1))
                    + Duration::from_millis(fastrand::u64(0..500))
            });
            tracing::warn!(
                provider = self.provider.as_str(),
                %status,
                attempt,
                "AI provider busy; retrying"
            );
            tokio::time::sleep(delay.min(MAX_BACKOFF)).await;
            attempt += 1;
        }
    }
}

/// Inserts `key` in a JSON object (no-op on anything else).
fn set(target: &mut Value, key: &str, value: Value) {
    if let Some(obj) = target.as_object_mut() {
        obj.insert(key.to_owned(), value);
    }
}

fn retry_after(resp: &Response) -> Option<Duration> {
    resp.headers()
        .get(header::RETRY_AFTER)?
        .to_str()
        .ok()?
        .trim()
        .parse::<u64>()
        .ok()
        .map(Duration::from_secs)
}

async fn error_from(resp: Response) -> AiError {
    let status = resp.status();
    if matches!(status, StatusCode::UNAUTHORIZED | StatusCode::FORBIDDEN) {
        return AiError::Auth(status.as_u16());
    }
    let body = read_limited(resp)
        .await
        .map(|b| String::from_utf8_lossy(&b).into_owned())
        .unwrap_or_default();
    // Providers wrap the reason in `error.message`, `message` or `detail`.
    let message = serde_json::from_str::<Value>(&body)
        .ok()
        .and_then(|v| {
            [
                v.pointer("/error/message"),
                v.get("message"),
                v.get("detail"),
            ]
            .into_iter()
            .flatten()
            .find_map(|m| {
                m.as_str()
                    .map(str::to_owned)
                    .or_else(|| Some(m.to_string()))
            })
        })
        .unwrap_or(body);
    AiError::Api {
        status: status.as_u16(),
        message: crate::clm::model::truncate_chars(message.trim(), MAX_ERROR_CHARS),
    }
}

async fn read_limited(mut resp: Response) -> Result<Vec<u8>, AiError> {
    let too_large = || AiError::Decode(format!("response larger than {MAX_RESPONSE_BYTES} bytes"));
    if resp
        .content_length()
        .is_some_and(|len| len > MAX_RESPONSE_BYTES as u64)
    {
        return Err(too_large());
    }
    let mut body = Vec::new();
    while let Some(chunk) = resp
        .chunk()
        .await
        .map_err(|e| AiError::Transport(e.without_url().to_string()))?
    {
        if body.len() + chunk.len() > MAX_RESPONSE_BYTES {
            return Err(too_large());
        }
        body.extend_from_slice(&chunk);
    }
    Ok(body)
}

fn usage(v: &Value, input: &str, output: &str) -> Usage {
    Usage {
        input_tokens: v.pointer(input).and_then(Value::as_u64),
        output_tokens: v.pointer(output).and_then(Value::as_u64),
    }
}

/// `content[]` text blocks of a Messages API reply.
fn parse_anthropic(v: &Value) -> Result<(String, Usage), AiError> {
    match v.get("stop_reason").and_then(Value::as_str) {
        Some("refusal") => {
            let category = v
                .pointer("/stop_details/category")
                .and_then(Value::as_str)
                .unwrap_or("unspecified");
            return Err(AiError::Refused(format!("category: {category}")));
        }
        Some("max_tokens") => {
            return Err(AiError::Incomplete(
                "the model reached max_output_tokens".into(),
            ));
        }
        _ => {}
    }
    let text: String = v
        .get("content")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter(|b| b.get("type").and_then(Value::as_str) == Some("text"))
        .filter_map(|b| b.get("text").and_then(Value::as_str))
        .collect();
    non_empty(
        text,
        usage(v, "/usage/input_tokens", "/usage/output_tokens"),
    )
}

/// `output[]` message items of a Responses API reply.
fn parse_openai(v: &Value) -> Result<(String, Usage), AiError> {
    if v.get("status").and_then(Value::as_str) == Some("incomplete") {
        let reason = v
            .pointer("/incomplete_details/reason")
            .and_then(Value::as_str)
            .unwrap_or("unknown");
        return Err(AiError::Incomplete(format!(
            "response incomplete: {reason}"
        )));
    }
    let mut text = String::new();
    for part in v
        .get("output")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter(|item| item.get("type").and_then(Value::as_str) == Some("message"))
        .filter_map(|item| item.get("content").and_then(Value::as_array))
        .flatten()
    {
        match part.get("type").and_then(Value::as_str) {
            Some("output_text") => {
                text.push_str(part.get("text").and_then(Value::as_str).unwrap_or_default());
            }
            Some("refusal") => {
                let why = part.get("refusal").and_then(Value::as_str).unwrap_or("");
                return Err(AiError::Refused(crate::clm::model::truncate_chars(
                    why, 200,
                )));
            }
            _ => {}
        }
    }
    non_empty(
        text,
        usage(v, "/usage/input_tokens", "/usage/output_tokens"),
    )
}

/// `choices[0].message.content` of a Chat Completions reply: a string, or chunks among
/// which only `text` ones are kept (reasoning chunks are dropped).
fn parse_mistral(v: &Value) -> Result<(String, Usage), AiError> {
    let choice = v.pointer("/choices/0").unwrap_or(&Value::Null);
    if choice.get("finish_reason").and_then(Value::as_str) == Some("length") {
        return Err(AiError::Incomplete(
            "the model reached max_output_tokens".into(),
        ));
    }
    let text = match choice.pointer("/message/content") {
        Some(Value::String(s)) => s.clone(),
        Some(Value::Array(chunks)) => chunks
            .iter()
            .filter(|c| c.get("type").and_then(Value::as_str) == Some("text"))
            .filter_map(|c| c.get("text").and_then(Value::as_str))
            .collect(),
        _ => String::new(),
    };
    non_empty(
        text,
        usage(v, "/usage/prompt_tokens", "/usage/completion_tokens"),
    )
}

fn non_empty(text: String, usage: Usage) -> Result<(String, Usage), AiError> {
    if text.trim().is_empty() {
        return Err(AiError::Decode("the model returned no text".into()));
    }
    Ok((text, usage))
}

/// Keeps the chat models of a `/v1/models` listing, sorted, bounded.
fn parse_models(provider: AiProvider, v: &Value) -> Vec<ModelInfo> {
    let mut models: Vec<ModelInfo> = v
        .get("data")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter(|m| match provider {
            AiProvider::Anthropic => true,
            AiProvider::Mistral => m
                .pointer("/capabilities/completion_chat")
                .and_then(Value::as_bool)
                .unwrap_or(true),
            AiProvider::Openai => m
                .get("id")
                .and_then(Value::as_str)
                .is_some_and(is_openai_text_model),
        })
        .filter_map(|m| {
            let id = m.get("id")?.as_str()?;
            if !crate::config::is_valid_model(id) || id.is_empty() {
                return None;
            }
            let label = m
                .get("display_name")
                .or_else(|| m.get("name"))
                .and_then(Value::as_str)
                .filter(|l| !l.is_empty() && *l != id)
                .map_or_else(
                    || id.to_owned(),
                    |l| crate::clm::model::truncate_chars(l, 80),
                );
            Some(ModelInfo {
                id: id.to_owned(),
                label,
            })
        })
        .take(MAX_MODELS)
        .collect();
    models.sort_by(|a, b| a.id.cmp(&b.id));
    models.dedup_by(|a, b| a.id == b.id);
    models
}

/// `OpenAI` lists every model (embeddings, audio, images...): keep the text ones.
fn is_openai_text_model(id: &str) -> bool {
    let text_family = id.starts_with("gpt-")
        || id.starts_with("chatgpt-")
        || (id.starts_with('o') && id.chars().nth(1).is_some_and(|c| c.is_ascii_digit()));
    let excluded = [
        "audio",
        "realtime",
        "tts",
        "transcribe",
        "image",
        "embedding",
        "search",
        "moderation",
        "instruct",
    ];
    text_family && !excluded.iter().any(|x| id.contains(x))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn client(provider: AiProvider, model: &str, effort: AiEffort) -> AiClient {
        let mut cfg = AiConfig::template(provider);
        model.clone_into(&mut cfg.model);
        cfg.effort = effort;
        AiClient::new(&cfg, &SecretString::from("k")).unwrap()
    }

    #[test]
    fn request_bodies_follow_each_provider() {
        let schema = json!({"type": "object"});
        let (path, body) = client(AiProvider::Anthropic, "claude-opus-5-5", AiEffort::High)
            .request_body("sys", "usr", &schema);
        assert_eq!(path, "v1/messages");
        assert_eq!(body["output_config"]["effort"], "high");
        assert_eq!(body["output_config"]["format"]["type"], "json_schema");
        assert_eq!(body["system"], "sys");
        assert_eq!(body["fallbacks"], "default");
        assert!(body.get("thinking").is_none() && body.get("temperature").is_none());

        let (_, body) = client(AiProvider::Anthropic, "claude-haiku-4-5", AiEffort::Default)
            .request_body("sys", "usr", &schema);
        assert!(body["output_config"].get("effort").is_none());
        assert!(body.get("fallbacks").is_none());

        let (path, body) =
            client(AiProvider::Openai, "gpt-x", AiEffort::Low).request_body("sys", "usr", &schema);
        assert_eq!(path, "v1/responses");
        assert_eq!(body["reasoning"]["effort"], "low");
        assert_eq!(body["store"], false);
        assert_eq!(body["text"]["format"]["strict"], true);
        assert_eq!(body["instructions"], "sys");

        let (path, body) = client(
            AiProvider::Mistral,
            "mistral-medium-latest",
            AiEffort::Medium,
        )
        .request_body("sys", "usr", &schema);
        assert_eq!(path, "v1/chat/completions");
        assert_eq!(body["reasoning_effort"], "medium");
        assert_eq!(body["response_format"]["json_schema"]["schema"], schema);
        assert_eq!(body["messages"][0]["role"], "system");
    }

    #[test]
    fn replies_are_read_per_provider() {
        let (text, usage) = parse_anthropic(&json!({
            "stop_reason": "end_turn",
            "content": [{"type": "thinking", "thinking": ""}, {"type": "text", "text": "{\"a\":1}"}],
            "usage": {"input_tokens": 10, "output_tokens": 5}
        }))
        .unwrap();
        assert_eq!(text, "{\"a\":1}");
        assert_eq!(usage.output_tokens, Some(5));
        assert!(matches!(
            parse_anthropic(&json!({"stop_reason": "refusal", "stop_details": {"category": "cyber"}})),
            Err(AiError::Refused(c)) if c.contains("cyber")
        ));
        assert!(matches!(
            parse_anthropic(&json!({"stop_reason": "max_tokens", "content": []})),
            Err(AiError::Incomplete(_))
        ));

        let (text, _) = parse_openai(&json!({
            "status": "completed",
            "output": [
                {"type": "reasoning", "summary": []},
                {"type": "message", "content": [{"type": "output_text", "text": "{}"}]}
            ]
        }))
        .unwrap();
        assert_eq!(text, "{}");
        assert!(matches!(
            parse_openai(
                &json!({"output": [{"type": "message", "content": [{"type": "refusal", "refusal": "no"}]}]})
            ),
            Err(AiError::Refused(_))
        ));
        assert!(matches!(
            parse_openai(
                &json!({"status": "incomplete", "incomplete_details": {"reason": "max_output_tokens"}})
            ),
            Err(AiError::Incomplete(_))
        ));

        let (text, usage) = parse_mistral(&json!({
            "choices": [{"finish_reason": "stop", "message": {"content": [
                {"type": "thinking", "thinking": [{"type": "text", "text": "hmm"}]},
                {"type": "text", "text": "{\"b\":2}"}
            ]}}],
            "usage": {"prompt_tokens": 7, "completion_tokens": 3}
        }))
        .unwrap();
        assert_eq!(text, "{\"b\":2}");
        assert_eq!(usage.input_tokens, Some(7));
        assert!(parse_mistral(&json!({"choices": [{"message": {"content": ""}}]})).is_err());
    }

    #[test]
    fn model_listings_keep_chat_models() {
        let openai = parse_models(
            AiProvider::Openai,
            &json!({"data": [
                {"id": "gpt-b"}, {"id": "o9-mini"}, {"id": "text-embedding-3-large"},
                {"id": "gpt-x-audio-preview"}, {"id": "dall-e-3"}, {"id": "gpt-a"}, {"id": "bad id"}
            ]}),
        );
        let ids: Vec<&str> = openai.iter().map(|m| m.id.as_str()).collect();
        assert_eq!(ids, ["gpt-a", "gpt-b", "o9-mini"]);

        let mistral = parse_models(
            AiProvider::Mistral,
            &json!({"data": [
                {"id": "mistral-embed", "capabilities": {"completion_chat": false}},
                {"id": "mistral-medium-latest", "capabilities": {"completion_chat": true}}
            ]}),
        );
        assert_eq!(mistral.len(), 1);

        let anthropic = parse_models(
            AiProvider::Anthropic,
            &json!({"data": [{"id": "claude-opus-5-5", "display_name": "Claude Opus 5.5"}]}),
        );
        assert_eq!(anthropic[0].label, "Claude Opus 5.5");
    }

    #[test]
    fn plain_http_endpoints_are_refused() {
        let mut cfg = AiConfig::template(AiProvider::Openai);
        cfg.base_url = Some("http://proxy.example.test".into());
        assert!(matches!(
            AiClient::new(&cfg, &SecretString::from("k")),
            Err(AiError::Config(_))
        ));
    }
}
