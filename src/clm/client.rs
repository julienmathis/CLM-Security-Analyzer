use std::sync::Arc;
use std::time::Duration;

use reqwest::header::{self, HeaderMap, HeaderValue};
use reqwest::{Client, Response, StatusCode, Url};
use secrecy::{ExposeSecret, SecretString};
use serde_json::Value;
use tokio::sync::Semaphore;

use super::model::{MAX_HITS_PER_PAGE, SearchRequest, SearchResponse};
use crate::config::{ClmConfig, is_valid_org};
use crate::metrics::Metrics;

/// Responses larger than this are rejected (protects memory against a runaway reply).
const MAX_RESPONSE_BYTES: usize = 64 * 1024 * 1024;
/// Error bodies are truncated to this length before being logged.
const MAX_ERROR_BODY_CHARS: usize = 512;
/// Upper bound on any single backoff sleep.
const MAX_BACKOFF: Duration = Duration::from_secs(60);
/// Pagination stops past this offset, whatever the caller asked for.
const MAX_OFFSET: u64 = 10_000;

/// Errors returned by the CLM client.
#[derive(Debug, thiserror::Error)]
pub enum ClmError {
    #[error("HTTP transport error: {0}")]
    Transport(#[from] reqwest::Error),
    #[error("CLM API rejected the credentials ({0}): check the API key, its role and the org")]
    Auth(StatusCode),
    #[error("CLM API returned {status} on {endpoint}: {body}")]
    Api {
        status: StatusCode,
        endpoint: &'static str,
        body: String,
    },
    #[error("invalid response from the CLM API on {endpoint}: {reason}")]
    Decode {
        endpoint: &'static str,
        reason: String,
    },
    #[error("invalid CLM client configuration: {0}")]
    Config(String),
}

/// Documents fetched across several pages.
#[derive(Debug)]
pub struct DocumentPage {
    pub documents: Vec<Value>,
    /// Total number of matches reported by the API.
    pub total: u64,
    /// `true` when matches were left unread because of the document cap.
    pub truncated: bool,
}

/// Thin, retrying client over the CLM REST API.
///
/// The API key is only held inside the default headers, flagged as sensitive so it never
/// appears in `Debug` output.
#[derive(Debug, Clone)]
pub struct ClmClient {
    http: Client,
    search_url: Url,
    fields_url: Url,
    semaphore: Arc<Semaphore>,
    max_retries: u32,
    metrics: Arc<Metrics>,
}

impl ClmClient {
    /// Builds a client from the configuration and an API key.
    pub fn new(
        cfg: &ClmConfig,
        api_key: &SecretString,
        metrics: Arc<Metrics>,
    ) -> Result<Self, ClmError> {
        if !is_valid_org(&cfg.org) {
            return Err(ClmError::Config("invalid organization id".into()));
        }
        let mut base = Url::parse(&cfg.base_url)
            .map_err(|e| ClmError::Config(format!("invalid base_url: {e}")))?;
        if !base.path().ends_with('/') {
            base.set_path(&format!("{}/", base.path()));
        }
        // `org` is validated against ^[a-zA-Z0-9-_]{1,50}$, so it is safe in a path.
        let join = |path: String| {
            base.join(&path)
                .map_err(|e| ClmError::Config(format!("cannot build endpoint URL: {e}")))
        };
        let search_url = join(format!("v1/orgs/{}/logs/search", cfg.org))?;
        let fields_url = join(format!("v1/orgs/{}/logs/fields/capabilities", cfg.org))?;

        let mut key = HeaderValue::from_str(api_key.expose_secret())
            .map_err(|_| ClmError::Config("API key contains invalid characters".into()))?;
        key.set_sensitive(true);
        let mut headers = HeaderMap::new();
        headers.insert("X-Api-Key", key);
        headers.insert(header::ACCEPT, HeaderValue::from_static("application/json"));

        let http = Client::builder()
            .user_agent(concat!("clm-security-analyzer/", env!("CARGO_PKG_VERSION")))
            .default_headers(headers)
            .timeout(cfg.timeout)
            .connect_timeout(Duration::from_secs(10))
            .https_only(!cfg.allow_insecure_http)
            .redirect(reqwest::redirect::Policy::none())
            .build()?;

        Ok(Self {
            http,
            search_url,
            fields_url,
            semaphore: Arc::new(Semaphore::new(cfg.max_concurrency.max(1))),
            max_retries: cfg.max_retries,
            metrics,
        })
    }

    /// `POST /v1/orgs/{org}/logs/search`.
    pub async fn search(&self, req: &SearchRequest<'_>) -> Result<SearchResponse, ClmError> {
        const ENDPOINT: &str = "logs/search";
        let body = self
            .send_with_retry(ENDPOINT, || {
                self.http.post(self.search_url.clone()).json(req)
            })
            .await?;
        serde_json::from_slice(&body).map_err(|e| ClmError::Decode {
            endpoint: ENDPOINT,
            reason: e.to_string(),
        })
    }

    /// Fetches up to `max_docs` documents matching `query` in `[start, end)`, page by page.
    pub async fn search_documents(
        &self,
        query: &str,
        start: i64,
        end: i64,
        max_docs: usize,
    ) -> Result<DocumentPage, ClmError> {
        let mut documents = Vec::new();
        let mut offset: u64 = 0;
        let mut total = 0;
        loop {
            let remaining = max_docs.saturating_sub(documents.len());
            let page_size = u32::try_from(remaining)
                .unwrap_or(MAX_HITS_PER_PAGE)
                .min(MAX_HITS_PER_PAGE);
            if page_size == 0 || offset >= MAX_OFFSET {
                break;
            }
            let resp = self
                .search(&SearchRequest {
                    query,
                    start,
                    end,
                    max_hits: page_size,
                    start_offset: offset,
                    aggregation: None,
                })
                .await?;
            total = resp.num_hits;
            let page: Vec<Value> = resp.documents().into_iter().cloned().collect();
            let fetched = page.len() as u64;
            documents.extend(page);
            offset += fetched;
            if fetched < u64::from(page_size) || offset >= total {
                break;
            }
        }
        let truncated = (documents.len() as u64) < total;
        Ok(DocumentPage {
            documents,
            total,
            truncated,
        })
    }

    /// `GET /v1/orgs/{org}/logs/fields/capabilities`, returned verbatim.
    pub async fn field_capabilities(&self, fields: Option<&str>) -> Result<Value, ClmError> {
        const ENDPOINT: &str = "logs/fields/capabilities";
        let body = self
            .send_with_retry(ENDPOINT, || {
                let req = self.http.get(self.fields_url.clone());
                match fields {
                    Some(f) => req.query(&[("fields", f)]),
                    None => req,
                }
            })
            .await?;
        serde_json::from_slice(&body).map_err(|e| ClmError::Decode {
            endpoint: ENDPOINT,
            reason: e.to_string(),
        })
    }

    /// Sends a request, retrying on 429, 5xx, timeouts and connection failures with
    /// exponential backoff and jitter. Authentication errors are never retried.
    async fn send_with_retry<F>(
        &self,
        endpoint: &'static str,
        build: F,
    ) -> Result<Vec<u8>, ClmError>
    where
        F: Fn() -> reqwest::RequestBuilder,
    {
        let mut attempt: u32 = 0;
        loop {
            let outcome = {
                let _permit = self
                    .semaphore
                    .acquire()
                    .await
                    .map_err(|_| ClmError::Config("client is shut down".into()))?;
                Metrics::inc(&self.metrics.api_requests);
                build().send().await
            };
            let retry_after = match outcome {
                Ok(resp) if resp.status().is_success() => {
                    return read_limited(resp, endpoint).await;
                }
                Ok(resp) => {
                    let status = resp.status();
                    let retryable =
                        status == StatusCode::TOO_MANY_REQUESTS || status.is_server_error();
                    if !retryable || attempt >= self.max_retries {
                        Metrics::inc(&self.metrics.api_errors);
                        return Err(error_from_response(resp, endpoint).await);
                    }
                    parse_retry_after(&resp)
                }
                Err(err) => {
                    let retryable = err.is_timeout() || err.is_connect();
                    if !retryable || attempt >= self.max_retries {
                        Metrics::inc(&self.metrics.api_errors);
                        return Err(ClmError::Transport(err));
                    }
                    None
                }
            };
            Metrics::inc(&self.metrics.api_retries);
            let delay = retry_after.unwrap_or_else(|| backoff(attempt));
            tracing::warn!(
                endpoint,
                attempt,
                delay_ms = delay.as_millis() as u64,
                "retrying CLM API call"
            );
            tokio::time::sleep(delay).await;
            attempt += 1;
        }
    }
}

/// Exponential backoff: 500 ms, 1 s, 2 s... plus up to 250 ms of jitter, capped.
fn backoff(attempt: u32) -> Duration {
    let base = Duration::from_millis(500).saturating_mul(2u32.saturating_pow(attempt));
    (base + Duration::from_millis(fastrand::u64(0..250))).min(MAX_BACKOFF)
}

fn parse_retry_after(resp: &Response) -> Option<Duration> {
    resp.headers()
        .get(header::RETRY_AFTER)?
        .to_str()
        .ok()?
        .trim()
        .parse::<u64>()
        .ok()
        .map(|s| Duration::from_secs(s).min(MAX_BACKOFF))
}

async fn error_from_response(resp: Response, endpoint: &'static str) -> ClmError {
    let status = resp.status();
    if matches!(status, StatusCode::UNAUTHORIZED | StatusCode::FORBIDDEN) {
        return ClmError::Auth(status);
    }
    let body = read_limited(resp, endpoint)
        .await
        .map(|b| String::from_utf8_lossy(&b).into_owned())
        .unwrap_or_default();
    ClmError::Api {
        status,
        endpoint,
        body: super::model::truncate_chars(&body, MAX_ERROR_BODY_CHARS),
    }
}

/// Reads a body, refusing anything above [`MAX_RESPONSE_BYTES`].
async fn read_limited(mut resp: Response, endpoint: &'static str) -> Result<Vec<u8>, ClmError> {
    let too_large = || ClmError::Decode {
        endpoint,
        reason: format!("response larger than {MAX_RESPONSE_BYTES} bytes"),
    };
    if resp
        .content_length()
        .is_some_and(|len| len > MAX_RESPONSE_BYTES as u64)
    {
        return Err(too_large());
    }
    let mut body = Vec::new();
    while let Some(chunk) = resp.chunk().await? {
        if body.len() + chunk.len() > MAX_RESPONSE_BYTES {
            return Err(too_large());
        }
        body.extend_from_slice(&chunk);
    }
    Ok(body)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn backoff_grows_and_is_capped() {
        assert!(backoff(0) < Duration::from_secs(1));
        assert!(backoff(3) >= Duration::from_secs(4));
        assert_eq!(backoff(30), MAX_BACKOFF);
    }
}
