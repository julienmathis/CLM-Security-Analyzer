//! Request and response types of the log search endpoint, plus helpers to read
//! log documents.

use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::timeutil::normalize_epoch_secs;

/// Maximum number of hits per search request (API limit).
pub const MAX_HITS_PER_PAGE: u32 = 1000;
/// Maximum number of groups returned by a `custom` / `service_name` aggregation.
pub const MAX_AGGREGATION_GROUPS: usize = 20;
/// Maximum number of curve points per aggregation (API limit on `targetResolution`).
pub const MAX_CURVE_POINTS: i64 = 50_000;

/// Body of `POST /v1/orgs/{org}/logs/search`.
#[derive(Debug, Serialize)]
pub struct SearchRequest<'a> {
    pub query: &'a str,
    /// Unix seconds, inclusive.
    pub start: i64,
    /// Unix seconds.
    pub end: i64,
    pub max_hits: u32,
    #[serde(skip_serializing_if = "is_zero")]
    pub start_offset: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub aggregation: Option<Aggregation>,
}

#[allow(clippy::trivially_copy_pass_by_ref)] // signature imposed by serde
fn is_zero(v: &u64) -> bool {
    *v == 0
}

/// Time-series aggregation computed server-side alongside the hits.
#[derive(Debug, Clone, Serialize)]
pub struct Aggregation {
    #[serde(rename = "aggregationType")]
    pub aggregation_type: AggregationType,
    #[serde(rename = "targetResolution")]
    pub target_resolution: u32,
    /// Bucket width in seconds.
    pub interval: u64,
}

impl Aggregation {
    /// Builds an aggregation with buckets of `interval` seconds over `[start, end)`.
    #[must_use]
    pub fn new(aggregation_type: AggregationType, start: i64, end: i64, interval: i64) -> Self {
        let interval = interval.max(1);
        let points = ((end - start) / interval).clamp(10, MAX_CURVE_POINTS);
        Self {
            aggregation_type,
            target_resolution: u32::try_from(points).unwrap_or(300),
            interval: u64::try_from(interval).unwrap_or(1),
        }
    }
}

/// Aggregation strategies offered by the API.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum AggregationType {
    /// Total count over time.
    Count,
    /// Count per value of an arbitrary field (top 20 values).
    Custom { field: String },
}

/// Response of the log search endpoint.
#[derive(Debug, Deserialize)]
pub struct SearchResponse {
    /// Matching documents. Typed as a bare object in the `OpenAPI` spec, so the shape is
    /// handled defensively by [`SearchResponse::documents`].
    #[serde(default)]
    pub hits: Value,
    /// Total number of documents matching the query in the window.
    pub num_hits: u64,
    #[serde(default)]
    pub curves: Vec<Curve>,
}

impl SearchResponse {
    /// The returned log documents, whatever the envelope: a bare array, an object
    /// wrapping a `hits` array, or an object keyed by document id.
    #[must_use]
    pub fn documents(&self) -> Vec<&Value> {
        match &self.hits {
            Value::Array(items) => items.iter().collect(),
            Value::Object(map) => match map.get("hits") {
                Some(Value::Array(items)) => items.iter().collect(),
                _ => map.values().filter(|v| v.is_object()).collect(),
            },
            _ => Vec::new(),
        }
    }
}

/// One aggregated time series.
#[derive(Debug, Clone, Deserialize)]
pub struct Curve {
    pub metric: String,
    pub times: Vec<i64>,
    pub data: Vec<f64>,
    /// Group attributes. CLM sends a list of `[name, value]` pairs (`[]` when there is
    /// no group); an object is accepted too.
    #[serde(default, deserialize_with = "attributes_from_pairs")]
    pub attributes: serde_json::Map<String, Value>,
}

/// Reads curve attributes sent either as `[[name, value], ...]` or as an object. Entries
/// of any other shape are ignored rather than failing the whole response.
fn attributes_from_pairs<'de, D>(de: D) -> Result<serde_json::Map<String, Value>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    Ok(match Value::deserialize(de)? {
        Value::Object(map) => map,
        Value::Array(items) => items
            .into_iter()
            .filter_map(|item| match item {
                Value::Array(pair) => {
                    let mut pair = pair.into_iter();
                    match (pair.next(), pair.next(), pair.next()) {
                        (Some(Value::String(name)), Some(value), None) => Some((name, value)),
                        _ => None,
                    }
                }
                _ => None,
            })
            .collect(),
        _ => serde_json::Map::new(),
    })
}

impl Curve {
    /// `(unix_seconds, value)` pairs.
    pub fn points(&self) -> impl Iterator<Item = (i64, f64)> + '_ {
        self.times
            .iter()
            .zip(&self.data)
            .map(|(t, v)| (normalize_epoch_secs(*t), *v))
    }

    /// Value of the grouping field for this curve.
    ///
    /// The spec does not name the attribute carrying the group value, so the field name
    /// is tried first, then any scalar attribute, then the metric name.
    #[must_use]
    pub fn group_label(&self, field: &str) -> String {
        self.attributes
            .get(field)
            .and_then(scalar_to_string)
            .or_else(|| self.attributes.values().find_map(scalar_to_string))
            .unwrap_or_else(|| self.metric.clone())
    }
}

/// Maximum length kept for a value extracted from a log document.
pub const MAX_VALUE_LEN: usize = 256;

/// Resolves a dotted path in a log document.
///
/// OpenTelemetry attributes may be stored nested (`{"host":{"name":"a"}}`) or as
/// flattened keys containing dots (`{"host.name":"a"}`); both are accepted, longest key
/// first. Paths are bounded by [`super::query::MAX_FIELD_SEGMENTS`], which bounds the
/// search on adversarial documents.
#[must_use]
pub fn lookup<'a>(doc: &'a Value, path: &str) -> Option<&'a Value> {
    let segments: Vec<&str> = path.split('.').collect();
    if segments.len() > super::query::MAX_FIELD_SEGMENTS {
        return None;
    }
    lookup_segments(doc, &segments)
}

fn lookup_segments<'a>(doc: &'a Value, segments: &[&str]) -> Option<&'a Value> {
    if segments.is_empty() {
        return Some(doc);
    }
    let object = doc.as_object()?;
    (1..=segments.len()).rev().find_map(|take| {
        let (head, rest) = segments.split_at(take);
        object
            .get(&head.join("."))
            .and_then(|child| lookup_segments(child, rest))
    })
}

/// Scalar JSON value as a bounded string; arrays, objects and null give `None`.
#[must_use]
pub fn scalar_to_string(v: &Value) -> Option<String> {
    let s = match v {
        Value::String(s) => s.clone(),
        Value::Number(n) => n.to_string(),
        Value::Bool(b) => b.to_string(),
        _ => return None,
    };
    Some(truncate_chars(&s, MAX_VALUE_LEN))
}

/// Truncates on a character boundary, appending `…` when something was cut.
#[must_use]
pub fn truncate_chars(s: &str, max_chars: usize) -> String {
    match s.char_indices().nth(max_chars) {
        Some((idx, _)) => format!("{}…", s.get(..idx).unwrap_or_default()),
        None => s.to_owned(),
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    #[test]
    fn aggregation_serialises_like_the_spec() {
        let agg = Aggregation::new(
            AggregationType::Custom {
                field: "attributes.http.method".into(),
            },
            0,
            3600,
            300,
        );
        let v = serde_json::to_value(&agg).unwrap();
        assert_eq!(
            v,
            json!({"aggregationType": {"custom": {"field": "attributes.http.method"}},
                   "targetResolution": 12, "interval": 300})
        );
        let v = serde_json::to_value(Aggregation::new(AggregationType::Count, 0, 60, 60)).unwrap();
        assert_eq!(v["aggregationType"], json!("count"));
        assert_eq!(v["targetResolution"], json!(10));
    }

    #[test]
    fn search_request_omits_defaults() {
        let req = SearchRequest {
            query: "q",
            start: 1,
            end: 2,
            max_hits: 0,
            start_offset: 0,
            aggregation: None,
        };
        let v = serde_json::to_value(&req).unwrap();
        assert_eq!(
            v,
            json!({"query": "q", "start": 1, "end": 2, "max_hits": 0})
        );
    }

    #[test]
    fn documents_accepts_several_envelopes() {
        for hits in [
            json!([{"a": 1}, {"a": 2}]),
            json!({"hits": [{"a": 1}, {"a": 2}]}),
            json!({"id1": {"a": 1}, "id2": {"a": 2}}),
        ] {
            let resp = SearchResponse {
                hits,
                num_hits: 2,
                curves: vec![],
            };
            assert_eq!(resp.documents().len(), 2);
        }
    }

    #[test]
    fn lookup_nested_and_flattened() {
        let doc = json!({
            "resource_attributes": {"host.name": "web-01"},
            "attributes": {"user": {"name": "alice"}},
            "body": {"message": "hello"}
        });
        assert_eq!(
            lookup(&doc, "resource_attributes.host.name"),
            Some(&json!("web-01"))
        );
        assert_eq!(lookup(&doc, "attributes.user.name"), Some(&json!("alice")));
        assert_eq!(lookup(&doc, "body.message"), Some(&json!("hello")));
        assert_eq!(lookup(&doc, "body.missing"), None);
    }

    #[test]
    fn curves_parse_the_attribute_shapes_clm_returns() {
        let resp: SearchResponse = serde_json::from_value(json!({
            "hits": [], "num_hits": 3,
            "curves": [
                {"metric": "log count", "times": [1_796_677_500_000_i64], "data": [1.0],
                 "attributes": []},
                {"metric": "count by resource_attributes.host.name",
                 "times": [1_796_677_500_000_i64], "data": [2.0],
                 "attributes": [["resource_attributes.host.name", "web-01"]]},
                {"metric": "m", "times": [], "data": [], "attributes": {"service_name": "api"}},
                {"metric": "m", "times": [], "data": [], "attributes": [["a"], 3, ["b", 1, 2]]}
            ]
        }))
        .unwrap();
        assert!(resp.curves[0].attributes.is_empty());
        assert_eq!(
            resp.curves[1].group_label("resource_attributes.host.name"),
            "web-01"
        );
        assert_eq!(resp.curves[2].group_label("service_name"), "api");
        assert!(resp.curves[3].attributes.is_empty());
        assert_eq!(resp.curves[1].points().next(), Some((1_796_677_500, 2.0)));
    }

    #[test]
    fn group_label_fallbacks() {
        let curve = |attrs: Value| Curve {
            metric: "count".into(),
            times: vec![],
            data: vec![],
            attributes: attrs.as_object().cloned().unwrap_or_default(),
        };
        assert_eq!(
            curve(json!({"service_name": "api"})).group_label("service_name"),
            "api"
        );
        assert_eq!(
            curve(json!({"group": "api"})).group_label("service_name"),
            "api"
        );
        assert_eq!(curve(json!({})).group_label("service_name"), "count");
    }

    #[test]
    fn truncate_respects_char_boundaries() {
        assert_eq!(truncate_chars("héllo", 2), "hé…");
        assert_eq!(truncate_chars("abc", 5), "abc");
    }
}
