//! Deviation from a learned, optionally seasonal, baseline.

use std::collections::BTreeSet;

use super::{
    Context, DetectError, RunInfo, Window, aggregation_type, empty_buckets, grouped_series,
};
use crate::clm::model::{Aggregation, MAX_AGGREGATION_GROUPS, SearchRequest};
use crate::finding::{Finding, FindingDraft, FindingKind};
use crate::rules::{AnomalyParams, Direction, Rule};
use crate::stats::{RobustBaseline, seasonal_samples};
use crate::store::SeriesPoint;
use crate::timeutil::secs;

/// Fallback window when there is not enough seasonal history.
const RECENT_FALLBACK_SECS: i64 = 86_400;
/// Neighbouring buckets accepted around a seasonal slot.
const SEASONAL_TOLERANCE: i64 = 1;

pub(super) async fn run(
    rule: &Rule,
    p: &AnomalyParams,
    window: Window,
    info: RunInfo,
    ctx: Context<'_>,
) -> Result<Vec<Finding>, DetectError> {
    let bucket = secs(p.bucket);
    let lookback = secs(p.lookback);

    // On the first run, pull the whole lookback at once: the baseline is usable
    // immediately instead of after weeks of learning.
    let fetch_start = if info.bootstrap {
        window.end - lookback
    } else {
        window.start
    };
    let resp = ctx
        .client
        .search(&SearchRequest {
            query: &rule.query,
            start: fetch_start,
            end: window.end,
            max_hits: 0,
            start_offset: 0,
            aggregation: Some(Aggregation::new(
                aggregation_type(rule),
                fetch_start,
                window.end,
                bucket,
            )),
        })
        .await?;
    let fetched = grouped_series(&resp, rule, fetch_start, window.end, bucket);

    let mut points: Vec<SeriesPoint> = fetched
        .iter()
        .flat_map(|(group, series)| {
            let key = group.clone().unwrap_or_default();
            series.iter().map(move |(ts, v)| SeriesPoint {
                group: key.clone(),
                bucket_start: *ts,
                value: *v,
            })
        })
        .collect();

    // A known group absent from an untruncated grouped response logged nothing:
    // record zeros so that drops are detectable.
    if rule.group_by.is_some() && fetched.len() < MAX_AGGREGATION_GROUPS {
        let returned: BTreeSet<String> = fetched.keys().flatten().cloned().collect();
        let known = ctx
            .store
            .series(&rule.id, window.start - lookback, window.start)
            .await?;
        for group in known.keys().filter(|g| !returned.contains(*g)) {
            points.extend(
                empty_buckets(window.start, window.end, bucket)
                    .into_keys()
                    .map(|ts| SeriesPoint {
                        group: group.clone(),
                        bucket_start: ts,
                        value: 0.0,
                    }),
            );
        }
    }
    ctx.store.upsert_series(&rule.id, points).await?;

    let history = ctx
        .store
        .series(&rule.id, window.start - lookback, window.end)
        .await?;
    let mut findings = Vec::new();
    for (group, series) in &history {
        let first_new = series.partition_point(|(ts, _)| *ts < window.start);
        for (idx, (ts, x)) in series.iter().enumerate().skip(first_new) {
            let past = series.get(..idx).unwrap_or_default();
            let Some(hit) = evaluate_bucket(past, *ts, *x, p) else {
                continue;
            };
            let group = (!group.is_empty()).then(|| group.clone());
            let scope = group
                .as_deref()
                .map(|g| format!(" for {g}"))
                .unwrap_or_default();
            let draft = FindingDraft {
                kind: FindingKind::Anomaly,
                summary: format!(
                    "{} of matching logs{scope}: {x} in {} vs ~{:.1} expected (z={:.1}, {} samples)",
                    if hit.z > 0.0 { "spike" } else { "drop" },
                    crate::duration::format(p.bucket),
                    hit.baseline.median,
                    hit.z,
                    hit.baseline.samples,
                ),
                group,
                window_start: *ts,
                window_end: ts + bucket,
                observed: Some(*x),
                expected: Some(hit.baseline.median),
                score: Some(hit.z),
            };
            findings.push(Finding::new(rule, draft, ctx.now));
        }
    }
    Ok(findings)
}

/// An anomalous bucket.
#[derive(Debug, Clone, Copy, PartialEq)]
struct AnomalyHit {
    baseline: RobustBaseline,
    z: f64,
}

/// Scores bucket `ts` (value `x`) against `past`, the group's earlier buckets.
fn evaluate_bucket(past: &[(i64, f64)], ts: i64, x: f64, p: &AnomalyParams) -> Option<AnomalyHit> {
    let bucket = secs(p.bucket);
    let lookback = secs(p.lookback);
    let past: Vec<(i64, f64)> = past
        .iter()
        .copied()
        .filter(|(t, _)| *t >= ts - lookback && *t < ts)
        .collect();

    let mut samples = p.seasonality.period_secs().map_or_else(
        || past.iter().map(|(_, v)| *v).collect(),
        |period| seasonal_samples(&past, ts, period, bucket, SEASONAL_TOLERANCE),
    );
    if samples.len() < p.min_samples {
        samples = past
            .iter()
            .filter(|(t, _)| *t >= ts - RECENT_FALLBACK_SECS)
            .map(|(_, v)| *v)
            .collect();
    }
    if samples.len() < p.min_samples {
        return None;
    }
    let baseline = RobustBaseline::from_samples(&samples)?;
    let z = baseline.z_score(x);
    let spike = matches!(p.direction, Direction::Up | Direction::Both)
        && x >= p.min_count
        && z >= p.sensitivity;
    let drop = matches!(p.direction, Direction::Down | Direction::Both)
        && baseline.median >= p.min_count
        && z <= -p.sensitivity
        && p.max_ratio.is_none_or(|r| x <= r * baseline.median);
    (spike || drop).then_some(AnomalyHit { baseline, z })
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use super::*;
    use crate::rules::Seasonality;

    fn params(direction: Direction, seasonality: Seasonality) -> AnomalyParams {
        AnomalyParams {
            bucket: Duration::from_secs(300),
            lookback: Duration::from_secs(14 * 86_400),
            seasonality,
            sensitivity: 4.0,
            direction,
            min_count: 10.0,
            max_ratio: None,
            min_samples: 8,
        }
    }

    /// Two weeks of 5-minute buckets: ~100 logs during the day, ~10 at night.
    fn diurnal_history(until: i64) -> Vec<(i64, f64)> {
        (0..until)
            .step_by(300)
            .map(|t| {
                let hour = (t % 86_400) / 3600;
                let jitter = ((t / 300) % 5) as f64;
                (
                    t,
                    if (8..20).contains(&hour) {
                        100.0 + jitter
                    } else {
                        10.0 + jitter
                    },
                )
            })
            .collect()
    }

    #[test]
    fn spike_is_detected_and_normal_value_is_not() {
        let now = 14 * 86_400 + 10 * 3600; // 10:00, daytime
        let past = diurnal_history(now);
        let p = params(Direction::Up, Seasonality::Daily);
        assert!(evaluate_bucket(&past, now, 103.0, &p).is_none());
        let hit = evaluate_bucket(&past, now, 400.0, &p).unwrap();
        assert!(hit.z > 4.0);
    }

    #[test]
    fn seasonality_avoids_night_vs_day_false_positive() {
        let now = 14 * 86_400 + 10 * 3600;
        let past = diurnal_history(now);
        // 100 logs at 10:00 is normal for a daily-seasonal baseline...
        assert!(
            evaluate_bucket(
                &past,
                now,
                100.0,
                &params(Direction::Up, Seasonality::Daily)
            )
            .is_none()
        );
        // ...and the night baseline would have flagged it.
        let night = 14 * 86_400 + 3 * 3600;
        assert!(
            evaluate_bucket(
                &past,
                night,
                100.0,
                &params(Direction::Up, Seasonality::Daily)
            )
            .is_some()
        );
    }

    #[test]
    fn drop_to_zero_is_detected_only_when_asked() {
        let now = 14 * 86_400 + 10 * 3600;
        let past = diurnal_history(now);
        assert!(
            evaluate_bucket(&past, now, 0.0, &params(Direction::Up, Seasonality::Daily)).is_none()
        );
        let hit = evaluate_bucket(
            &past,
            now,
            0.0,
            &params(Direction::Down, Seasonality::Daily),
        )
        .unwrap();
        assert!(hit.z < -4.0);
    }

    #[test]
    fn max_ratio_tells_silence_from_a_quieter_period() {
        let now = 14 * 86_400 + 10 * 3600;
        let past = diurnal_history(now);
        let mut p = params(Direction::Down, Seasonality::Daily);
        assert!(evaluate_bucket(&past, now, 25.0, &p).is_some());
        p.max_ratio = Some(0.1);
        assert!(evaluate_bucket(&past, now, 25.0, &p).is_none());
        assert!(evaluate_bucket(&past, now, 5.0, &p).is_some());
        assert!(evaluate_bucket(&past, now, 0.0, &p).is_some());
        // Spikes of a two-way rule are not concerned.
        p.direction = Direction::Both;
        assert!(evaluate_bucket(&past, now, 400.0, &p).is_some());
    }

    #[test]
    fn not_enough_history_means_no_verdict() {
        let past: Vec<(i64, f64)> = (0..5).map(|i| (i * 300, 10.0)).collect();
        assert!(
            evaluate_bucket(
                &past,
                1500,
                1000.0,
                &params(Direction::Up, Seasonality::None)
            )
            .is_none()
        );
    }
}
