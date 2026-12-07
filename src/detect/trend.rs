//! Slow, steady growth of the daily volume: problems building up before they hit.

use super::{Context, DetectError, aggregation_type, grouped_series};
use crate::clm::model::{Aggregation, SearchRequest};
use crate::finding::{Finding, FindingDraft, FindingKind};
use crate::rules::{Rule, TrendParams};
use crate::stats::linear_regression;
use crate::timeutil::{align_down, secs};

const DAY: i64 = 86_400;

pub(super) async fn run(
    rule: &Rule,
    p: &TrendParams,
    ctx: Context<'_>,
) -> Result<Vec<Finding>, DetectError> {
    // Complete UTC days only: today's partial count would bias the slope downwards.
    let end = align_down(ctx.now, DAY);
    let start = end - secs(p.lookback);
    let resp = ctx
        .client
        .search(&SearchRequest {
            query: &rule.query,
            start,
            end,
            max_hits: 0,
            start_offset: 0,
            aggregation: Some(Aggregation::new(aggregation_type(rule), start, end, DAY)),
        })
        .await?;

    let mut findings = Vec::new();
    for (group, series) in grouped_series(&resp, rule, start, end, DAY) {
        let values: Vec<f64> = series.into_values().collect();
        let Some(hit) = evaluate_trend(&values, p) else {
            continue;
        };
        let scope = group
            .as_deref()
            .map(|g| format!(" for {g}"))
            .unwrap_or_default();
        let draft = FindingDraft {
            kind: FindingKind::Trend,
            summary: format!(
                "steady growth of matching logs{scope}: {:+.0}%/day over {} days (R²={:.2}, mean {:.0}/day, last day {:.0})",
                hit.relative_slope * 100.0,
                values.len(),
                hit.r2,
                hit.mean,
                hit.last,
            ),
            group,
            window_start: start,
            window_end: end,
            observed: Some(hit.last),
            expected: Some(hit.mean),
            score: Some(hit.relative_slope),
        };
        findings.push(Finding::new(rule, draft, ctx.now));
    }
    Ok(findings)
}

#[derive(Debug, Clone, Copy, PartialEq)]
struct TrendHit {
    relative_slope: f64,
    r2: f64,
    mean: f64,
    last: f64,
}

/// Fits a line through daily counts and reports a significant, steady growth.
fn evaluate_trend(values: &[f64], p: &TrendParams) -> Option<TrendHit> {
    let points: Vec<(f64, f64)> = values
        .iter()
        .enumerate()
        .map(|(i, v)| (i as f64, *v))
        .collect();
    let reg = linear_regression(&points)?;
    let mean = values.iter().sum::<f64>() / values.len() as f64;
    if mean < p.min_daily_mean {
        return None;
    }
    let relative_slope = reg.slope / mean;
    (relative_slope >= p.min_daily_growth && reg.r2 >= p.min_r2).then(|| TrendHit {
        relative_slope,
        r2: reg.r2,
        mean,
        last: values.last().copied().unwrap_or_default(),
    })
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use super::*;

    fn params() -> TrendParams {
        TrendParams {
            lookback: Duration::from_secs(14 * 86_400),
            min_daily_growth: 0.1,
            min_r2: 0.6,
            min_daily_mean: 100.0,
        }
    }

    #[test]
    fn steady_growth_fires() {
        let values: Vec<f64> = (0..14).map(|d| 100.0 + 30.0 * f64::from(d)).collect();
        let hit = evaluate_trend(&values, &params()).unwrap();
        assert!(hit.relative_slope > 0.1);
        assert!(hit.r2 > 0.99);
    }

    #[test]
    fn flat_noisy_or_small_series_do_not_fire() {
        let flat: Vec<f64> = (0..14).map(|d| 500.0 + f64::from(d % 3) * 10.0).collect();
        assert!(evaluate_trend(&flat, &params()).is_none());
        let small: Vec<f64> = (0..14).map(|d| 1.0 + f64::from(d)).collect();
        assert!(evaluate_trend(&small, &params()).is_none());
        // One big burst on the last day is an anomaly, not a trend (poor fit).
        let mut burst = vec![200.0; 13];
        burst.push(5_000.0);
        assert!(evaluate_trend(&burst, &params()).is_none());
    }
}
