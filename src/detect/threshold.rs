//! Static threshold over a sliding window.

use super::{Context, DetectError, Window, aggregation_type};
use crate::clm::model::{Aggregation, MAX_AGGREGATION_GROUPS, SearchRequest};
use crate::finding::{Finding, FindingDraft, FindingKind};
use crate::rules::{Rule, ThresholdParams};
use crate::timeutil::secs;

pub(super) async fn run(
    rule: &Rule,
    p: &ThresholdParams,
    window: Window,
    ctx: Context<'_>,
) -> Result<Vec<Finding>, DetectError> {
    let end = window.end;
    let start = end - secs(p.window);
    let aggregation = rule
        .group_by
        .as_ref()
        .map(|_| Aggregation::new(aggregation_type(rule), start, end, secs(p.window)));
    let resp = ctx
        .client
        .search(&SearchRequest {
            query: &rule.query,
            start,
            end,
            max_hits: 0,
            start_offset: 0,
            aggregation,
        })
        .await?;

    // Ungrouped: the total hit count is all we need. Grouped: sum each curve.
    let totals: Vec<(Option<String>, f64)> = match &rule.group_by {
        None => vec![(None, resp.num_hits as f64)],
        Some(field) => {
            if resp.curves.len() >= MAX_AGGREGATION_GROUPS {
                tracing::debug!(rule = %rule.id, "aggregation returned the maximum number of groups; smaller groups are not evaluated");
            }
            resp.curves
                .iter()
                .map(|c| (Some(c.group_label(field)), c.data.iter().sum()))
                .collect()
        }
    };

    let window_label = crate::duration::format(p.window);
    Ok(totals
        .into_iter()
        .filter(|(_, total)| *total >= p.threshold)
        .map(|(group, total)| {
            let scope = group
                .as_deref()
                .map(|g| format!(" for {g}"))
                .unwrap_or_default();
            let draft = FindingDraft {
                kind: FindingKind::Threshold,
                summary: format!(
                    "{total} matching logs in {window_label}{scope} (threshold {})",
                    p.threshold
                ),
                group,
                window_start: start,
                window_end: end,
                observed: Some(total),
                expected: Some(p.threshold),
                score: Some(total / p.threshold),
            };
            Finding::new(rule, draft, ctx.now)
        })
        .collect())
}
