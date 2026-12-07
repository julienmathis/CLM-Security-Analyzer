//! Pure statistical helpers used by the detectors.
//!
//! Everything here is deterministic and free of I/O so it can be unit-tested with
//! known values.

/// Scale factor that makes the MAD a consistent estimator of the standard deviation
/// for normally distributed data.
const MAD_TO_SIGMA: f64 = 1.4826;

/// Median of `values`. Returns `None` for an empty slice. NaNs are ignored.
#[must_use]
pub fn median(values: &[f64]) -> Option<f64> {
    let mut v: Vec<f64> = values.iter().copied().filter(|x| !x.is_nan()).collect();
    if v.is_empty() {
        return None;
    }
    v.sort_by(f64::total_cmp);
    let mid = v.len() / 2;
    if v.len().is_multiple_of(2) {
        Some((v.get(mid - 1)? + v.get(mid)?) / 2.0)
    } else {
        v.get(mid).copied()
    }
}

/// A robust baseline: median and median absolute deviation of historical samples.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct RobustBaseline {
    pub median: f64,
    pub mad: f64,
    pub samples: usize,
}

impl RobustBaseline {
    /// Computes the baseline, or `None` without samples.
    #[must_use]
    pub fn from_samples(values: &[f64]) -> Option<Self> {
        let med = median(values)?;
        let deviations: Vec<f64> = values.iter().map(|x| (x - med).abs()).collect();
        let mad = median(&deviations)?;
        Some(Self {
            median: med,
            mad,
            samples: values.len(),
        })
    }

    /// Spread used to score deviations.
    ///
    /// Log counts behave roughly like Poisson processes, so the spread is floored at
    /// `sqrt(median)` (and at 1): a perfectly flat history must not turn a +1 change
    /// into an infinite score.
    #[must_use]
    pub fn sigma(&self) -> f64 {
        (MAD_TO_SIGMA * self.mad).max(self.median.max(1.0).sqrt())
    }

    /// Robust z-score of `x` against this baseline.
    #[must_use]
    pub fn z_score(&self, x: f64) -> f64 {
        (x - self.median) / self.sigma()
    }
}

/// Picks the historical values that share the seasonal slot of `target`.
///
/// `history` holds `(bucket_start, value)` pairs. A sample is kept when its distance to
/// `target` is a positive whole number of `period`s, give or take `tolerance` buckets
/// (neighbouring slots smooth out small schedule shifts).
#[must_use]
pub fn seasonal_samples(
    history: &[(i64, f64)],
    target: i64,
    period: i64,
    bucket: i64,
    tolerance: i64,
) -> Vec<f64> {
    if period <= 0 || bucket <= 0 {
        return Vec::new();
    }
    history
        .iter()
        .filter(|(ts, _)| {
            let delta = target - ts;
            if delta <= 0 {
                return false;
            }
            let offset = delta.rem_euclid(period);
            let distance = offset.min(period - offset);
            let periods = (delta + period / 2) / period;
            periods >= 1 && distance <= tolerance * bucket
        })
        .map(|(_, v)| *v)
        .collect()
}

/// Result of an ordinary least-squares fit `y = intercept + slope * x`.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Regression {
    pub slope: f64,
    pub intercept: f64,
    /// Coefficient of determination, in `[0, 1]`.
    pub r2: f64,
}

/// Least-squares linear regression. Needs at least 3 points and some spread on `x`.
#[must_use]
pub fn linear_regression(points: &[(f64, f64)]) -> Option<Regression> {
    if points.len() < 3 {
        return None;
    }
    let n = points.len() as f64;
    let mean_x = points.iter().map(|p| p.0).sum::<f64>() / n;
    let mean_y = points.iter().map(|p| p.1).sum::<f64>() / n;
    let (mut sxx, mut sxy, mut syy) = (0.0, 0.0, 0.0);
    for (x, y) in points {
        let (dx, dy) = (x - mean_x, y - mean_y);
        sxx += dx * dx;
        sxy += dx * dy;
        syy += dy * dy;
    }
    if sxx <= f64::EPSILON {
        return None;
    }
    let slope = sxy / sxx;
    let intercept = mean_y - slope * mean_x;
    let r2 = if syy <= f64::EPSILON {
        0.0
    } else {
        ((sxy * sxy) / (sxx * syy)).clamp(0.0, 1.0)
    };
    Some(Regression {
        slope,
        intercept,
        r2,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn approx(a: f64, b: f64) -> bool {
        (a - b).abs() < 1e-9
    }

    #[test]
    fn median_odd_even_empty() {
        assert_eq!(median(&[3.0, 1.0, 2.0]), Some(2.0));
        assert_eq!(median(&[4.0, 1.0, 3.0, 2.0]), Some(2.5));
        assert_eq!(median(&[]), None);
        assert_eq!(median(&[f64::NAN, 5.0]), Some(5.0));
    }

    #[test]
    fn baseline_and_z_score() {
        let b = RobustBaseline::from_samples(&[10.0, 12.0, 11.0, 9.0, 10.0, 50.0]).unwrap();
        assert!(approx(b.median, 10.5));
        // The outlier (50) barely moves a median-based baseline.
        assert!(b.mad < 2.0);
        assert!(b.z_score(100.0) > 10.0);
        assert!(b.z_score(10.5).abs() < 1e-9);
    }

    #[test]
    fn sigma_is_floored_for_flat_history() {
        let b = RobustBaseline::from_samples(&[0.0; 10]).unwrap();
        assert!(approx(b.sigma(), 1.0));
        let b = RobustBaseline::from_samples(&[100.0; 10]).unwrap();
        assert!(approx(b.sigma(), 10.0));
    }

    #[test]
    fn seasonal_samples_selects_same_slot() {
        let day = 86_400;
        let bucket = 300;
        let target = 10 * day + 3600;
        let history = vec![
            (9 * day + 3600, 1.0),          // same slot yesterday
            (8 * day + 3600 + bucket, 2.0), // neighbour slot two days ago
            (8 * day + 7200, 99.0),         // other hour
            (target, 42.0),                 // the target itself is excluded
        ];
        assert_eq!(
            seasonal_samples(&history, target, day, bucket, 1),
            vec![1.0, 2.0]
        );
        assert_eq!(
            seasonal_samples(&history, target, day, bucket, 0),
            vec![1.0]
        );
    }

    #[test]
    fn regression_on_perfect_line() {
        let pts: Vec<(f64, f64)> = (0..10)
            .map(|i| (f64::from(i), 2.0 * f64::from(i) + 1.0))
            .collect();
        let r = linear_regression(&pts).unwrap();
        assert!(approx(r.slope, 2.0));
        assert!(approx(r.intercept, 1.0));
        assert!(approx(r.r2, 1.0));
    }

    #[test]
    fn regression_needs_spread() {
        assert!(linear_regression(&[(1.0, 1.0), (1.0, 2.0), (1.0, 3.0)]).is_none());
        assert!(linear_regression(&[(1.0, 1.0), (2.0, 2.0)]).is_none());
    }
}
