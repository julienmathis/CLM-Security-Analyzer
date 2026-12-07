//! Small time helpers. All engine timestamps are Unix seconds (UTC) as `i64`.

use std::time::{Duration, SystemTime, UNIX_EPOCH};

/// Current Unix time in seconds. A clock set before 1970 yields 0.
#[must_use]
pub fn now_secs() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs() as i64)
}

/// Rounds `ts` down to a multiple of `step` (seconds). A `step` of 0 returns `ts`.
#[must_use]
pub fn align_down(ts: i64, step: i64) -> i64 {
    if step <= 0 {
        ts
    } else {
        ts - ts.rem_euclid(step)
    }
}

/// Normalises an epoch value that may be expressed in seconds, milliseconds,
/// microseconds or nanoseconds to seconds.
///
/// The CLM API documents request timestamps in seconds but does not state the unit of
/// the curve timestamps it returns, so the magnitude is used to decide.
#[must_use]
pub fn normalize_epoch_secs(t: i64) -> i64 {
    match t.unsigned_abs() {
        0..=99_999_999_999 => t,
        100_000_000_000..=99_999_999_999_999 => t / 1_000,
        100_000_000_000_000..=99_999_999_999_999_999 => t / 1_000_000,
        _ => t / 1_000_000_000,
    }
}

/// Formats Unix seconds as an RFC 3339 UTC timestamp (`2023-11-14T22:13:20Z`).
#[must_use]
pub fn rfc3339(ts: i64) -> String {
    let days = ts.div_euclid(86_400);
    let secs_of_day = ts.rem_euclid(86_400);
    let (year, month, day) = civil_from_days(days);
    format!(
        "{year:04}-{month:02}-{day:02}T{:02}:{:02}:{:02}Z",
        secs_of_day / 3600,
        (secs_of_day % 3600) / 60,
        secs_of_day % 60
    )
}

/// Proleptic Gregorian date of a day count since 1970-01-01 (H. Hinnant's algorithm).
fn civil_from_days(days: i64) -> (i64, i64, i64) {
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = yoe + era * 400 + i64::from(month <= 2);
    (year, month, day)
}

/// Duration as whole seconds in `i64`, saturating.
#[must_use]
pub fn secs(d: Duration) -> i64 {
    i64::try_from(d.as_secs()).unwrap_or(i64::MAX)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn align_down_rounds_to_step() {
        assert_eq!(align_down(1_700_000_123, 60), 1_700_000_100);
        assert_eq!(align_down(1_700_000_100, 60), 1_700_000_100);
        assert_eq!(align_down(42, 0), 42);
    }

    #[test]
    fn normalize_handles_all_units() {
        let s = 1_700_000_000_i64;
        assert_eq!(normalize_epoch_secs(s), s);
        assert_eq!(normalize_epoch_secs(s * 1_000), s);
        assert_eq!(normalize_epoch_secs(s * 1_000_000), s);
        assert_eq!(normalize_epoch_secs(s * 1_000_000_000), s);
    }

    #[test]
    fn rfc3339_formats_utc() {
        assert_eq!(rfc3339(0), "1970-01-01T00:00:00Z");
        assert_eq!(rfc3339(1_700_000_000), "2023-11-14T22:13:20Z");
        assert_eq!(rfc3339(951_782_400), "2000-02-29T00:00:00Z"); // leap day
        assert_eq!(rfc3339(1_798_761_599), "2026-12-31T23:59:59Z");
        assert_eq!(rfc3339(-1), "1969-12-31T23:59:59Z");
    }
}
