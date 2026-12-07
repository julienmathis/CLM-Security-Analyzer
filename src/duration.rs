//! Human-friendly durations: `90s`, `5m`, `1h30m`, `28d`, `2w`.
//!
//! Kept in-house (instead of `humantime`, flagged unmaintained by RUSTSEC-2026-0542): the
//! grammar needed by configuration and rule files is tiny.

use std::time::Duration;

const UNITS: [(&str, u64); 5] = [
    ("w", 7 * 86_400),
    ("d", 86_400),
    ("h", 3_600),
    ("m", 60),
    ("s", 1),
];

/// Parses a sequence of `<integer><unit>` terms, units being `w`, `d`, `h`, `m`, `s`.
/// Whitespace between terms is allowed. Sub-second precision is not supported.
pub fn parse(input: &str) -> Result<Duration, String> {
    let s = input.trim();
    if s.is_empty() {
        return Err("empty duration".into());
    }
    let mut total: u64 = 0;
    let mut rest = s;
    while !rest.is_empty() {
        let digits = rest.bytes().take_while(u8::is_ascii_digit).count();
        let (number, tail) = rest.split_at(digits);
        let unit_len = tail.bytes().take_while(u8::is_ascii_alphabetic).count();
        let (unit, tail) = tail.split_at(unit_len);
        let value: u64 = number
            .parse()
            .map_err(|_| format!("invalid duration {input:?}: expected a number"))?;
        let factor = UNITS
            .iter()
            .find(|(name, _)| *name == unit)
            .map(|(_, f)| *f)
            .ok_or_else(|| {
                format!("invalid duration {input:?}: unknown unit {unit:?} (use w, d, h, m, s)")
            })?;
        total = value
            .checked_mul(factor)
            .and_then(|v| total.checked_add(v))
            .ok_or_else(|| format!("duration {input:?} is too large"))?;
        rest = tail.trim_start();
    }
    Ok(Duration::from_secs(total))
}

/// Formats with the largest units first, e.g. `1h30m`; zero is `0s`. Weeks are not
/// used on output (`90d` reads better than `12w6d`).
#[must_use]
pub fn format(d: Duration) -> String {
    let mut secs = d.as_secs();
    if secs == 0 {
        return "0s".into();
    }
    let mut out = String::new();
    for (name, factor) in UNITS.into_iter().filter(|(name, _)| *name != "w") {
        if secs >= factor {
            out.push_str(&(secs / factor).to_string());
            out.push_str(name);
            secs %= factor;
        }
    }
    out
}

/// Serde adapter for `Duration` fields: `#[serde(with = "crate::duration::as_str")]`.
pub mod as_str {
    use std::time::Duration;

    use serde::{Deserialize, Deserializer, Serializer};

    pub fn serialize<S: Serializer>(d: &Duration, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&super::format(*d))
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<Duration, D::Error> {
        let raw = String::deserialize(d)?;
        super::parse(&raw).map_err(serde::de::Error::custom)
    }
}

/// Serde adapter for `Option<Duration>` fields (use together with `#[serde(default)]`).
pub mod option_as_str {
    use std::time::Duration;

    use serde::{Deserialize, Deserializer, Serializer};

    #[allow(clippy::ref_option)] // signature imposed by serde
    pub fn serialize<S: Serializer>(d: &Option<Duration>, s: S) -> Result<S::Ok, S::Error> {
        match d {
            Some(d) => s.serialize_some(&super::format(*d)),
            None => s.serialize_none(),
        }
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<Option<Duration>, D::Error> {
        Option::<String>::deserialize(d)?
            .map(|raw| super::parse(&raw).map_err(serde::de::Error::custom))
            .transpose()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_simple_and_compound() {
        assert_eq!(parse("90s"), Ok(Duration::from_secs(90)));
        assert_eq!(parse("5m"), Ok(Duration::from_secs(300)));
        assert_eq!(parse("1h30m"), Ok(Duration::from_secs(5400)));
        assert_eq!(parse("1h 30m"), Ok(Duration::from_secs(5400)));
        assert_eq!(parse("28d"), Ok(Duration::from_secs(28 * 86_400)));
        assert_eq!(parse("2w"), Ok(Duration::from_secs(14 * 86_400)));
    }

    #[test]
    fn rejects_garbage() {
        for bad in [
            "",
            "5",
            "m",
            "5x",
            "-5m",
            "5.5m",
            "1h30",
            "99999999999999999999w",
        ] {
            assert!(parse(bad).is_err(), "{bad:?} should be rejected");
        }
    }

    #[test]
    fn format_roundtrips() {
        for s in ["0s", "45s", "15m", "1h30m", "1d", "28d", "90d", "8d1h1m1s"] {
            assert_eq!(format(parse(s).unwrap()), s);
        }
        assert_eq!(format(parse("2w").unwrap()), "14d");
    }
}
