//! Safe construction of Quickwit query strings.
//!
//! Values that come from logs (host names, users, IPs...) are untrusted: they must never
//! be pasted raw into a query, or a crafted value could change its meaning. Always go
//! through [`field_eq`].

/// Maximum length of a query accepted by the API.
pub const MAX_QUERY_LEN: usize = 10_000;

/// Maximum number of dot-separated segments in a field path we accept.
pub const MAX_FIELD_SEGMENTS: usize = 16;

/// Checks a field path against the pattern the API enforces for aggregation fields:
/// `^[@$_\-a-zA-Z][@$_/.\-a-zA-Z0-9]{0,254}$`, plus a bound on the number of segments.
#[must_use]
pub fn is_valid_field(field: &str) -> bool {
    let mut bytes = field.bytes();
    let Some(first) = bytes.next() else {
        return false;
    };
    let head_ok = first.is_ascii_alphabetic() || matches!(first, b'@' | b'$' | b'_' | b'-');
    let tail_ok = bytes
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'@' | b'$' | b'_' | b'/' | b'.' | b'-'));
    head_ok
        && tail_ok
        && field.len() <= 255
        && field.split('.').count() <= MAX_FIELD_SEGMENTS
        && !field.split('.').any(str::is_empty)
}

/// Quotes `value` as a phrase literal: wraps it in double quotes and escapes `\` and `"`.
#[must_use]
pub fn quote(value: &str) -> String {
    let mut out = String::with_capacity(value.len() + 2);
    out.push('"');
    for c in value.chars() {
        if matches!(c, '"' | '\\') {
            out.push('\\');
        }
        out.push(c);
    }
    out.push('"');
    out
}

/// `field:"value"` with the value safely quoted. The field must already be validated.
#[must_use]
pub fn field_eq(field: &str, value: &str) -> String {
    format!("{field}:{}", quote(value))
}

/// Conjunction of two queries, each parenthesised so operator precedence is preserved.
#[must_use]
pub fn and(left: &str, right: &str) -> String {
    format!("({left}) AND ({right})")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn quote_escapes_injection_attempts() {
        assert_eq!(quote("web-01"), r#""web-01""#);
        assert_eq!(
            quote(r#"x" OR service_name:*"#),
            r#""x\" OR service_name:*""#
        );
        assert_eq!(quote(r"a\b"), r#""a\\b""#);
    }

    #[test]
    fn field_eq_and_and() {
        let q = and(
            "body.message:sudo",
            &field_eq("resource_attributes.host.name", "h1"),
        );
        assert_eq!(
            q,
            r#"(body.message:sudo) AND (resource_attributes.host.name:"h1")"#
        );
    }

    #[test]
    fn field_validation() {
        assert!(is_valid_field("resource_attributes.host.name"));
        assert!(is_valid_field("attributes.http.method"));
        assert!(is_valid_field("service_name"));
        assert!(!is_valid_field(""));
        assert!(!is_valid_field("1abc"));
        assert!(!is_valid_field("a b"));
        assert!(!is_valid_field("a:b"));
        assert!(!is_valid_field("a..b"));
        assert!(!is_valid_field("a.".repeat(20).trim_end_matches('.')));
    }
}
