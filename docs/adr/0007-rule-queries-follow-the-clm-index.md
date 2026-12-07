# 0007. Rule queries follow the CLM index, not generic Lucene

- Status: Accepted
- Date: 2026-12-07

## Context

The first run against a live tenant (2026-12-07) failed for 10 of 13 rule evaluations:

- `400 Bad Request: phrase query on field which does not have positions indexed`.
  `body.message` is a text field indexed without positions, so a quoted phrase of
  several words (`"Failed password"`) is rejected. A single quoted word is accepted.
  Keyword fields such as `resource_attributes.host.name` accept quoted values with
  spaces.
- `invalid type: sequence, expected a map`. Aggregation curves carry their group as a
  list of `[field, value]` pairs (`[]` without a group), not as an object.

Timestamps in `curves[].times` are in milliseconds, which the existing normalisation
already handled.

## Decision

- Shipped rules combine single words with `AND` instead of phrases on `body.message`,
  for example `(body.message:Failed AND body.message:password)`. The web scan rule also
  requires an HTTP method word, so that it only matches access logs.
- `Curve.attributes` accepts both shapes, list of pairs or object, and ignores malformed
  entries instead of failing the whole response.
- Values taken from logs still enter queries only through `field_eq` (a quoted phrase).
  This is safe on keyword fields, which is where group values come from.
- `docs/RULES.md` documents the limitation.

## Consequences

- All eight shipped rules run against the tenant without errors.
- Word-based matching is broader than a phrase: `Failed AND password` also matches lines
  where the words are apart. Thresholds absorb this; precise matching needs a parsed
  attribute (`attributes.*` keyword field).
- The rule preview in the interface shows the API error, so a rule author sees the
  limitation before saving.

## Alternatives considered

- **Reject multi-word phrases in rule validation**: the limitation depends on how each
  field is indexed, which only the tenant knows. It could become a validation that
  queries field capabilities, later.
