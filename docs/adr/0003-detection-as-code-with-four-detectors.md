# 0003. Detection as code with four statistical detectors

- Status: Accepted
- Date: 2026-12-06 (recorded 2026-12-07)

## Context

Detections must be reviewable, versioned and portable across tenants, and they must
catch more than fixed thresholds: low-and-slow attacks, sources going silent, first
occurrences, slow drifts.

## Decision

- Rules are TOML files (`rules/*.toml`): a query, a group-by field, an interval, a
  severity, ATT&CK tags and one detection block, parsed strictly
  (`deny_unknown_fields`) and validated at load.
- Four detector types cover the questions asked:
  - `threshold`: is this obviously too much?
  - `anomaly`: is this unusual for this entity at this time? (robust z-score on a seasonal
    baseline)
  - `new_value`: have we ever seen this before?
  - `trend`: is a problem building up?
- A rule's semantic hash resets its history when its meaning changes.
- Findings carry a stable fingerprint, which makes delivery idempotent.

## Consequences

- Rules can be reviewed in pull requests, tested, and edited from the interface (which
  writes the same files).
- Statistics stay simple and explainable (median/MAD, least squares); there is no model
  to train.
- Porting Sigma rules is possible later (Lucene-like syntax), with a field mapping.

## Alternatives considered

- **Sigma as the native format**: no notion of baselines or seasonality.
- **Machine-learning anomaly detection**: opaque, needs training data per tenant, and is
  hard to explain to an operator.
