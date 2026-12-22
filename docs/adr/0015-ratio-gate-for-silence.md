# 0015. A ratio gate to tell silence from a quieter period

- Status: Accepted
- Date: 2026-12-22

## Context

`logs.volume.silence` reports a service that stops logging, with a robust z-score on
drops. On the live tenant it produced 49 findings in 12 days (45 for `httpd`), one every
10 minutes during quiet periods, and in none of them had the service stopped: volumes
were at 15 to 76 % of the usual level. A z-score measures how unusual a drop is, not how
complete: on a steady series, a drop by a third is already very unusual.

## Decision

- `anomaly` gets an optional `max_ratio` (0 to below 1). A drop fires only when the
  bucket is also at most `max_ratio` times the baseline median. Spikes are not concerned,
  and the parameter is refused on a rule that only looks for spikes.
- The silence rule uses `max_ratio = 0.1` and `suppress_for = "6h"`.

## Consequences

- None of the 49 findings would fire; a service that falls to zero still does, as long
  as its baseline is above `min_count` and steady enough for the z-score.
- A partial loss (one of several hosts sharing a service name goes silent) is no longer
  reported by this rule. A rule grouped by host would cover it.
- The parameter is left out of the serialised rule when unset, so the other anomaly
  rules keep their semantic hash and their baselines.

## Alternatives considered

- **Higher sensitivity**: real drops scored up to z = -10 while a full stop of `httpd`
  scores about the same; no threshold separates them.
- **Only a longer `suppress_for`**: fewer findings, still false.
- **A fixed threshold per service**: needs one rule per service.
