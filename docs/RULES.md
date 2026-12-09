# Writing detection rules

Rules are TOML files in the rules directory (`engine.rules_dir`). Each file holds one or
more `[[rule]]` tables. Validate with `clm-sa validate`.

The web interface (*Rules*) edits the same files: a new rule goes to `<id>.toml`, an edit
rewrites the rule's file (other rules of that file are kept, comments are not). Use its
*Live preview* to check a query against the last 24 hours before saving.

## Common fields

| Field | Required | Description |
| --- | --- | --- |
| `id` | yes | `^[a-z0-9][a-z0-9._-]{0,127}$`, unique. Changing it starts a new history. |
| `title` | yes | Short human title, copied into findings. |
| `description` | no | What it detects, and which parsed fields it needs. |
| `query` | yes | Quickwit query selecting the logs (no time range: the engine sets it). |
| `group_by` | no | Field to split by (host, service, user...). Aggregations return the top 20 groups. |
| `interval` | yes | Evaluation period, ≥ `1m`. |
| `severity` | yes | `info`, `low`, `medium`, `high`, `critical`. |
| `tags` | no | e.g. `attack.credential_access`, `attack.t1110`. |
| `enabled` | no | Default `true`. |
| `suppress_for` | no | Minimum delay between findings for the same group. Defaults: threshold → `window`, anomaly → `bucket`, new_value → none, trend → `1d`. |

Durations: `90s`, `5m`, `1h30m`, `28d`, `2w`.

Changing `query`, `group_by` or `detection` resets the rule's stored history (baselines,
seen values); changing the title, tags or severity does not.

## Detection types

### `threshold`

```toml
[rule.detection]
type = "threshold"
window = "15m"   # sliding window
threshold = 50   # count that fires
```

### `anomaly`

```toml
[rule.detection]
type = "anomaly"
bucket = "5m"          # series resolution; interval must be a multiple of it
lookback = "28d"       # history kept for the baseline (and pulled on first run)
seasonality = "weekly" # none | daily | weekly
direction = "up"       # up | down | both
sensitivity = 4.0      # robust z-score to fire
min_count = 10         # ignore spikes below / drops from baselines below this
min_samples = 8        # history needed before firing
```

`lookback / bucket` must stay ≤ 50 000 points; seasonal rules need a lookback of at least
two periods.

### `new_value`

```toml
[rule.detection]
type = "new_value"
field = "attributes.user.name"
learning_period = "14d"   # values seen during this period are learned silently
max_docs = 5000           # documents inspected per evaluation
```

With `group_by`, novelty is per group ("first time *this user* on *this host*"). If a
window holds more matching documents than `max_docs`, a warning is logged and
`clmsa_truncated_fetches_total` increases: narrow the query.

### `trend`

```toml
[rule.detection]
type = "trend"
lookback = "14d"          # complete UTC days fitted
min_daily_growth = 0.1    # +10 %/day relative to the mean
min_r2 = 0.6              # quality of the linear fit
min_daily_mean = 100      # ignore tiny series
```

## Query tips

- Find field names with `clm-sa fields --filter 'attributes.*'`.
- Operators are uppercase (`AND`, `OR`, `NOT`); field names are case-sensitive.
- Text fields are tokenised and lowercased; use keyword fields for exact matches.
- `body.message` is indexed without positions: CLM rejects a quoted phrase of several
  words (`body.message:"Failed password"` → HTTP 400). Combine single words instead:
  `(body.message:Failed AND body.message:password)`. Punctuation splits words:
  `/etc/passwd` is `etc` and `passwd`. The rule preview shows such errors before saving.
- Severity numbers follow OpenTelemetry: 9–12 INFO, 13–16 WARN, 17–20 ERROR, 21–24 FATAL.
- Keyword fields accept wildcards anywhere, leading ones included:
  `attributes.path:*../*`, `attributes.status:4*`, `attributes.method:*` (the field
  exists). Matching is exact and case-sensitive. A quoted value is an exact match:
  `attributes.path:"/.env"`. Checked on a live tenant on 2026-12-09.
- Very broad queries over long periods can fail on the CLM side (HTTP 502); rules run on
  short windows and are not affected, but a preview over a long period may be.

## Rules ported from Sigma

`rules/40-sigma-web.toml` and `rules/41-sigma-linux.toml` hold rules ported by hand from
[SigmaHQ](https://github.com/SigmaHQ/sigma) at commit
`06c6890432a01ba6112b448642308ac0e52696d9` ([ADR 0010](adr/0010-port-sigma-rules-under-drl.md)).
They are licensed under the
[Detection Rule License 1.1](https://github.com/SigmaHQ/Detection-Rule-License), which
requires keeping the authors, a link to the rule and the license, and keeping the authors
in messages based on matches. So each ported rule:

- states, at the end of its `description`, the Sigma title and id, the authors, the
  pinned link to the upstream file, the license, and what was modified;
- carries the tags `sigma`, `sigma.id=<uuid>` and one `sigma.author=<name>` per author:
  tags are copied into every finding.

A test (`sigma_rules_keep_their_attribution`) enforces both. Keep them when you edit a
ported rule, and add "Modified: ..." to the description.

How Sigma maps to CLM:

| Sigma | CLM rule |
| --- | --- |
| `keywords`, `\|contains` on the message | Single words of `body.message`, AND-ed: word order and adjacency are lost. |
| `\|contains` on a URL or path | Wildcards on the keyword field `attributes.path` (`*../../../etc/*`), case-sensitive. |
| URL-encoded values | The token after the hex digits: `%3Cscript` is `3cscript`. |
| Punctuation-only patterns (`../`, `={{`) | Not possible on `body.message`; use a keyword field or drop the pattern. |
| `logsource: webserver` | `attributes.method:*` (the line is an access log). |
| `level` | `severity`. |

Ported rules are threshold rules: one event in 5 minutes, grouped by source address (web)
or host, repeats suppressed for 1 hour (web) or 30 minutes (host).
