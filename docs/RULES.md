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
max_ratio = 0.1        # optional, drops only: fire at or below 10 % of the usual level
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

When the collector does not parse the value into its own field, `after` tracks the word
that follows a marker word in a text field ([ADR 0013](adr/0013-new-value-word-after-marker.md)):

```toml
[rule.detection]
type = "new_value"
field = "body.message"    # sshd[42]: Accepted publickey for root from 192.0.2.10 port 22
after = "from"            # → 192.0.2.10
learning_period = "14d"
```

The marker is one whole word, case-sensitive, matched at its first occurrence. A `(...)`
suffix is dropped (`alice(uid=1000)` → `alice`), and so are quotes, brackets and
trailing punctuation. Documents without the marker are skipped.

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
- Scope words on `body.message` to the program: `body.message:Accepted` alone also
  matched macOS TLS logs (`early_data_accepted`), and `Invalid AND user` matched the
  macOS login window. `body.message:sshd AND ...` keeps to sshd lines.
- Very broad queries over long periods can fail on the CLM side (HTTP 502); rules run on
  short windows and are not affected, but a preview over a long period may be.

## Tuning on a live tenant

The shipped rules were tuned on 7 days of a live tenant (2026-12-09; two internet-facing
Linux hosts, one Mac). Use the same method on yours: run each query over a week, grouped
like the rule, and count the windows over the threshold (the *Live preview* of the rule
editor shows 24 hours).

| Rule | Before | Change | After |
| --- | --- | --- | --- |
| `auth.ssh.failed_login.burst` | 2 hosts, one of them the Mac (login window logs) | scoped to `sshd` | 1 host, 1 window a week |
| `auth.ssh.failed_login.anomaly` | about 30 windows a week; a finding every 5 minutes during a slow brute force | `min_count` 10 → 30, `suppress_for = "1h"` | 2 windows a week, one finding an hour at most |
| `auth.ssh.accepted.new_source` | could not fire (`attributes.source.address` absent); `Accepted` matched TLS logs | sshd lines, address after `from` | 1 login a week, from the operator |
| `auth.sudo.new_user` | could not fire (`attributes.user.name` absent) | pam_unix line, account after `by` | no sudo use on the tenant yet |
| `web.scan.sensitive_paths` | 19 findings a week, per host | `low`, one finding per host every 6 hours | about 4 a day at most |
| `web.scan.sensitive_paths.source` (new) | — | per client address, on `attributes.path` | about 9 scanning addresses a week |
| `web.http.client_errors.anomaly` | could not fire (status in `attributes.status`) | `attributes.status:4*`, localhost left out, `suppress_for = "1h"` | baseline of 5 an hour, bursts up to 570 in 5 minutes |
| `logs.volume.silence` (2026-12-22) | 49 findings in 12 days, none a silence: the service still logged 15 to 76 % of its usual volume | `max_ratio = 0.1`, `suppress_for = "6h"` | 0 of the 49 would fire; a service that stops still does |

The Sigma-derived rules had no hit in a week but one, a true positive:
`exec.shell.suspicious_commands` caught a botnet dropper (`wget` and `chmod 777` of a
binary in `/tmp`) in a request path. Installations keep their rule files on upgrade:
copy the updated files to `<data dir>/rules` if they were not edited.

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
