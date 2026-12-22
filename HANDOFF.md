# Handoff

Current state of CLM Security Analyzer, for whoever picks it up next. Last update:
2026-12-22. Requirements: [docs/SPEC.md](docs/SPEC.md). Design:
[docs/ARCHITECTURE.md](docs/ARCHITECTURE.md). Decisions: [docs/adr/](docs/adr/README.md).

## State

| Area | State |
| --- | --- |
| Engine (scheduler, four detectors, SQLite state, sinks) | Done, unit-tested; **runs against a live tenant**. |
| Shipped rules (33) | 10 original, 23 ported from Sigma ([ADR 0010](docs/adr/0010-port-sigma-rules-under-drl.md)). All accepted by the live tenant. Original rules **tuned on 7 days of live data** (2026-12-09, table in [docs/RULES.md](docs/RULES.md#tuning-on-a-live-tenant)); the two first-seen rules read raw syslog with `after` ([ADR 0013](docs/adr/0013-new-value-word-after-marker.md)). |
| Web interface (setup, rules with preview, findings, log review, AI history) | Done, end-to-end API tests, checked visually from 390 to 2560 px wide; accessibility baseline ([ADR 0011](docs/adr/0011-fluid-accessible-interface.md)). |
| AI (Claude, ChatGPT, Mistral): triage, log review (on demand and scheduled), call journal | Done ([docs/AI.md](docs/AI.md), ADRs [0006](docs/adr/0006-advisory-llm-triage-with-hosted-providers.md), [0008](docs/adr/0008-journal-every-ai-call.md), [0009](docs/adr/0009-on-demand-ai-log-review.md)). **Anthropic works with a real key** (Claude Haiku 5.5, effort low): triages, log reviews and a scheduled review on 2026-12-09 ([ADR 0012](docs/adr/0012-scheduled-log-reviews.md)). `OpenAI` and Mistral not tried with real keys. |
| Container, CI (fmt, clippy, tests, deny, image smoke test) | Done. Apple container script ([docs/DEPLOY.md](docs/DEPLOY.md), [ADR 0014](docs/adr/0014-apple-container-on-macos.md)) written from the tool's reference, **not run yet** (the tool was not installed). |

Checks at the time of writing:

- `cargo fmt --check`, `cargo clippy --all-targets -- -D warnings` and `cargo deny check`
  are clean.
- `cargo test` passes: 99 unit tests and 5 integration tests.

## What runs now (2026-12-22)

On the original developer's machine the engine runs in Docker (`docker compose up -d`),
interface on <http://127.0.0.1:8080>, volume `clm-security-analyzer_clm-sa-state`, and
restarts with Docker. The volume was filled from `data/` (configuration, secrets, rules,
history), with the paths in `config.toml` changed from `data/` to `/var/lib/clm-sa/`.
`data/` is now a frozen copy: do not run the local binary on it at the same time, both
would query CLM and call the AI provider.

The local binary had stopped on 2026-12-22 at 00:05, probably with a reboot, and nothing
restarted it: 22 hours without detection.

## Run it locally

```bash
cargo build
./target/debug/clm-sa --data-dir data --listen 127.0.0.1:18081 --log-format text run
./target/debug/clm-sa --data-dir data admin-token     # token for the interface
```

`data/` is git-ignored and holds the config, the rules, the secrets and `state.db`.
On the original developer's machine, port 18080 is taken by another container, hence
18081.

## What the live tenant taught us (2026-12-07)

- `body.message` has no positions: multi-word phrases fail with HTTP 400. Use single
  words with `AND`.
- Aggregation curves: `times` are in milliseconds, and `attributes` is a list of
  `[field, value]` pairs.
- The tenant receives real scanning traffic (`GET /.env` from internet addresses): the
  web scan rule has data to work with.
- No finding was produced in the first minutes. Anomaly rules need their baseline
  (bootstrapped from history on the first run); thresholds may be too high for this
  tenant.

## What the first AI runs found (2026-12-09)

- SSH brute force on `almalinux-s-2vcpu-2gb-amd-ams3`, from several addresses
  (195.178.110.227, 151.115.121.151 on root, 171.237.170.148...): triaged *likely
  malicious* / *suspicious*. No successful login seen in the samples.
- Web scanning for secrets (`.env`, `../.env`, cloud credentials) and for blockchain node
  APIs; real `../` traversal attempts, some answered 200 by `/centreon/` (likely the
  login page). The new rule `web.traversal.dot_segments` covers them.
- Operations, not attacks: a localhost client polls the Centreon auto-discovery API and
  gets 401 about once a minute (invalid autodiscovery licence); the `apache` account
  runs cron sessions every minute.
- Model behaviour: Claude Haiku 5.5 at low effort once returned an empty review; empty
  answers are now rejected. Suggested queries used phrases before the prompt stated the
  CLM rules.

## What tuning the rules taught us (2026-12-09)

- Three original rules could never fire on this tenant: the fields they used
  (`attributes.source.address`, `attributes.user.name`,
  `attributes.http.response.status_code`) do not exist. Syslog lines are kept whole in
  `body.message`; Apache access logs are parsed into `attributes.path`, `status`,
  `remote_addr` on one host only (the other sits behind a reverse proxy: every client is
  127.0.0.1, nothing is parsed).
- Bare words on `body.message` match far more than meant: `Accepted` matched macOS TLS
  logs, `Invalid AND user` the macOS login window. Scope to the program word (`sshd`).
- The SSH anomaly rule fired every 5 minutes during a slow brute force (default
  suppression is one bucket) and auto-triaged each finding: 7 AI calls in 35 minutes.
  Now `min_count = 30` and `suppress_for = "1h"`.
- The only Sigma hit in a week was a true positive: a botnet dropper in a request path
  on the fra1 host (2026-12-05).
- The one successful SSH login of the week (root, publickey) came from 80.11.97.110,
  most likely the operator. The scheduled review's question about 151.115.121.151
  ("encrypted sessions established") is answered by the logs: no `Accepted` line from it.

## What two weeks of running taught us (2026-12-22)

- 19 of 57 scheduled AI reviews were degenerate: 7 empty (rejected), 12 with the summary
  "placeholder" (stored as valid). Stand-in answers are now rejected, and the schedule
  retries by itself. The 12 old reviews are still in the history. If failures stay
  frequent, raise the effort.
- `logs.volume.silence` made 49 findings, none a real silence: it now needs a drop to
  10 % of the usual level ([ADR 0015](docs/adr/0015-ratio-gate-for-silence.md)).
- Repeated Shellshock attempts (xmrig dropper) from 213.165.70.179 on
  `almalinux-s-2vcpu-2gb-amd-ams3`. The logs show no execution, which does not prove
  there was none: check the host for `/tmp/dota3.tar.gz` and `.configrc6`.

## Next steps, by priority

1. **Real-key test of `OpenAI` and Mistral**: *Test key and load models*, then a triage
   and a log review. Check the `/v1/responses` and `/v1/chat/completions` shapes against
   the live APIs; adjust `src/ai/provider.rs` if needed, with a recorded-reply test.
   Anthropic works.
2. **Run Apple container for real**: install the tool (signed package, `sudo`), then
   `scripts/apple-container.sh up`. Check the volume hand-over to user 65532 and the
   read-only root filesystem; adjust the script and DEPLOY.md.
3. **Forward to a chat tool**: triages and scheduled reviews to the webhook sink (Slack
   or Teams payload), so findings are seen outside the interface.
4. **Replay fixtures** per shipped rule: recorded CLM responses, expected findings.
   Re-check the tuning after a few weeks (anomaly baselines are now meaningful).
5. Automated accessibility audit (axe-core in a headless browser in CI).
6. `openai_compatible` provider for a local model sidecar (logs stay on premises).
7. Phase 2 of the roadmap: Sigma converter, entity risk scoring, threat-intel enrichment.

## Gotchas

- `git push origin main` is blocked by a corporate deny rule: changes go through a pull
  request, merged right away.
- Editing a rule from the interface rewrites its TOML file, so its comments are lost.
- Shipped rules are copied to `<data dir>/rules` on first start only. Updating the image
  does not update rules already installed: copy the new files by hand if they were not
  edited (the local rules got the tuned `10-linux-auth.toml` and `20-web.toml`, and
  `40-sigma-web.toml`, `41-sigma-linux.toml`, on 2026-12-09, and `90-platform.toml` on
  2026-12-22).
- The running configuration has AI enabled (Anthropic, `claude-haiku-5-5`, effort
  low, 30 calls per hour, automatic triage from medium) and one scheduled review,
  `security-6h` (`service_name:security`, every 6 hours, 500 lines): about 4 calls and 70
  thousand input tokens a day.
- Saving settings or a schedule reloads the engine: the scheduler restarts too, but its
  state is in the database, so no extra run happens.
- CLM can answer HTTP 502 to complex queries over long periods (seen over 7 days on two
  Sigma-derived rules); 5-minute rule windows are fine.
- Prettier is not installed on the original machine, so the Markdown files were not
  formatted with it (`brew install prettier`, then `prettier --write "**/*.md"`).
