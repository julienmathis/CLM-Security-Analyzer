# Handoff

Current state of CLM Security Analyzer, for whoever picks it up next. Last update:
2026-12-09. Requirements: [docs/SPEC.md](docs/SPEC.md). Design:
[docs/ARCHITECTURE.md](docs/ARCHITECTURE.md). Decisions: [docs/adr/](docs/adr/README.md).

## State

| Area | State |
| --- | --- |
| Engine (scheduler, four detectors, SQLite state, sinks) | Done, unit-tested; **runs against a live tenant**. |
| Shipped rules (32) | 9 original, 23 ported from Sigma ([ADR 0010](docs/adr/0010-port-sigma-rules-under-drl.md)). All accepted by the live tenant (2026-12-09). Thresholds of the original rules not tuned yet. |
| Web interface (setup, rules with preview, findings, log review, AI history) | Done, end-to-end API tests, checked visually from 390 to 2560 px wide; accessibility baseline ([ADR 0011](docs/adr/0011-fluid-accessible-interface.md)). |
| AI (Claude, ChatGPT, Mistral): triage, log review, call journal | Done ([docs/AI.md](docs/AI.md), ADRs [0006](docs/adr/0006-advisory-llm-triage-with-hosted-providers.md), [0008](docs/adr/0008-journal-every-ai-call.md), [0009](docs/adr/0009-on-demand-ai-log-review.md)). **Anthropic works with a real key** (Claude Haiku 5.5, effort low): 3 triages, 4 log reviews on 2026-12-09. `OpenAI` and Mistral not tried with real keys. |
| Container, CI (fmt, clippy, tests, deny, image smoke test) | Done. |

Checks at the time of writing:

- `cargo fmt --check`, `cargo clippy --all-targets -- -D warnings` and `cargo deny check`
  are clean.
- `cargo test` passes: 91 unit tests and 5 integration tests.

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

## Next steps, by priority

1. **Real-key test of `OpenAI` and Mistral**: *Test key and load models*, then a triage
   and a log review. Check the `/v1/responses` and `/v1/chat/completions` shapes against
   the live APIs; adjust `src/ai/provider.rs` if needed, with a recorded-reply test.
   Anthropic works.
2. **Tune the shipped rules** on real data: use the live preview to check counts per
   host, then adjust the thresholds of the web scan and SSH rules. `web.http.client_errors.anomaly`
   uses `attributes.http.response.status_code`, absent on this tenant (`attributes.status`
   holds the code). Watch the Sigma-derived rules for false positives (word sets are
   broader than Sigma substrings).
3. **Replay fixtures** per shipped rule: recorded CLM responses, expected findings.
4. Forward triages to the sinks (webhook payload with `triage`); scheduled log reviews.
5. Automated accessibility audit (axe-core in a headless browser in CI).
6. `openai_compatible` provider for a local model sidecar (logs stay on premises).
7. Phase 2 of the roadmap: Sigma converter, entity risk scoring, threat-intel enrichment.

## Gotchas

- `git push origin main` is blocked by a corporate deny rule: changes go through a pull
  request, merged right away.
- Editing a rule from the interface rewrites its TOML file, so its comments are lost.
- Shipped rules are copied to `<data dir>/rules` on first start only. Updating the image
  does not update rules already installed: copy the new files by hand if they were not
  edited (the local `data/rules` got `20-web.toml`, `40-sigma-web.toml` and
  `41-sigma-linux.toml` on 2026-12-09).
- The local `data/config.toml` has AI enabled (Anthropic, `claude-haiku-5-5`, effort
  low, 30 calls per hour, automatic triage from medium).
- CLM can answer HTTP 502 to complex queries over long periods (seen over 7 days on two
  Sigma-derived rules); 5-minute rule windows are fine.
- Prettier is not installed on the original machine, so the Markdown files were not
  formatted with it (`brew install prettier`, then `prettier --write "**/*.md"`).
