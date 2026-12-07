# Handoff

Current state of CLM Security Analyzer, for whoever picks it up next. Last update:
2026-12-07. Requirements: [docs/SPEC.md](docs/SPEC.md). Design:
[docs/ARCHITECTURE.md](docs/ARCHITECTURE.md). Decisions: [docs/adr/](docs/adr/README.md).

## State

| Area | State |
| --- | --- |
| Engine (scheduler, four detectors, SQLite state, sinks) | Done, unit-tested; **runs against a live tenant**. |
| Shipped rules (8) | All evaluate without API errors on a live tenant since the query fix ([ADR 0007](docs/adr/0007-rule-queries-follow-the-clm-index.md)). Thresholds not tuned yet. |
| Web interface (setup, rules with preview, findings) | Done, end-to-end API tests, checked visually. |
| AI triage (Claude, ChatGPT, Mistral) | Done ([docs/AI.md](docs/AI.md), [ADR 0006](docs/adr/0006-advisory-llm-triage-with-hosted-providers.md)). Anthropic path tested against a mock; **no call made with a real key yet**. |
| Container, CI (fmt, clippy, tests, deny, image smoke test) | Done. |

Checks at the time of writing:

- `cargo fmt --check`, `cargo clippy --all-targets -- -D warnings` and `cargo deny check`
  are clean.
- `cargo test` passes: 81 unit tests and 5 integration tests.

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

## Next steps, by priority

1. **Real-key test of each AI provider**: enable AI in *Settings*, *Test key and load
   models*, then *Analyse with AI* on a finding. Check the `OpenAI` (`/v1/responses`)
   and Mistral (`/v1/chat/completions`) request shapes against the live APIs; adjust
   `src/ai/provider.rs` if needed, with a recorded-reply test.
2. **Tune the shipped rules** on real data: use the live preview to check counts per
   host, then adjust the thresholds of the web scan and SSH rules.
3. **Replay fixtures** per shipped rule: recorded CLM responses, expected findings.
4. Forward triages to the sinks (webhook payload with `triage`).
5. `openai_compatible` provider for a local model sidecar (logs stay on premises).
6. Phase 2 of the roadmap: Sigma import, entity risk scoring, threat-intel enrichment.

## Gotchas

- `git push origin main` is blocked by a corporate deny rule: changes go through a pull
  request, merged right away.
- Editing a rule from the interface rewrites its TOML file, so its comments are lost.
- Shipped rules are copied to `<data dir>/rules` on first start only. Updating the image
  does not update rules already installed: copy the new files by hand if they were not
  edited.
- Prettier is not installed on the original machine, so the Markdown files were not
  formatted with it (`brew install prettier`, then `prettier --write "**/*.md"`).
