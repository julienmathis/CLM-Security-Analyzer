# CLM Security Analyzer

Rust engine (binary `clm-sa`) that periodically queries the Centreon Log Management REST
API, evaluates detection rules (`rules/*.toml`) and reports security findings. Runs in a
container. Design: `docs/ARCHITECTURE.md`. Rule format: `docs/RULES.md`.

## Commands

```bash
cargo fmt --all --check
cargo clippy --all-targets -- -D warnings
cargo test
cargo deny check
docker build -t clm-security-analyzer:dev .
cargo run -- -c config/config.toml --log-format text validate
# Local engine + web interface on http://127.0.0.1:18080 (data in ./data):
CLM_SA_ADMIN_TOKEN=dev-admin-token-0000 cargo run -- --data-dir data --listen 127.0.0.1:18080 --log-format text run
```

The web interface lives in `ui/` (plain JavaScript, embedded with `include_str!`, no build
step); its API is `src/server/api.rs`. All CSS sizes are in rem (the root size is fluid, ADR 0011); keep the
accessibility baseline (labels, focus, keyboard). Optional AI analysis (triage, log
review on demand or scheduled, Anthropic, OpenAI, Mistral; every call journaled) is in
`src/ai/` (`docs/AI.md`). Rules ported from Sigma must keep their DRL 1.1 attribution;
tune rules on a week of real data before shipping them (`docs/RULES.md`). Deployment,
including Apple container on macOS: `docs/DEPLOY.md`, `scripts/apple-container.sh`.

Documentation: `docs/SPEC.md` (requirements), `docs/ARCHITECTURE.md`, `docs/adr/` (one
record per decision: add one with any architectural change), `HANDOFF.md` (current state
and next steps: keep it up to date).

CLM API reference (`OpenAPI`): https://docs-api.centreon.com/api/centreon-log-management/

## Rules

The security and quality rules are mandatory:

@docs/DEV_RULES.md
