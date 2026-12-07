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
```

CLM API reference (`OpenAPI`): https://docs-api.centreon.com/api/centreon-log-management/

## Rules

The security and quality rules are mandatory:

@docs/DEV_RULES.md
