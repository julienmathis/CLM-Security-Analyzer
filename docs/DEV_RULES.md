# Development rules: security and quality

These rules are enforced by tooling where possible (lints, `cargo-deny`, CI). A change
that breaks one does not pass review.

## 1. Threat model in one paragraph

The engine holds a CLM API key and reads logs that are **untrusted input**: anyone who can
make a system log a line controls part of what we parse (user names, URLs, IPs, free
text). Logs also contain personal data and occasionally secrets. Findings leave the
engine (stdout, webhooks). So: protect the key, treat every log-derived value as hostile,
copy as little log content as possible, and stay robust to malformed or huge responses.

## 2. Secrets

- Secrets never live in the configuration file, the image, the repository or a log line.
  The API key comes from `CLM_API_KEY_FILE` (mounted secret, preferred) or `CLM_API_KEY`;
  webhook URLs from the env var named in the config. `deny_unknown_fields` rejects a
  stray `api_key =` in the config.
- Hold secrets in `secrecy::SecretString`; mark HTTP header values `set_sensitive(true)`.
  Never derive or implement `Debug`/`Display` in a way that prints them (tests assert it).
- Error messages must not carry secrets: strip URLs that may embed tokens
  (`reqwest::Error::without_url`).
- Use a CLM token with the **least role** needed (User for read-only operation).
- `gitleaks` runs as a pre-commit hook; never bypass it (`--no-verify`).

## 3. Untrusted input (log content and API responses)

- **Query injection**: a value taken from a log must only enter a query through
  `clm::query::field_eq` / `quote` (phrase-quoted and escaped). Field names come from rule
  files and are validated (`is_valid_field`). Never `format!` a raw value into a query.
- **Bounded everything**: response bodies (64 MiB cap), pages (`max_hits` ≤ 1000, offset
  cap), documents per run (`max_docs`), extracted values (256 chars), evidence (N samples,
  truncated), findings per run, field path depth (16 segments — bounds the lookup search
  on adversarial documents). New loops over external data need an explicit bound.
- **No panics on data**: `unwrap`, `expect`, `panic!`, indexing/slicing are denied by
  clippy outside tests. Use `get`, `?`, combinators. Arithmetic on timestamps uses
  saturating/checked operations or validated ranges; release builds keep
  `overflow-checks = true`.
- Parse strictly: `serde(deny_unknown_fields)` on every config and rule type; validate
  semantic constraints at load time, fail fast with a precise message.
- Output encoding: findings are serialised with `serde_json` (control characters
  escaped). Operational logs use structured `tracing` fields (`%`/`?`), never string
  concatenation of log-derived values.

## 4. Data minimisation

- Evidence is reduced to a few known fields (`compact_document`) and truncated; never
  attach whole documents.
- Local state stores aggregates, not raw logs. `seen_values` does store values (users,
  IPs): it is covered by `storage.retention` and lives on a volume with restricted
  permissions.
- Do not log document contents at `info` or above.

## 5. Network and TLS

- HTTPS only (`https_only`), rustls only (OpenSSL/native-tls are banned in `deny.toml`),
  certificate validation always on — no `danger_accept_invalid_certs`, ever.
- Plain HTTP is only possible through the explicit `allow_insecure_http` flag, meant for
  local mocks in tests.
- No redirects followed for API and webhook calls. Every request has a connect timeout
  and a total timeout. Retries are bounded, exponential with jitter, honour `Retry-After`,
  and never retry authentication errors.

## 6. Web interface

- Every `/api` route sits behind the admin token middleware; only `/healthz`, `/readyz`,
  `/metrics` and the static files are public. A new route is authenticated unless there is
  a written reason.
- Secrets are write-only: accepted by the API, written with `fsutil::write_atomic` and
  `SECRET_MODE` (0600), never returned, logged or put in an error message. Request types
  that carry secrets do not implement `Debug`.
- Validate everything server-side (the browser is not a trust boundary): the full config
  goes through `Config::validate`, rules through `Rule::validate` and the whole-set checks
  of `Rulebook`, before anything is written.
- Frontend: no `innerHTML`, `outerHTML`, `insertAdjacentHTML`, `eval` or inline handlers;
  build the DOM with the `h()` helper (`textContent`). No third-party script, font or
  CDN: the CSP (`default-src 'none'`) must stay as strict. Inline styles only through
  CSSOM (`el.style`), never the `style` attribute.
- The bearer token stays in `sessionStorage`; no cookies (no CSRF surface).

## 7. AI integration

- The model is advisory: its output is metadata on an existing finding. Never let it
  create, suppress, change or route a finding, and never give it tools.
- Everything sent to a model is attacker-influenced: build prompts with
  `ai::triage::user_message` (JSON envelope with `<` and `>` escaped), keep the system
  prompt as the only instructions, and send only the finding fields listed there.
- Always request structured output, then validate in code (`parse_answer`): enums,
  clamped numbers, bounded strings and lists. Render the result as text only.
- Every call goes through the hourly budget (`Triager::take_budget`); new loops or
  automatic triggers need a bound too.
- Provider keys follow section 2: `SecretString`, sensitive headers, one key file per
  provider, write-only in the API, never in errors (`without_url`, no echo of request
  bodies).
- No provider SDK crates: requests are plain `reqwest` calls, tested against recorded
  replies and a `wiremock` server. Changing a request shape means checking the
  provider's current API reference.
- An AI failure must never stop detection: report it in the status and the metrics.

## 8. Container

- Multi-stage build, distroless `nonroot` runtime: no shell, no package manager, UID
  65532. Read-only root filesystem, all capabilities dropped, `no-new-privileges`, memory
  and pids limits (see `docker-compose.yml`).
- Base images pinned by digest in CI (Renovate/Dependabot bump them). `--locked` builds.
- The health endpoint exposes no data beyond counters; bind it to localhost when published.

## 9. Supply chain

- `Cargo.lock` is committed; CI builds with `--locked`.
- `cargo deny check` must pass: RustSec advisories (including *unmaintained*), license
  allowlist, banned crates, crates.io only. An exception goes in `deny.toml` with a reason
  and an expiry review.
- Adding a dependency is a design decision: prefer the standard library or a few lines of
  tested code over a crate for small needs (example: `src/duration.rs` replaced
  `humantime`, flagged unmaintained). Mention new dependencies in the PR description.
- GitHub Actions: third-party actions pinned to a full SHA, `permissions:` per job,
  `persist-credentials: false`, no `${{ }}` inside `run:`.

## 10. Code quality

- Toolchain pinned in `rust-toolchain.toml`; edition 2024.
- `cargo fmt --check`, `cargo clippy --all-targets -- -D warnings` (with `pedantic`), and
  `cargo test` must pass. `#[allow(...)]` needs a comment explaining why.
- `unsafe` is forbidden (`unsafe_code = "forbid"`).
- Errors: `thiserror` enums in library modules, `anyhow` with `.context()` only in
  `main.rs`. Errors are either returned or logged with context — never silently dropped.
  Best-effort steps (evidence, delivery) log at `warn`/`error` and increment a metric.
- Public items have doc comments. Keep visibility minimal (`pub(super)`/`pub(crate)`).
- Pure logic (statistics, window planning, parsing) stays free of I/O and is unit-tested
  with known values; I/O paths are tested against a mocked API (`wiremock`).
- Every new detector or rule type ships with tests for: fires, does not fire, not enough
  data. Every shipped rule file is parsed and validated by the test suite.

## 11. Detection content

- Rules live in `rules/*.toml`, one theme per file, ids `domain.subject.behaviour`.
- Tag MITRE ATT&CK techniques (`attack.t1110`) and tactics.
- State the required fields in `description` when a rule depends on parsing (e.g.
  `attributes.user.name`).
- Respect source licenses when porting rules (see `docs/ARCHITECTURE.md`).

## 12. Commits and reviews

- Conventional commits. Never mention vulnerabilities in branch names, commit messages or
  PR titles/bodies.
- Do not weaken or remove security-related CI checks.
