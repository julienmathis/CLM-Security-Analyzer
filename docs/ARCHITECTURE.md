# Architecture and plan

Functional requirements: [SPEC.md](SPEC.md). Decisions and their rationale:
[adr/](adr/README.md).

## Goal

Run continuously next to a Centreon Log Management (CLM) tenant, pull its logs through the
public REST API at a regular interval, and surface security problems — including the ones
nobody wrote a signature for — by combining:

1. **Signatures**: known-bad patterns expressed as CLM queries (brute force, scanners...).
2. **History**: per-entity baselines learned from the past (seasonal), first-seen values,
   slow trends. A spike is only suspicious relative to *what is normal for this host at
   this time of the week*.
3. **Semantics** (phase 2+): log template mining and, optionally, a local LLM to triage
   what is new.

## CLM API surface used

Reference: <https://docs-api.centreon.com/api/centreon-log-management/> (`OpenAPI` 3.1,
retrieved 2026-12-06). Base URL per region, e.g. `https://api.euwest1.obs.mycentreon.com`.

| Endpoint | Use |
| --- | --- |
| `POST /v1/orgs/{org}/logs/search` | Core. Quickwit query, `start`/`end` (Unix s), `max_hits` ≤ 1000, `start_offset`, optional `aggregation` (`count` or `custom` field, top 20 groups, `interval` in s, ≤ 50 000 points) returning time-series `curves`. |
| `GET /v1/orgs/{org}/logs/fields/capabilities` | `clm-sa fields`: discover field names when writing rules. |
| `GET /v1/orgs/{org}/alerts/events` | Roadmap: correlate with CLM's own alerts. |
| `POST /v1/orgs/{org}/log-analysis/summary` | Roadmap: server-side LLM summary of a finding's logs (Editor role). |
| `POST /v1/ingress/otlp/v1/logs` | Roadmap: write findings back into CLM as logs (Editor role). |

Authentication: `X-Api-Key` header (M2M token created in *Administration > Token
management*). The read endpoints need the **User** role only — give the engine a token with
the least privilege.

### Behaviour checked on a live tenant (2026-12-07)

The spec leaves a few things open; the code handles them defensively. A run against a live
tenant settled most of them ([ADR 0007](adr/0007-rule-queries-follow-the-clm-index.md)):

- `hits` is a JSON array of documents; the client also accepts `{ "hits": [...] }` or a
  map (`SearchResponse::documents`).
- `curves[].times` are in **milliseconds** (normalised by `normalize_epoch_secs`).
- `curves[].attributes` is a list of `[field, value]` pairs (`[]` without a group), parsed
  into a map; `Curve::group_label` reads the grouping field from it.
- `body.message` is a text field **without positions**: a quoted phrase of several words is
  rejected (HTTP 400). Shipped rules combine single words with `AND`. Keyword fields
  (`resource_attributes.host.name`, `service_name`) accept quoted values with spaces.
- Documents use nested OTel objects with dotted keys inside (`resource_attributes:
  {"host.name": ...}`); `lookup` accepts both forms.
- Still open: whether empty buckets are returned as zeros (series are zero-filled locally
  anyway), and rate limits (undocumented: concurrency is capped and 429 honours
  `Retry-After`).

## Components

```mermaid
flowchart LR
    subgraph container[clm-sa container]
        S[Scheduler<br/>engine.rs] -->|due rule + window| D[Detectors<br/>detect/*]
        D -->|search / aggregate| C[CLM client<br/>clm/*]
        D <-->|series, seen values| ST[(SQLite state<br/>store.rs)]
        D -->|findings| SUP[Suppression + dedup]
        SUP --> ST
        SUP --> K[Sinks<br/>stdout JSONL / webhook]
        H[/healthz /readyz /metrics/]
        UI[Web interface + /api<br/>server/*] -->|edit files, reload| SV[Supervisor<br/>runtime.rs]
        SV -->|build / restart| S
        SUP -->|new findings| Q[AI analyst<br/>ai/*]
        UI -->|triage now, review logs| Q
        Q <-->|triages, reviews, call journal| ST
        Q -->|log review: sampled reads| C
    end
    U((Admin)) -->|bearer token| UI
    C -->|HTTPS + X-Api-Key| API[(CLM REST API)]
    Q -->|HTTPS, optional| LLM[(Anthropic / OpenAI / Mistral)]
    R[rules/*.toml] --> S
```

| Module | Responsibility |
| --- | --- |
| `config` | TOML configuration, validation, secret resolution (env / secret file only). |
| `rules` | Rule model ("detection as code"), strict parsing (`deny_unknown_fields`), validation, semantic hash. |
| `clm` | HTTP client (rustls, timeouts, bounded retries with jitter, response size cap, concurrency cap), request/response model, safe query building. |
| `engine` | Scheduling, window planning, checkpointing, suppression, delivery, purge. |
| `detect` | The four detectors + evidence collection. |
| `stats` | Pure statistics: median/MAD baseline, seasonal sampling, linear regression. |
| `store` | SQLite (WAL) state: checkpoints, series, seen values, findings, AI triages, log reviews and the AI call journal (schema version 3). |
| `sink` | Finding delivery. stdout carries findings only; operational logs go to stderr. |
| `server` | Health, readiness, Prometheus metrics; the web interface and its JSON API. |
| `runtime` | Supervisor: builds the engine from the files on disk, restarts it when the interface changes them; `unconfigured` / `error` / `running` states. |
| `rulebook` | Rule files edited from the interface: validation of the whole set, atomic rewrites, seeding of the shipped rules. |
| `fsutil` | Atomic writes with restrictive modes, CSPRNG tokens, constant-time comparison. |
| `ai` | Optional, advisory, hosted LLM: triage of findings and on-demand log review (pattern digest). Provider clients (Anthropic, `OpenAI`, Mistral), prompts and answer validation, hourly budget, call journal, queue worker. See [AI.md](AI.md). |

## Processing model

**Windows.** Each rule runs every `interval`. Its window is `[last_end, end)` where `end`
is `now - ingestion_delay` rounded down to the interval: late-ingested logs are not missed
and windows never overlap. The checkpoint (`last_end`) only moves after a successful
evaluation, so failures are replayed, bounded by `max_catchup`.

**Push work to the server.** Counting and bucketing are done by CLM aggregations
(`max_hits = 0`): a 28-day, 5-minute baseline for 20 hosts is a single request. Documents
are only downloaded to inspect values (`new_value`) or as evidence (a few lines, truncated).

**Bootstrap from the past.** On its first run an anomaly rule pulls its whole `lookback`
in one aggregation, so it is useful on day one instead of after weeks of learning.

**Detectors.**

| Type | Question answered | How |
| --- | --- | --- |
| `threshold` | Is this obviously too much? | Count over a sliding window ≥ threshold. |
| `anomaly` | Is this unusual *for this entity at this time*? | Robust z-score `(x - median) / max(1.4826·MAD, √median)` against the same slot of previous days/weeks (± 1 bucket); falls back to the last 24 h when history is short. `direction = down` catches sources going silent (log tampering). |
| `new_value` | Have we ever seen this before? | Values of a field (per group) stored in `seen_values`; silent during `learning_period`, then each first occurrence is a finding. |
| `trend` | Is a problem building up? | Least-squares fit over complete daily counts; fires on relative growth ≥ `min_daily_growth` with R² ≥ `min_r2`. |

**Findings** carry a stable fingerprint (`sha256(rule, group, window)`): recording them
before delivery makes delivery idempotent across restarts (at-least-once). Per rule and
group, `suppress_for` prevents alert storms. Rule definitions are hashed: changing a rule's
query, grouping or detection resets its history, so baselines never mix two meanings.

## Web interface

A single-page application embedded in the binary (`ui/`, plain JavaScript, no build step,
no third-party code), served on the same port as the health endpoints. It covers the whole
setup — CLM connection with a connection test, analysis and delivery settings, rules
(create, edit, enable, preview over the last 24 h), findings with their evidence, AI log
review and the AI call history.

- **Files stay the source of truth.** The interface writes `config.toml`, the rule files
  and the secrets in the data directory, then asks the supervisor to rebuild the engine;
  the response carries the new engine state. Without a configuration the process starts
  `unconfigured` and only serves the interface.
- **Authentication**: one admin token (bearer header, kept in the tab's `sessionStorage`,
  never in a cookie, so no CSRF). From `CLM_SA_ADMIN_TOKEN_FILE` / `CLM_SA_ADMIN_TOKEN`, or
  generated (256 bits, CSPRNG) into `secrets/admin_token`; `clm-sa admin-token` prints it,
  it is never logged. Rejected requests are delayed.
- **Secrets are write-only**: the API accepts a new API key or webhook URL and only reports
  whether one is set.
- **Browser hardening**: strict CSP (`default-src 'none'`, scripts and styles from self
  only), `X-Frame-Options: DENY`, `no-store`, `no-referrer`. Log content is attacker
  controlled: the DOM is built with `textContent` only, never `innerHTML`.
- No TLS in the binary: published on localhost by default; use a TLS reverse proxy (and
  network restrictions) for remote access.
- **Any screen, any user** ([ADR 0011](adr/0011-fluid-accessible-interface.md)): sizes
  are in rem and the root size grows with the viewport (16 px up to 1600 px wide, 20 px
  at 2560 px); WCAG 2.2 AA is the target (contrast, visible focus, keyboard use,
  landmarks, dialog focus management, reduced motion and forced colours).

## AI analysis

Optional, off the detection path ([ADR 0006](adr/0006-advisory-llm-triage-with-hosted-providers.md),
[AI.md](AI.md)). After a finding is recorded and delivered, the engine offers it to a
bounded queue (findings at or above `ai.min_severity`); a single worker sends it to the
configured provider and stores the validated answer in the `triage` table. The interface
can also triage any finding on demand. Calls share an hourly budget. The model's answer is
advisory metadata: it is never used to create, suppress or deliver findings. An unusable
AI configuration is reported in `/api/status` and leaves detection running.

An operator can also ask for a **log review** ([ADR 0009](adr/0009-on-demand-ai-log-review.md)):
the engine reads up to 1000 lines matching a query, spread over the period, groups them
into patterns (lines differing only by numbers), and sends the most frequent and the
rarest patterns. Every call, whatever its outcome, is written to the `ai_calls` journal
without its content ([ADR 0008](adr/0008-journal-every-ai-call.md)).

**Scheduled reviews** ([ADR 0012](adr/0012-scheduled-log-reviews.md)) run in a third
task, next to the engine and the triage worker, started only when AI is ready and
`ai.scheduled_reviews` is not empty. Every minute it compares each schedule with its last
run (`ai_schedules` table) and runs the due ones one at a time over the last period. Like
the other tasks, it stops and restarts with every configuration reload.

## Deployment

Single static-ish binary (`clm-sa`) in a distroless, non-root image. Turnkey mode: one
volume (`/var/lib/clm-sa`) holds the configuration, rules, secrets and state, all managed
from the interface. Configuration-as-code mode: configuration and rules mounted read-only,
API key as a mounted secret (`CLM_API_KEY_FILE`). Runtime hardening in `docker-compose.yml`: read-only root FS,
all capabilities dropped, `no-new-privileges`, memory/pids limits. The health check is the
binary itself (`clm-sa healthcheck`), as the image has no shell. On a Mac, the same image
runs under Apple's `container` tool, one lightweight VM per container
([DEPLOY.md](DEPLOY.md), [ADR 0014](adr/0014-apple-container-on-macos.md)).

One instance per CLM organization. SQLite is deliberate for v1: zero-ops, transactional,
easily large enough (series are aggregated, not raw logs). A shared store (Postgres or
TimescaleDB) becomes relevant for multi-instance / multi-tenant operation.

## Roadmap

### Phase 1 — foundations (this draft)

- [x] API client, rule engine, four detectors, SQLite state, stdout/webhook sinks.
- [x] Health/metrics endpoint, hardened container, CI with supply-chain checks.
- [x] Turnkey web interface: setup, rules with live preview, findings.
- [x] Validate the open points above against a live tenant; adjust the shipped queries
      (2026-12-07, [ADR 0007](adr/0007-rule-queries-follow-the-clm-index.md)).
- [x] Advisory AI triage with Claude, ChatGPT or Mistral ([ADR 0006](adr/0006-advisory-llm-triage-with-hosted-providers.md)).
- [x] AI log review and call journal ([ADR 0008](adr/0008-journal-every-ai-call.md),
      [ADR 0009](adr/0009-on-demand-ai-log-review.md)); first runs on the live tenant
      on 2026-12-09 with Claude Haiku 5.5.
- [x] 23 rules ported from Sigma by hand ([ADR 0010](adr/0010-port-sigma-rules-under-drl.md)).
- [x] Interface for large screens and accessibility ([ADR 0011](adr/0011-fluid-accessible-interface.md)).
- [ ] Rule tests: replay fixtures (recorded API responses) per shipped rule.

### Phase 2 — coverage and context

- **Sigma import**: a first selection is ported by hand (ADR 0010). Next: a converter
  that maps the Sigma taxonomy to OTel attributes through a configurable table and flags
  the phrases CLM cannot index, for a human to finish.
- **Entity risk scoring**: accumulate findings per host / user / IP with time decay; one
  "entity is getting risky" finding instead of ten weak signals (UEBA-style).
- **Threat-intel enrichment**: match extracted IPs/domains against feeds (abuse.ch,
  Spamhaus DROP, Tor exit list, MISP), cached locally.
- **Write-back to CLM**: findings as OTLP logs (`service_name = clm-security-analyzer`) so
  CLM dashboards and alert rules can use them.
- Sink outbox with retries; ATT&CK coverage report from rule tags.

### Phase 3 — semantics

- **Log template mining (Drain)** on sampled documents: millions of lines collapse into a
  few thousand templates; *new* and *rare* templates become signals of their own.
- **AI triage of findings** with hosted models (Claude, ChatGPT, Mistral): done, see
  [AI.md](AI.md). Advisory only; structured output validated against a schema; no tools.
- **Local LLM**: an `openai_compatible` provider (Chat Completions on a private network)
  to run the triage on a sidecar (Ollama, llama.cpp server, vLLM) so that logs stay on
  premises. Candidates: Qwen3 8B/14B or gpt-oss-20b (Apache-2.0, good JSON output) as
  default; Qwen3 4B / Gemma 3 4B on CPU only; a security-tuned model such as
  Foundation-sec-8B.
- **Template classification**: classify each *new log template* once (security
  relevance, ATT&CK mapping) with the same module and cache the verdict — cost scales
  with novelty, not volume.
- Forward triages to the sinks; CLM's own `log-analysis/summary` endpoint as a
  zero-infrastructure alternative (needs the Editor role).
- Scheduled log reviews, with their own budget, reported without creating findings.

## Knowledge sources

| Source | Use | License note |
| --- | --- | --- |
| [SigmaHQ](https://github.com/SigmaHQ/sigma) | Generic detection rules, log-source taxonomy | DRL 1.1 (attribution) |
| [MITRE ATT&CK](https://attack.mitre.org/) | Tagging, coverage | Free with attribution |
| [OWASP CRS](https://coreruleset.org/) | Web attack patterns for access logs | Apache-2.0 |
| [CrowdSec hub](https://hub.crowdsec.net/) | Brute-force / scan scenarios and parsers | MIT |
| [Splunk security_content](https://github.com/splunk/security_content) | Detection ideas and analytics | Apache-2.0 |
| Elastic detection-rules, Wazuh, fail2ban | Inspiration only | Elastic License / GPL: do not copy |
| abuse.ch, Spamhaus DROP, Tor exit list, MISP feeds | IOC enrichment | Per-feed terms |
| [OTel semantic conventions](https://opentelemetry.io/docs/specs/semconv/) | Field naming | Apache-2.0 |
| [Loghub](https://github.com/logpai/loghub) | Datasets to test template mining | Research use |
