# Functional specification

What CLM Security Analyzer does, for whom, and the requirements it must meet. The design
that implements it is in [ARCHITECTURE.md](ARCHITECTURE.md); the reasons for the main
choices are in [adr/](adr/README.md).

## Purpose

Centreon Log Management (CLM) customers collect their logs but rarely have the time or
skills to write security detections. CLM Security Analyzer reads a CLM organization's
logs through the CLM API, detects suspicious activity with rules and statistics, and
reports **findings** that an operator can understand and act on. Optionally, a language
model adds a triage to each finding.

## Users

| Persona | Needs |
| --- | --- |
| **Operator** (sysadmin, small SOC) | Install in minutes, see what matters, know what to check next. |
| **Detection engineer** | Write, test and version rules; tune thresholds; preview before saving. |
| **Platform owner** | Least privilege, no data leaving without consent, bounded resources, metrics. |

## Scope

In scope:

- one CLM organization per instance;
- periodic analysis, with minutes of latency;
- rule-based detection;
- delivery to stdout and webhooks;
- a web administration interface;
- optional AI triage with hosted providers.

Out of scope:

- real-time alerting;
- blocking or remediation, since the engine never acts on systems;
- multi-tenancy, users and roles;
- storing raw logs.

## Functional requirements

### Setup and configuration

- **FR-1**: Starting the container without configuration serves the interface in a
  *setup required* state; the default rules are installed.
- **FR-2**: The operator sets the CLM region, the organization and the API key, tests the
  connection, then saves; the engine starts without a restart of the container.
- **FR-3**: Every setting is also a file (`config.toml`, `rules/*.toml`): configuration as
  code keeps working, and the interface writes the same files.
- **FR-4**: Secrets (CLM key, webhook URL, AI keys) can be entered but are never shown
  again; environment variables and mounted files take precedence.

### Detection

- **FR-10**: A rule is a query, an optional grouping field (host, user, service...), an
  interval, a severity, ATT&CK tags and one detection type:
  - `threshold`;
  - `anomaly`, against a seasonal baseline;
  - `new_value`, after a learning period;
  - `trend`.
- **FR-11**: Rules run on aligned windows, lagging behind the ingestion delay; a failed
  window is replayed, up to `max_catchup`.
- **FR-12**: Anomaly baselines are bootstrapped from history on the first run.
- **FR-13**: A finding is reported once per rule, group and window. `suppress_for`
  limits repeats per group.
- **FR-14**: Each finding carries a summary, the observed and expected values, a score,
  the query, its tags and a few truncated sample log lines.
- **FR-15**: 33 rules are shipped. Eight are original:
  - SSH brute force, as a burst and as an anomaly;
  - SSH login from a new source;
  - first sudo use by an account on a host;
  - web scanning;
  - an HTTP 4xx anomaly;
  - a source going silent;
  - an error trend.

  Two more original rules flag `../` path traversal in web requests and the client
  addresses that probe sensitive paths. 23 more are ported
  from Sigma (web exploitation and injection strings, Linux persistence, log tampering,
  reverse shells, privilege escalation...) and keep the attribution the Detection Rule
  License 1.1 requires (FR-16).
- **FR-16**: A rule derived from a third-party rule keeps its authors, a link to the
  source and the license in its description, and its authors in its tags, which every
  finding carries.
- **FR-17**: A first-seen rule can track the word that follows a marker word in a text
  field (the source address after `from` in an sshd line), for collectors that do not
  parse it.

### Interface

- **FR-20**: The overview shows the engine state, the counters, findings per day and
  severity over 14 days, and the latest findings.
- **FR-21**: The findings list can be filtered by severity and text. A detail panel
  shows the context, the evidence and the AI triage.
- **FR-22**: Rules can be created, edited, enabled, disabled and deleted. The editor
  previews the query over the last 24 hours, per group, before saving.
- **FR-23**: The interface requires an admin token; `clm-sa admin-token` prints it.
- **FR-24**: The interface fits screens from 360 to 2560 pixels and more: text and
  controls grow with the screen, content keeps a readable width.
- **FR-25**: The interface meets WCAG 2.2 AA: contrast, visible keyboard focus, full
  keyboard use, landmarks and labels for screen readers, reduced motion.

### Delivery

- **FR-30**: Findings at or above a severity are written to stdout (JSON lines) and/or
  POSTed to an HTTPS webhook.

### AI triage (optional)

- **FR-40**: The operator chooses the provider (Claude, ChatGPT, Mistral), enters its API
  key, loads the available models, picks one, and chooses the reasoning effort
  (provider default, low, medium, high).
- **FR-41**: New findings at or above a chosen severity are triaged automatically, or
  only on demand.
- **FR-42**: A triage gives a verdict (likely malicious, suspicious, likely benign,
  inconclusive), a confidence, a summary, an analysis, next steps and ATT&CK ids, with
  the model and effort used.
- **FR-43**: The operator can exclude log samples from what is sent, and caps the calls
  per hour.
- **FR-44**: AI never creates, hides or changes a finding; a failing AI setup never stops
  detection.
- **FR-45**: The operator can ask the model to review recent logs: a query, a period
  (5 minutes to 7 days) and a number of lines (up to 1000). The review gives an
  assessment, a summary, observations with excerpts and ATT&CK ids, and queries to dig
  further, which run on a click. Reviews need consent to send log lines (FR-43).
- **FR-46**: Every AI call is listed with its time, purpose, trigger, model, outcome,
  duration and tokens, over 30 days, with totals and the hourly budget in use. The prompt
  and the answer are not kept.
- **FR-47**: The operator can schedule log reviews (a name, a query, a period from 1
  hour to 7 days, a number of lines), up to 10. Each run reviews the last period; a
  failed run is retried after 15 minutes. Runs count against the hourly budget and
  appear with the other reviews, tagged with the schedule name.

## Non-functional requirements

| Id | Requirement |
| --- | --- |
| NFR-1 | Security: see [DEV_RULES.md](DEV_RULES.md). All log content is untrusted. TLS only to CLM, webhooks and AI providers. Secrets are never logged or returned. |
| NFR-2 | Least privilege: the CLM key needs the User role; the container runs as non-root with a read-only root filesystem and no capabilities. |
| NFR-3 | Data minimisation: aggregates rather than logs; evidence reduced and truncated; retention (`storage.retention`, default 90 days) also purges triages. |
| NFR-4 | Bounded resources: response sizes, pages, documents per run, queue sizes, AI calls per hour, lines and patterns per log review. |
| NFR-5 | Operability: `/healthz`, `/readyz`, Prometheus `/metrics`, structured logs on stderr. |
| NFR-6 | Footprint: a single static binary and container image under 100 MB, with one volume. |

## Interfaces

| Interface | Description |
| --- | --- |
| CLM REST API | `logs/search` (queries and aggregations), `logs/fields/capabilities`. |
| AI providers | Anthropic Messages, `OpenAI` Responses, Mistral Chat Completions ([AI.md](AI.md)). |
| HTTP (port 8080) | `/healthz`, `/readyz`, `/metrics` (public); `/` and `/api/*` (admin token). |
| CLI | `clm-sa run`, `once`, `validate`, `fields`, `admin-token`, `healthcheck`. |
| Files | `config.toml`, `rules/*.toml`, `secrets/*`, `state.db` in the data directory. |

## Acceptance

- The suite passes: `cargo test` (unit tests, HTTP API end to end, CLM and AI providers
  against mock servers), `cargo clippy -D warnings` and `cargo deny check`.
- Against a live tenant, every shipped rule evaluates without an API error. This was
  checked on 2026-12-07, and on 2026-12-09 for the 32 rules.
- With a real key, triage and log review work end to end (Anthropic, 2026-12-09).
- The container answers `/healthz` and refuses `/api` without the token (CI).
