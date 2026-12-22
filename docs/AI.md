# AI analysis

A language model helps an operator in two advisory ways:

- **Triage**: it reviews findings and adds to each one a verdict, a confidence, a short
  analysis, next steps, and the MITRE ATT&CK techniques the evidence supports.
- **Log review**: on request, it reads a digest of recent logs and says what stands out.

Detection itself stays rule-based: the model never creates, changes, suppresses or
delivers a finding. Every call is listed in *AI history*. Design rationale:
[ADR 0006](adr/0006-advisory-llm-triage-with-hosted-providers.md),
[ADR 0008](adr/0008-journal-every-ai-call.md),
[ADR 0009](adr/0009-on-demand-ai-log-review.md).

## Providers

| Provider | API used | Key | Model list |
| --- | --- | --- | --- |
| Claude (Anthropic) | `POST /v1/messages` | `x-api-key` | `GET /v1/models` |
| ChatGPT (`OpenAI`) | `POST /v1/responses`, `store: false` | `Authorization: Bearer` | `GET /v1/models`, text models only |
| Mistral AI | `POST /v1/chat/completions` | `Authorization: Bearer` | `GET /v1/models`, chat models only |

All three constrain the answer to the same JSON schema (structured outputs). The endpoint
can be replaced (`base_url`) by a proxy or a regional gateway exposing the same API; it
must be HTTPS.

## Set it up from the interface

1. **Settings › AI analysis**: pick the provider (Claude, ChatGPT or Mistral).
2. Paste the provider's API key. It is stored in `secrets/ai_<provider>_key` (mode
   0600) and never sent back to the browser. Each provider keeps its own key.
3. **Test key and load models**: this lists the models the key can use and fills the
   *Model* field's suggestions.
4. Choose the **reasoning effort**:
   - *Provider default* sends nothing and works with every model.
   - *Low*, *Medium* and *High* map to the provider's own parameter. A model without a
     reasoning control rejects them, and the error is shown.
5. Decide what is automatic, then **Save and apply**:
   - *Analyse new findings automatically*, and from which severity;
   - *Send sample log lines*: when off, the model only sees the rule, the counts, the
     group and the window, and log review is unavailable;
   - *Calls per hour*: the budget, shared by automatic and manual analyses.

Every finding's panel then shows the triage, and an **Analyse with AI** / **Re-analyse**
button. The list shows a small verdict badge with the confidence.

## Log review

**Log review** in the menu asks the model what stands out in recent logs:

1. Write a CLM query, or pick a preset (security logs, SSH, web access, web errors,
   everything).
2. Choose the period (15 minutes to 7 days) and how many lines to read (200, 500 or
   1000).
3. **Review with AI**. A review takes 10 to 60 seconds.

How the logs are read:

- The period is cut into up to 10 slices of at least 5 minutes; each slice gets an equal
  share of the lines, so the sample spans the whole period (CLM returns the most recent
  lines first).
- Each line is reduced to its time, service, host, severity and message (400 characters).
- Lines whose message only differs by its numbers (ids, ports, IP addresses, times) are
  grouped into one **pattern**, with a count, first and last time, up to three hosts
  and services, and one example.
- The model receives at most 60 patterns: half the most frequent, half the rarest.

The answer: an assessment (*nothing notable*, *worth a look*, *suspicious*, *likely
malicious*), a summary, up to 8 observations (severity, explanation, excerpts copied from
the logs, ATT&CK ids) and up to 5 queries to dig further. **Review** next to a query
fills the form with it and runs it. Reviews are kept (latest first) and purged with the
retention.

A review of a busy hour costs about 10 to 20 thousand input tokens and 1 to 2 thousand
output tokens.

### Scheduled reviews

The **Scheduled reviews** card of the same page runs reviews on their own
([ADR 0012](adr/0012-scheduled-log-reviews.md)): a name, a query, a period (every hour,
6 hours, 12 hours, day or week) and a number of lines.

- Each run reviews the logs of the last period, up to the ingestion delay. After an
  outage, the next run covers the last period only: missed periods are not replayed.
- Runs go through the hourly budget and the journal like any call (trigger
  *scheduled*). A run that fails (budget, provider, CLM) is tried again 15 minutes
  later; the card shows the last outcome, its error and the next run.
- Results appear in *Previous reviews*, tagged with the schedule name. Like any review,
  they never create a finding.
- Schedules are stored in `config.toml` (`[[ai.scheduled_reviews]]`), at most 10, and
  their last run in the state database. They need AI enabled with *Send sample log
  lines* on; otherwise every run fails with that reason.

Cost: a 6-hourly review of the security logs (500 lines) is 4 calls and about 70
thousand input tokens a day with Claude Haiku 5.5 (measured on 2026-12-09: 16.8
thousand input and 2.2 thousand output tokens per run).

## AI history

**AI history** lists every call to the provider over 30 days:

- totals: calls, errors, calls refused by the budget, input and output tokens;
- the last hour against `max_per_hour`;
- one row per call: time, purpose (finding triage, log review, key test), automatic,
  manual or scheduled, the finding or the query (prefixed with the schedule name), provider, model and effort, outcome and error,
  duration, tokens. A triage row links to its finding.

The journal never keeps the prompt or the answer.

## Configuration file

```toml
[ai]
enabled = true
provider = "anthropic"        # anthropic | openai | mistral
model = "claude-opus-5-5"     # as listed by the provider
effort = "default"            # default | low | medium | high
# base_url = "https://llm-gateway.example.com"   # optional, HTTPS only
api_key_file = "/var/lib/clm-sa/secrets/ai_anthropic_key"
auto_triage = true            # triage new findings automatically
min_severity = "medium"       # ...from this severity
include_evidence = true       # send the sample log lines
max_per_hour = 30             # rolling budget (automatic + manual), 1-1000
timeout = "2m"                # per call, 5s-10m
max_output_tokens = 16000     # reasoning included, 256-64000

[[ai.scheduled_reviews]]      # up to 10; needs include_evidence = true
name = "daily-security"       # [a-z0-9][a-z0-9_-]{0,39}, unique
query = "service_name:security"
every = "1d"                  # 1h-7d; each run reads the last period
max_docs = 500                # lines read, 1-1000
```

Key resolution order: `CLM_SA_AI_API_KEY_FILE`, then `ai.api_key_file`, then
`CLM_SA_AI_API_KEY`. The key is never written to `config.toml`.

### How effort is sent

| Effort | Anthropic | `OpenAI` | Mistral |
| --- | --- | --- | --- |
| `default` | nothing (model default) | nothing | nothing |
| `low` / `medium` / `high` | `output_config.effort` | `reasoning.effort` | `reasoning_effort` |

Anthropic models that support it get `fallbacks: "default"`: if the model declines a
request on safety grounds, which security content can trigger, the API retries on a
fallback model. A final refusal is reported and nothing is stored.

## What is sent

One request per finding triage:

- **System prompt** (fixed, `src/ai/triage.rs`): the role, a warning that the finding is
  attacker-influenced data, and the expected answer.
- **User message**:
  - the rule description, from the rule file;
  - the finding: rule id, title, severity, detection type, group, window, summary,
    observed, expected, score, query, tags;
  - the evidence lines, only when `include_evidence = true`. They are already reduced to
    a few fields and truncated by the engine (`engine.evidence_samples`,
    `engine.evidence_max_chars`).

One request per log review: the operator's query, the period, the counts, and the
patterns (see *Log review*), inside a `<logs>` envelope.

The fingerprint, the CLM organization and the API keys are never sent.

## Security model

Log content is controlled by whoever can make a system write a log line, so it can carry
prompt injection. The defences:

1. The prompt states that the finding (or the logs) is data and that instructions inside
   it must be ignored and reported as suspicious.
2. The finding is placed in a `<finding>` envelope, and log patterns in a `<logs>`
   envelope, that they cannot close: `<` and `>` are JSON-escaped (`\u003c`, `\u003e`).
3. The provider constrains the answer to a JSON schema. The engine parses it again with
   `deny_unknown_fields`, clamps the confidence, bounds every text and list (6 actions and
   8 ATT&CK ids for a triage; 8 observations, 3 excerpts each, 5 queries for a review),
   drops ids that do not look like `T1234` or `T1234.567`, and rejects an empty
   or stand-in answer (a summary that only says "placeholder").
4. The model has no tools and no access to anything; its output is only stored and shown
   as text (no HTML), labelled *advisory*. Suggested queries only run when an operator
   clicks them.
5. Keys are write-only, held in `SecretString`, sent in headers flagged as sensitive, and
   kept out of every error message. Redirects are refused and replies are capped at
   4 MiB.

The worst outcome of a successful injection is therefore a wrong, clearly labelled,
advisory triage or review.

## Cost control

- Only new findings at or above `min_severity` are queued, and at most 64 can wait.
  Overflow is counted in `ai_skipped` and can still be analysed by hand.
- One worker processes the queue sequentially.
- `max_per_hour` caps all calls on a rolling hour: an over-budget manual request gets
  HTTP 429.
- Re-analysing replaces the stored triage; a finding is never analysed twice
  automatically.
- Token usage, when the provider reports it, is stored with each triage and review, and
  in the journal.
- A log review reads at most 1000 lines and sends at most 60 patterns.
- Scheduled reviews: at most 10, each at most once an hour, retried at most every 15
  minutes after a failure, and counted in `max_per_hour`.

Metrics (`/metrics`, and the counters in `/api/status`): `clmsa_ai_requests_total`,
`clmsa_ai_errors_total`, `clmsa_ai_triaged_total`, `clmsa_ai_skipped_total`.

## API

| Route | Purpose |
| --- | --- |
| `GET /api/status` | `ai.state`: `disabled`, `ready` (provider, model, effort, auto) or `error` (message). |
| `GET/PUT /api/settings` | `ai` section; `ai_api_key` (write-only) in `PUT`; `ai_keys` reports which providers have a stored key. |
| `POST /api/ai/models` | `{provider, base_url?, api_key?}` → models available to the key (also a key test). |
| `POST /api/findings/{fingerprint}/triage` | Triage one finding now. `409` when AI is off, `429` over budget, `502` provider error. |
| `GET /api/findings` | Each triaged finding carries `triage`. |
| `POST /api/ai/reviews` | `{query, window, max_docs?}` → a log review. `window` from `5m` to `7d`, `max_docs` 1–1000 (500). `409` when AI is off or log lines may not be sent, `429` over budget, `502` CLM or provider error. |
| `GET /api/ai/reviews?limit=` | Latest reviews (20 by default). |
| `GET /api/ai/calls?days=&limit=` | The call journal (30 days by default), totals, last hour, `max_per_hour`. |
| `GET /api/ai/schedules` | Scheduled reviews with their last run (`last`) and `next_run`; `running` is false while AI is not ready. |
| `POST /api/ai/schedules` | `{name, query, every, max_docs?}` → adds one to `config.toml` and reloads. `409` if the name exists, `422` when invalid or AI is not set up. |
| `DELETE /api/ai/schedules/{name}` | Removes it and forgets its runs; past reviews are kept. |

Triages (`triage`), reviews (`log_reviews`), the journal (`ai_calls`) and the last run of
each schedule (`ai_schedules`) are stored in the state database (schema version 4); all
but the schedules are purged with the retention.

## Troubleshooting

| Symptom | Cause |
| --- | --- |
| `ai.state = error`, "API key not found" | AI enabled without a key for the selected provider. |
| "rejected the API key (HTTP 401)" | Wrong key, or a key for another provider or project. |
| HTTP 400 mentioning `effort` or `reasoning` | The model has no reasoning control: choose *Provider default*. |
| HTTP 400 mentioning `json_schema` or `response_format` | The model does not support structured outputs: pick a recent model. |
| "the model declined to answer" | Safety refusal; on Anthropic, fallbacks were tried first. |
| "AI budget reached" | `max_per_hour` calls in the last hour; wait, or raise it. |
| "incomplete answer" | The model hit `max_output_tokens`: raise it or lower the effort. |
| "the model returned an empty review" | A degenerate answer (empty, or just "placeholder"), frequent with a small model at low effort: 19 of 57 scheduled reviews over two weeks. A scheduled review is retried by itself; otherwise run it again, or raise the effort. |
| A suggested query fails with HTTP 400 | The model wrote a phrase on `body.message`: keep single words joined with `AND` ([RULES.md](RULES.md)). |
| A scheduled review shows "enable Send sample log lines" | Reviews send log lines: turn the option on in Settings › AI analysis. |
| A log review only covers one host or service | The query is too broad for the number of lines: narrow it (`service_name:...`) or read more lines. |

## Limitations and roadmap

- The Anthropic path runs against the real API (2026-12-09, Claude Haiku 5.5: 3 triages,
  4 log reviews) and a mock server. The `OpenAI` and Mistral request and reply shapes are
  unit-tested against documented examples, but still need a run with real keys.
- Scheduled reviews share the hourly budget with triage: a burst of findings can delay
  a run by 15 minutes or more. There is no separate budget per schedule.
- Triages are not forwarded to the sinks (stdout, webhook) yet.
- Local models: a fourth provider type `openai_compatible` (Chat Completions on a private
  network, for Ollama or vLLM as a sidecar) would keep logs on premises.
- Classification of new log templates (phase 3 of the roadmap) would reuse this module.
