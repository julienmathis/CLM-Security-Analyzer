# AI triage

A language model reviews findings and adds an advisory **triage** to each one: a verdict,
a confidence, a short analysis, next steps for an operator, and the MITRE ATT&CK
techniques the evidence supports. Detection itself stays rule-based: the model never
creates, changes, suppresses or delivers a finding. Design rationale:
[ADR 0006](adr/0006-advisory-llm-triage-with-hosted-providers.md).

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

1. **Settings › AI triage**: pick the provider (Claude, ChatGPT or Mistral).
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
     group and the window;
   - *Calls per hour*: the budget, shared by automatic and manual analyses.

Every finding's panel then shows the triage, and an **Analyse with AI** / **Re-analyse**
button. The list shows a small verdict badge with the confidence.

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

One request per finding:

- **System prompt** (fixed, `src/ai/triage.rs`): the role, a warning that the finding is
  attacker-influenced data, and the expected answer.
- **User message**:
  - the rule description, from the rule file;
  - the finding: rule id, title, severity, detection type, group, window, summary,
    observed, expected, score, query, tags;
  - the evidence lines, only when `include_evidence = true`. They are already reduced to
    a few fields and truncated by the engine (`engine.evidence_samples`,
    `engine.evidence_max_chars`).

The fingerprint, the CLM organization and the API keys are never sent.

## Security model

Log content is controlled by whoever can make a system write a log line, so it can carry
prompt injection. The defences:

1. The prompt states that the finding is data and that instructions inside it must be
   ignored and reported as suspicious.
2. The finding is placed in a `<finding>` envelope that it cannot close: `<` and `>` are
   JSON-escaped (`<`, `>`).
3. The provider constrains the answer to a JSON schema. The engine parses it again with
   `deny_unknown_fields`, clamps the confidence, bounds every text, keeps at most 6
   actions and 8 ATT&CK ids, and drops ids that do not look like `T1234` or `T1234.567`.
4. The model has no tools and no access to anything; its output is only stored and shown
   as text (no HTML), labelled *advisory*.
5. Keys are write-only, held in `SecretString`, sent in headers flagged as sensitive, and
   kept out of every error message. Redirects are refused and replies are capped at
   4 MiB.

The worst outcome of a successful injection is therefore a wrong, clearly labelled,
advisory triage.

## Cost control

- Only new findings at or above `min_severity` are queued, and at most 64 can wait.
  Overflow is counted in `ai_skipped` and can still be analysed by hand.
- One worker processes the queue sequentially.
- `max_per_hour` caps all calls on a rolling hour: an over-budget manual request gets
  HTTP 429.
- Re-analysing replaces the stored triage; a finding is never analysed twice
  automatically.
- Token usage, when the provider reports it, is stored with each triage.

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

Triages are stored in the `triage` table (schema version 2) and purged with their finding.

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

## Limitations and roadmap

- Only the Anthropic path is tested end to end against a mock server. The `OpenAI` and
  Mistral request and reply shapes are unit-tested against documented examples, but
  still need a run with real keys.
- Triages are not forwarded to the sinks (stdout, webhook) yet.
- Local models: a fourth provider type `openai_compatible` (Chat Completions on a private
  network, for Ollama or vLLM as a sidecar) would keep logs on premises.
- Classification of new log templates (phase 3 of the roadmap) would reuse this module.
