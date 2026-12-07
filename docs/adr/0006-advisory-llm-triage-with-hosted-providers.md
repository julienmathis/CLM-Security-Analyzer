# 0006. Advisory LLM triage with hosted providers

- Status: Accepted
- Date: 2026-12-07

## Context

Findings tell an operator what crossed a threshold. They do not say whether it matters,
or what to check next. Users asked to plug in Claude, Mistral or ChatGPT, and to choose
the provider, the model, the reasoning effort and the API key from the interface. Two
facts shape the design:

- The findings and their evidence lines come from logs that attackers can write to, so
  they can carry prompt injection.
- Logs leave the premises when they are sent to a hosted model.

## Decision

- Add an `ai` module with three provider clients behind one interface. Each client uses
  the provider's native API and its own structured-output mechanism:

  | Provider | Endpoint | Structured output | Effort |
  | --- | --- | --- | --- |
  | Anthropic | `POST /v1/messages` | `output_config.format` | `output_config.effort` |
  | `OpenAI` | `POST /v1/responses` (`store: false`) | `text.format` | `reasoning.effort` |
  | Mistral | `POST /v1/chat/completions` | `response_format` | `reasoning_effort` |

  They are raw HTTP calls with `reqwest`, the HTTP client the engine already uses. There
  are no provider SDKs: there is no official Rust SDK, and three community crates would
  triple the supply-chain surface.

- The model is **advisory**. It only adds a triage to an existing finding: verdict,
  confidence, summary, analysis, next steps, ATT&CK ids. It never creates, changes,
  suppresses or delivers a finding.

- Defence against prompt injection:
  - The system prompt declares the finding to be data.
  - The finding travels inside a `<finding>` envelope that it cannot close (`<` and `>`
    are JSON-escaped).
  - The answer is constrained to a JSON schema by the provider, then validated and
    bounded again in code: enum verdict, clamped confidence, length caps, ATT&CK id
    format.
  - The model gets no tools. The interface renders the answer as text.

- Cost and data control:
  - Triage runs off the detection path, in a single worker fed by a bounded queue (64).
  - An hourly budget (`max_per_hour`, default 30) is shared by automatic and manual
    calls.
  - Automatic triage only runs above a severity threshold (`min_severity`, default
    medium).
  - `include_evidence` decides whether the sample log lines are sent.
  - The interface states which provider receives the data.

- Keys: one write-only key file per provider (`secrets/ai_<provider>_key`, mode 0600),
  so that switching provider keeps the other keys. `CLM_SA_AI_API_KEY_FILE` and
  `CLM_SA_AI_API_KEY` override them.

- Effort: `default` sends no effort parameter and works with every model; `low`,
  `medium` and `high` map to each provider's own parameter.

- Anthropic: models that support it get server-side fallbacks (`fallbacks: "default"`),
  because security content can trigger safety refusals. A final refusal is reported as an
  error and nothing is stored.

## Consequences

- Operators get a first opinion and next steps per finding, at a bounded and visible
  cost.
- Detection does not depend on the provider: an unusable AI configuration is reported in
  the status (`ai.state = error`), and the engine keeps running.
- Hosted models receive log excerpts. This is opt-in, the data sent can be reduced
  (`include_evidence = false`), and the provider is named in the interface. `OpenAI`
  responses are not stored (`store: false`).
- The model list comes from each provider's `/v1/models`. No model id is hard-coded except
  a suggested default for Anthropic (`claude-opus-5-5`) and Mistral
  (`mistral-medium-latest`).
- A model that does not support an effort level answers with an error, shown as is.
  `default` always works.
- Request shapes are tested against recorded replies; only the Anthropic path is tested
  end to end, against a mock server. The `OpenAI` and Mistral paths still need a test with
  real keys.

## Alternatives considered

- **Local model through an OpenAI-compatible sidecar** (Ollama, vLLM): it keeps logs on
  premises and remains on the roadmap. It needs a fourth provider type
  (`openai_compatible`, Chat Completions over a private network) rather than reusing one
  of these clients.
- **CLM `log-analysis/summary`**: it needs no infrastructure, but it needs the Editor
  role, and it gives a summary without a verdict or structure.
- **LLM-driven detection**: it is costly at log volume, non-deterministic, and exposed to
  injection. It was rejected; rules stay the source of findings.
