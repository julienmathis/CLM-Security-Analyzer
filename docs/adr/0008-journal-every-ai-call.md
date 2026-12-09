# 0008. Journal every AI call, without its content

- Status: Accepted
- Date: 2026-12-09

## Context

AI calls cost money, send data to a third party, and can fail in many ways (key, budget,
refusal, malformed answer). Operators asked for a page listing every call. Until now the
only traces were four counters and the triage stored on a finding: a failed call, a call
over budget or a key test left nothing behind.

## Decision

- Every call to a provider is written to an `ai_calls` table (schema version 3), whatever
  its outcome: triage (automatic or manual), log review, model listing (key test).
- A row records the time, duration, purpose, trigger, provider, model, effort, subject
  (finding fingerprint or review query), outcome (`ok`, `error`, `skipped` when the
  hourly budget refused it), the error message, the prompt size in characters and the
  token usage reported by the provider. A reply that fails validation still records its
  tokens, since they were billed.
- The journal never stores the prompt or the answer: the logs they contain are already
  bounded elsewhere (evidence, digest), and a second copy would widen what a stolen
  volume exposes.
- Error messages are the `AiError` texts, which never carry keys or URLs (ADR 0006), cut
  to 500 characters.
- Rows follow `storage.retention`. A failure to write the journal is logged and never
  fails the call.
- The interface has an *AI history* page: totals over 30 days, usage of the hourly
  budget, and the table of calls with filters. `GET /api/ai/calls` serves it.

## Consequences

- Operators can answer "what did we send, when, to whom, and what did it cost" without
  provider dashboards.
- One more write per call, negligible next to the call itself.
- Debugging a bad answer needs a replay: the content is not kept by design.

## Alternatives considered

- **Storing prompts and answers**: useful for debugging, but it duplicates log content
  and model output outside the bounded places they already live in.
- **Metrics only** (Prometheus counters per purpose and outcome): no per-call detail, no
  link to the finding.
