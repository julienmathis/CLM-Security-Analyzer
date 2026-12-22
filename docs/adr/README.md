# Architecture decision records

Each significant design decision is recorded here, one file per decision, in the format
of [`0001`](0001-record-architecture-decisions.md). A decision is never edited once
accepted: a later record supersedes it and both link to each other.

| ADR | Title | Status |
| --- | --- | --- |
| [0001](0001-record-architecture-decisions.md) | Record architecture decisions | Accepted |
| [0002](0002-pull-logs-through-the-clm-api.md) | Pull logs through the CLM REST API from a Rust engine | Accepted |
| [0003](0003-detection-as-code-with-four-detectors.md) | Detection as code with four statistical detectors | Accepted |
| [0004](0004-local-sqlite-state.md) | Keep engine state in a local SQLite database | Accepted |
| [0005](0005-embedded-web-interface.md) | Embedded web interface protected by an admin token | Accepted |
| [0006](0006-advisory-llm-triage-with-hosted-providers.md) | Advisory LLM triage with hosted providers | Accepted |
| [0007](0007-rule-queries-follow-the-clm-index.md) | Rule queries follow the CLM index, not generic Lucene | Accepted |
| [0008](0008-journal-every-ai-call.md) | Journal every AI call, without its content | Accepted |
| [0009](0009-on-demand-ai-log-review.md) | On-demand AI log review on a pattern digest | Accepted |
| [0010](0010-port-sigma-rules-under-drl.md) | Ship rules ported from Sigma, under DRL 1.1 | Accepted |
| [0011](0011-fluid-accessible-interface.md) | A fluid, accessible interface | Accepted |
| [0012](0012-scheduled-log-reviews.md) | Scheduled log reviews, one period at a time | Accepted |
| [0013](0013-new-value-word-after-marker.md) | First-seen values taken from the word after a marker | Accepted |
| [0014](0014-apple-container-on-macos.md) | Apple container as a supported runtime on macOS | Accepted |
| [0015](0015-ratio-gate-for-silence.md) | A ratio gate to tell silence from a quieter period | Accepted |

New record: copy the template below to `NNNN-short-title.md`, add it to the table.

```markdown
# NNNN. Title

- Status: Proposed | Accepted | Superseded by NNNN
- Date: YYYY-MM-DD

## Context

What forces the decision: needs, constraints, facts.

## Decision

What we do.

## Consequences

What becomes easier, harder, or must now be watched.

## Alternatives considered

Options rejected, and why.
```
