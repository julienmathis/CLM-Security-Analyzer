# 0009. On-demand AI log review on a pattern digest

- Status: Accepted; extended by [0012](0012-scheduled-log-reviews.md)
- Date: 2026-12-09

## Context

Triage (ADR 0006) only looks at findings, and a tenant with few rules or quiet thresholds
produces few of them. Operators wanted the model to read logs directly and say what
stands out. A naive approach, sending raw logs, does not scale: an hour of a busy tenant
holds tens of thousands of lines, most of them repetitive, and CLM returns the most
recent lines first, so a single read of 1000 lines covered five seconds of a one-hour
window on the live tenant.

## Decision

- A **log review** is requested by an operator: a CLM query, a period (5 minutes to 7
  days) and a number of lines to read (at most 1000).
- The window is cut into up to 10 slices of at least 5 minutes, each read with an equal
  share of the lines, so the sample spans the whole period.
- Lines are reduced to a few fields (`compact_document`, as for evidence) and grouped
  into **patterns**: lines whose message only differs by its numbers share a pattern,
  counted, with first and last time, up to three hosts and services, and one example
  line (400 characters at most).
- The model receives at most 60 patterns: half the most frequent, half the rarest, since
  rare lines are often the interesting ones. They travel in a `<logs>` envelope that log
  content cannot close, under a system prompt that declares them data.
- The answer is schema-constrained and validated like a triage: an assessment
  (`nothing_notable`, `worth_a_look`, `suspicious`, `likely_malicious`), a summary, up
  to 8 observations (title, severity, explanation, up to 3 excerpts, ATT&CK ids) and up
  to 5 suggested CLM queries. An empty or stand-in
  summary ("placeholder") is rejected as a degenerate answer.
- A review is advisory: it is stored (`log_reviews`) and shown, never turned into a
  finding. Suggested queries are only run when an operator clicks them.
- Reviews send log lines, so they require `ai.include_evidence = true`, and they share
  the hourly budget and the journal (ADR 0008).

## Consequences

- One review of a busy hour costs about 10 to 20 thousand input tokens, whatever the
  volume of logs.
- The digest hides lines whose only difference is textual (two user names are two
  patterns, two IP addresses are one). Counts are per pattern, not per entity.
- Suggested queries may still be invalid for CLM: the prompt states the index rules
  (ADR 0007), and the review page runs them through the normal API, which reports
  errors.

## Alternatives considered

- **Scheduled reviews**: deferred; they would need their own budget and a way to report
  results without creating findings.
- **Sending raw lines**: more faithful for a narrow query, but expensive and dominated by
  noise on broad ones.
- **Letting the model call CLM (tools)**: rejected, as in ADR 0006: no tools for a model
  that reads attacker-controlled text.
