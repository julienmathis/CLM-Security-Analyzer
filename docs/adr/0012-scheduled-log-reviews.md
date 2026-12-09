# 0012. Scheduled log reviews, one period at a time

- Status: Accepted; extends [0009](0009-on-demand-ai-log-review.md)
- Date: 2026-12-09

## Context

Log reviews (ADR 0009) only ran when an operator asked. The first reviews on the live
tenant were the most useful AI output so far: they named the brute-forcing addresses,
the scanners and the noisy service accounts, none of which raised a finding. Operators
wanted them to run on their own, without a second budget to manage and without turning
reviews into findings.

## Decision

- A scheduled review is a name, a CLM query, a period (`every`, 1 hour to 7 days) and a
  number of lines (1 to 1000), in `config.toml` under `[[ai.scheduled_reviews]]`, at most
  10. The interface adds and deletes them through `/api/ai/schedules`, which validates
  the whole configuration before writing it and reloads the engine.
- A dedicated task, started next to the engine when AI is ready, checks every minute.
  A schedule is due when a full period of ingested logs has passed since the end of the
  window of its last successful run, or at once if it never ran. Each run reviews the
  last period (`[now - delay - every, now - delay]`).
- After a failure (budget, provider, CLM), the window end is not advanced and the run is
  tried again after 15 minutes, not at every check.
- The last run of each schedule (time, window end, outcome, review id, error) is kept in
  a new `ai_schedules` table (schema version 4), so restarts and reloads do not trigger
  extra runs.
- Runs reuse the log review path unchanged: same digest, prompt and validation, same
  hourly budget, journaled with the trigger `scheduled` and the schedule name in the
  label. The stored review carries the schedule name.

## Consequences

- An outage costs one review, not one per missed period: the history is not replayed.
  Periods missed while the engine was down are not reviewed.
- Schedules compete with triage for `max_per_hour`; a burst of findings can delay a
  scheduled run by 15 minutes or more. Ten hourly schedules alone would take 10 calls an
  hour: the operator sizes the budget.
- Results are visible in the interface only. Forwarding reviews to the sinks is a
  separate decision (they are not findings).

## Alternatives considered

- **A cron expression**: more flexible, but a parser to write and test, and runs at fixed
  wall-clock times would bunch together. A period is enough for "every 6 hours".
- **Replaying missed periods**: faithful, but an outage of a few days would spend the
  budget on old logs at restart.
- **A separate budget per schedule**: more predictable for each schedule, but a second
  knob for operators; the shared rolling budget already bounds the total.
- **Rules that call the model**: rejected; detection stays rule-based (ADR 0006).
