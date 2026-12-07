# 0004. Keep engine state in a local SQLite database

- Status: Accepted
- Date: 2026-12-06 (recorded 2026-12-07)

## Context

The engine needs checkpoints per rule, aggregated series for baselines, the values
already seen, the findings (for deduplication and the interface), and now AI triages. The
data volume is small (aggregates, not logs), and the product must stay one container.

## Decision

Use SQLite (WAL mode) in the data volume, accessed through `rusqlite` on blocking
threads. The schema is versioned with `PRAGMA user_version` and migrated forward at
start-up: version 1 holds the engine state, version 2 adds the `triage` table.

## Consequences

- No external service to run, back up or secure; one file to back up.
- One writer process: the engine cannot be scaled horizontally on the same volume. That
  is acceptable for one CLM organization per instance.
- Personal data (users, addresses in `seen_values`, evidence in findings) lives in that
  file: it is covered by `storage.retention` and by the volume permissions.

## Alternatives considered

- **PostgreSQL**: a second container and credentials to manage, for no need we have.
- **Writing state back into CLM**: no write API suited to random access.
