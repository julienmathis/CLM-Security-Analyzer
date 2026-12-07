# 0001. Record architecture decisions

- Status: Accepted
- Date: 2026-12-07

## Context

The engine was designed quickly, across several sessions, by people and assistants who
do not share a memory. Choices made early (polling the API, local state, an embedded
interface, an LLM integration) constrain later ones, and the reasons behind them are lost
when they only live in a conversation or a commit message.

## Decision

Record every architecturally significant decision as a short Markdown file in
`docs/adr/`, numbered, with its context, the decision, its consequences and the
alternatives considered. Decisions taken before this record (0002 to 0005) are written
down retroactively.

## Consequences

- A reviewer can check a change against the decisions it relies on.
- Changing a decision means writing a new record that supersedes the old one.
- `HANDOFF.md` points here for the "why"; `docs/ARCHITECTURE.md` describes the "what".

## Alternatives considered

- Design notes in `ARCHITECTURE.md` only: they describe the current state, not why other
  options were dropped.
