# 0002. Pull logs through the CLM REST API from a Rust engine

- Status: Accepted
- Date: 2026-12-06 (recorded 2026-12-07)

## Context

Centreon Log Management (CLM) stores the logs and exposes a REST API: search with
Quickwit query syntax, server-side time-series aggregations, field capabilities. We want
security analysis on top of it without changing CLM, deployable by any CLM customer, with
a small attack surface and a predictable footprint.

## Decision

- A standalone engine, `clm-sa`, written in Rust, polls the API on a schedule. It never
  receives logs directly.
- Counting and bucketing are pushed to CLM (`aggregation`, `max_hits = 0`); documents are
  downloaded only to read values or as evidence.
- It runs as one container (distroless, non-root, read-only root filesystem) with one
  volume.
- The API key needs the User role only.

## Consequences

- No change to CLM, no agent on the monitored hosts, and the least privilege needed.
- Detection latency is bounded by the rule interval plus the ingestion delay (minutes,
  not seconds). This is fine for the targeted detections; it does not replace real-time
  alerting.
- The engine depends on undocumented API behaviours (response shapes, rate limits). They
  were checked against a live tenant on 2026-12-07; see ADR 0007.
- Rust gives memory safety on hostile input, a small static binary and predictable
  memory use, at the cost of a smaller contributor pool than Python or Go.

## Alternatives considered

- **Stream logs from the collectors** (OTLP fan-out): real time, but it means touching
  every pipeline and handling the full volume.
- **Run inside CLM** (Quickwit plugins, CLM alert rules): no access to the CLM codebase,
  and CLM alerts cannot express baselines or "never seen before".
- **Python**: faster to prototype, but heavier image and weaker guarantees on
  attacker-controlled input.
