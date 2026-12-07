# 0005. Embedded web interface protected by an admin token

- Status: Accepted
- Date: 2026-12-07

## Context

Users asked for a turnkey product: start the container, open a page, configure
everything. Configuration as code must keep working. The interface displays log content,
which attackers control.

## Decision

- A single-page application in plain JavaScript (`ui/`), embedded in the binary with
  `include_str!`, served on the health port. No build step, no third-party code.
- The interface writes the same files as a human would (`config.toml`, rule files,
  secrets with mode 0600), then a supervisor rebuilds the engine. Without a
  configuration, the process starts in the `unconfigured` state.
- Every `/api` route needs one admin token, sent as a bearer header and kept in
  `sessionStorage`. There are no cookies, so there is no CSRF exposure.
- Secrets are write-only.
- Strict CSP (`default-src 'none'`). The DOM is built with `textContent` only.

## Consequences

- One artifact to ship and audit; the interface version always matches the engine.
- A single shared admin role: there are no users or permissions. That is enough for a
  self-hosted tool, but it is not multi-tenant.
- There is no TLS in the binary: publish on localhost, or behind a TLS reverse proxy.
- Editing a rule from the interface drops the comments of its file (TOML rewrite).

## Alternatives considered

- **React or another framework**: it needs a build toolchain and brings dependencies,
  for a few screens.
- **Configuration through environment variables only**: not turnkey, and it cannot preview
  rules.
