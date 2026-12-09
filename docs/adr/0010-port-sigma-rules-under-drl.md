# 0010. Ship rules ported from Sigma, under DRL 1.1

- Status: Accepted
- Date: 2026-12-09

## Context

Eight hand-written rules cover little. SigmaHQ maintains thousands of community rules
under the Detection Rule License 1.1, which allows reuse and modification if the authors,
a link to the rule and the license are kept, and if "messages based on matches" (our
findings) keep the authors. A generic Sigma converter is on the roadmap, but CLM's index
(ADR 0007) makes a mechanical translation unreliable: `body.message` has no positions, so
phrases must become sets of words.

## Decision

- Port a reviewed selection by hand: 23 rules from 22 Sigma rules, pinned at commit
  `06c6890432a01ba6112b448642308ac0e52696d9`, in `rules/40-sigma-web.toml` (web access
  logs) and `rules/41-sigma-linux.toml` (syslog). Rules that need fields the tenant does
  not have, phrases made only of punctuation, or that would be too noisy as word sets,
  are left out.
- Each ported rule keeps the upstream title, id, authors, pinned URL and the license in
  its `description`, and states its approximations ("Modified: ..."). Its tags carry
  `sigma`, `sigma.id=<uuid>` and one `sigma.author=<name>` per author: tags are copied
  into every finding, which satisfies the attribution required for matches.
- A test fails if a rule tagged `sigma` lacks its id, an author, the link or the license.
- Matching on keyword fields uses wildcards (`attributes.path:*../../../etc/*`), checked
  on a live tenant: CLM accepts leading and infix wildcards on keyword fields.
- Every query was run against the live tenant before shipping: all are accepted; most
  match nothing over 7 days, as expected for exploitation signatures. Two complex ones
  (`web.exploit.java_payload`, `web.injection.sql`) return HTTP 502 over a 7-day window
  but run over the 5-minute windows the engine uses.
- A broader, non-Sigma rule `web.traversal.dot_segments` complements them: the tenant
  shows real `../` traversal attempts that the Sigma patterns, which need a target under
  `/etc/`, miss.

## Consequences

- Detection coverage grows from 8 to 32 rules, all threshold-based (one event in 5
  minutes, grouped by source address or host, repeats suppressed).
- Word-set matching is broader than Sigma's substrings: some rules can fire on benign
  text containing the same words. The preview and the AI triage help to tune them.
- New shipped rule files only reach installations whose rules directory is empty (first
  start); existing installations copy them by hand (see HANDOFF).
- Updating from upstream is manual: the pinned commit says which version was ported.

## Alternatives considered

- **Automatic Sigma conversion** (pySigma backend): no backend for CLM, and the phrase
  limitation needs per-rule judgement. Kept on the roadmap.
- **Elastic or Wazuh rules**: licenses (Elastic License, GPL) do not allow this reuse
  (ARCHITECTURE.md, sources).
