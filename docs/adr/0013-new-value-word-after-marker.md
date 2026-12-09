# 0013. First-seen values taken from the word after a marker

- Status: Accepted
- Date: 2026-12-09

## Context

Two shipped first-seen rules, a new SSH source address and a new sudo user, tracked
parsed fields (`attributes.source.address`, `attributes.user.name`). The live tenant, a
typical setup, keeps syslog lines whole in `body.message`: the fields do not exist, so
the rules could never fire. The values sit at a predictable place in the line:
`... Accepted publickey for root from 192.0.2.10 port 22` and
`... session opened for user root(uid=0) by alice(uid=1000)`.

## Decision

- `new_value` gets an optional `after` parameter: one word (1 to 32 characters, no
  whitespace). The tracked value is the word that follows its first whole-word
  occurrence in `field`.
- The word is cleaned: a `(...)` suffix is dropped, then quotes, brackets, `,` and `;`
  around it, then a trailing `:` or `.`. An empty result, a missing marker or a
  non-text field skips the document.
- The value is taken from the full text, then truncated to 256 characters like any
  tracked value.
- The SSH rule tracks the word after `from`; the sudo rule reads the pam_unix session
  line and tracks the word after `by`. Both now scope their query to the program
  (`sshd`, `sudo`).

## Consequences

- The rules work on raw syslog without collector changes. A collector that parses the
  fields can still be used: track the field, without `after`.
- Changing a rule's field or marker resets its learned values (the semantic hash
  covers the detection), so the learning period starts again.
- Lines whose format differs (another word order, a localised message) are skipped
  silently, not misread.

## Alternatives considered

- **Regular expressions**: the general answer, but a new dependency (`regex`) and a
  catastrophic-pattern and performance surface on attacker-controlled text, for two
  rules. Can be added later if more formats need it.
- **Asking operators to parse the fields in their collector**: the right long-term
  setup, but the shipped rules should work on a default installation.
