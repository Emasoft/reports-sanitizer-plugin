---
trdd-id: G3MYQGZ3
title: sanitize-reports neutralizes terminal control characters and invisible bidi or zero-width characters
column: dev
status: tasked
created: 2026-11-26T21:06:03+0100
updated: 2026-11-26T21:15:15+0100
current-owner: main-agent@ai-maestro-janitor
created-by: main-agent@ai-maestro-janitor
task-type: feature
min-approval-requirement: none
assignee: main-agent@ai-maestro-janitor
mandate: true
mandated-by: none
approved: true
approval-judge: main-agent@ai-maestro-janitor
approval-datetime: 2026-11-26T21:06:03+0100
---

# sanitize-reports neutralizes terminal control characters and invisible bidi or zero-width characters

Owner request 2026-11-26 (verbatim): "the apple-docs-search plugin and other projects currently running are in urgent need of sanitize control characters from the reports."

Design: one pass at the START of sanitize_text, before the shield, so an escape sequence inside a token cannot split it and hide it from the redaction rules. ANSI escape sequences (CSI, OSC, two-character ESC, 8-bit CSI) are removed. Every other control is rendered as visible text: C0 except tab, LF and CR, plus DEL and C1, as \xNN; zero-width, word-joiner and bidi controls (U+200B-U+200F, U+202A-U+202E, U+2060-U+2064, U+2066-U+2069) as <U+XXXX>. NUL stays fail-closed (binary input is refused before this pass) and a BOM is left alone, both pinned by tests/test_stdin_mode.py. Counted under the kind control, so --scan reports them as findings. Idempotent: the output holds no control characters.

## Acceptance
- [x] neutralize_controls added and called first in sanitize_text
- [x] tests/test_control_chars.py passes
- [x] tests/test_stdin_mode.py still passes
- [ ] Release path (decided 2026-11-26 by main-agent@ai-maestro-janitor, owner order to publish as Emasoft/reports-sanitizer-plugin on the Emasoft/emasoft-plugins marketplace): this checkout gains plugin packaging and is pushed to the NEW repo Emasoft/reports-sanitizer-plugin, which becomes canonical. Emasoft/report-sanitizer is left untouched so commit-pinned raw URLs (the janitor CI pins 16c9a12c) keep resolving; retiring it is a later, separate step. No PRRD or project-id exists in this repo yet.

## Approval log

- 2026-11-26T21:06:03+0100 — MANDATE issued by main-agent@ai-maestro-janitor (min-approval-requirement: none). Pre-approved: issuer authority >= required approver. No approval request was sent.
