---
trdd-id: W8HNAI93
title: cred rule keeps JSON escapes intact and skips code expressions (legacy issue 1)
column: todo
status: tasked
created: 2026-11-29T06:25:44+0100
updated: 2026-11-29T06:26:04+0100
current-owner: main-agent@report-sanitizer
created-by: main-agent@report-sanitizer
task-type: bugfix
min-approval-requirement: none
assignee: main-agent@report-sanitizer
mandate: true
mandated-by: none
approved: true
approval-judge: main-agent@report-sanitizer
approval-datetime: 2026-11-29T06:25:44+0100
release-via: publish
relevant-rules: []
---

# cred rule keeps JSON escapes intact and skips code expressions (legacy issue 1)

## Approval log

- 2026-11-29T06:25:44+0100 — MANDATE issued by main-agent@report-sanitizer (min-approval-requirement: none). Pre-approved: issuer authority >= required approver. No approval request was sent.

## Source

Emasoft/report-sanitizer#1 (legacy repo, filed 2026-11-18): `sanitize-reports --stdin` breaks JSONL. Reproduced 2026-11-29 on main: `{"t":"const token = randomBytes(32).toString(\"hex\");"}` becomes `{"t":"const token = [REDACTED]"hex\");"}` and no longer parses. Cause (read in sanitize_reports.py:62-67): the unquoted value class `[^\s\"\x27,;]{8,}` includes the backslash, so it stops at the quote and eats the `\` of `\"`. Also found: a JSON-escaped quoted literal (`password = \"hunter2hunter2\"` inside a JSON string) is not redacted at all.

## Design

(1) The unquoted value class also excludes backslash, `(` and `)`, and is possessive (`{8,}+`) followed by `(?!\()`, so a function-call name is never shortened to dodge the lookahead and a call expression is left alone; a redaction never consumes the escape before a quote. (2) A new value alternative for a JSON-escaped quoted literal `\"...\"` (8+ chars, no quote, backslash or space inside); the key may be escaped-quoted too (`\"password\": \"...\"`); cred_repl keeps the `\"` pair around [REDACTED]. (3) Plain quoted, single-quoted and unquoted letter+digit values behave as before.

## Acceptance

- [ ] the issue reproducer stays valid JSON and is not redacted (code expression)
- [ ] an escaped-quoted literal inside a JSON string is redacted and the line still parses; an escaped-quoted key form too
- [ ] existing cred tests pass unchanged; new tests in tests/ cover each case with a JSONL line that must parse after redaction
- [ ] README rule c and the --help text match; the spec rule c waits for the specgrep document edit (TRDD-HFJT8QHV)
- [ ] released, then Emasoft/report-sanitizer#1 answered and closed
