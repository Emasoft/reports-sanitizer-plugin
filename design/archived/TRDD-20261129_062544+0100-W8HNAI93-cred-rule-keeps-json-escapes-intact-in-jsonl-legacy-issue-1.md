---
trdd-id: W8HNAI93
title: cred rule keeps JSON escapes intact in JSONL (legacy issue 1)
column: published
status: archived
created: 2026-11-29T06:25:44+0100
updated: 2026-11-29T07:07:19+0100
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
implementation-commits: [392ce4b, 29b83ab]
---

# cred rule keeps JSON escapes intact in JSONL (legacy issue 1)

## Approval log

- 2026-11-29T06:25:44+0100 — MANDATE issued by main-agent@report-sanitizer (min-approval-requirement: none). Pre-approved: issuer authority >= required approver. No approval request was sent.
- 2026-11-29T06:36:44+0100 — column → human_review by main-agent@report-sanitizer. fixed in 392ce4b with tests, spec rule c in d2dfac6; only the release box is open
- 2026-11-29T07:07:14+0100 — column → complete by main-agent@report-sanitizer. v0.3.1 released, CI green, legacy issue 1 closed
- 2026-11-29T07:07:16+0100 — column → publish by main-agent@report-sanitizer. v0.3.1 released, CI green, legacy issue 1 closed
- 2026-11-29T07:07:19+0100 — PUBLISHED by main-agent@report-sanitizer. v0.3.1 released, CI green, legacy issue 1 closed.

## Source

Emasoft/report-sanitizer#1 (legacy repo, filed 2026-11-18): `sanitize-reports --stdin` breaks JSONL. Reproduced 2026-11-29 on main: `{"t":"const token = randomBytes(32).toString(\"hex\");"}` becomes `{"t":"const token = [REDACTED]"hex\");"}` and no longer parses. Cause (read in sanitize_reports.py:62-67): the unquoted value class `[^\s\"\x27,;]{8,}` includes the backslash, so it stops at the quote and eats the `\` of `\"`. Also found: a JSON-escaped quoted literal (`password = \"hunter2hunter2\"` inside a JSON string) is not redacted at all.

## Design

SUPERSEDED 2026-11-29 by the reviewed design below (excluding backslash and parentheses would stop hiding secret=p@ss(w0rd)1234 and Windows-path values). (1) The unquoted value class also excludes backslash, `(` and `)`, and is possessive (`{8,}+`) followed by `(?!\()`, so a function-call name is never shortened to dodge the lookahead and a call expression is left alone; a redaction never consumes the escape before a quote. (2) A new value alternative for a JSON-escaped quoted literal `\"...\"` (8+ chars, no quote, backslash or space inside); the key may be escaped-quoted too (`\"password\": \"...\"`); cred_repl keeps the `\"` pair around [REDACTED]. (3) Plain quoted, single-quoted and unquoted letter+digit values behave as before.
REVIEWED DESIGN (2026-11-29, after an adversarial review and a probe of the shield bridge): the shield core's assignment rule breaks no JSON on the same inputs and already hides the escaped-key form {\"password\": \"...\"}; only the Python CRED rule is at fault. (1) The unquoted value class stays as is; cred_repl gives back any trailing backslashes after [REDACTED], so a redaction never ends inside a JSON escape (odd or even count kept byte-exact). (2) cred_repl skips an unquoted value that is an identifier followed by ( (code call, ^[A-Za-z_$][\w$.]*\(), so randomBytes(32).toString(...) stays and p@ss(w0rd)1234 is still hidden. (3) A first value alternative for a JSON-escaped quoted literal \"...\" (8+ chars, no quote, backslash or space inside); the key quote group becomes \\\"|[\"\x27]? so it never captures a lone backslash; cred_repl keeps \"[REDACTED]\" and computes inner as val[2:-2], so a second run is a fixed point. Known limit kept: a value with an escaped quote inside stays visible, as today.
AMENDED 2026-11-29: item (2) of the reviewed design is SUPERSEDED, the code-call skip was dropped in 29b83ab. An adversarial review showed it left ordinary passwords such as Summer2024(!) in clear, which the code before hid; a narrower skip still missed Secret(word)99, and JSON validity needs only item (1). A code call after a credential key is redacted like any value. The issue's second ask (do not redact code) is declined for that reason. The card title's 'skips code expressions' is history.

## Acceptance

- [x] the issue reproducer stays valid JSON; its value is redacted (29b83ab dropped the code-call skip)
- [x] an escaped-quoted literal inside a JSON string is redacted and the line still parses; an escaped-quoted key form too
- [x] existing cred tests pass unchanged; new tests in tests/ cover each case with a JSONL line that must parse after redaction
- [x] README rule c and the --help text match; spec rule c too, made with specgrep edit --path (d2dfac6, e3776a4)
- [x] released, then Emasoft/report-sanitizer#1 answered and closed

## STATE

CLOSING (2026-11-29): released in v0.3.1 (bump b37264e, CI green, install smoke test passed); Emasoft/report-sanitizer#1 answered with the v0.3.1 output and closed, its second ask declined with the Summer2024(!) reason; the v0.3.1 GitHub release notes were corrected because git-cliff listed the dropped code-call skip of 392ce4b as if it shipped.
