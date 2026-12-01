---
trdd-id: 2SVDBTAT
title: Mask whole URL logins without a scheme length limit
column: backburner
status: tasked
created: 2026-12-01T04:22:18+0100
updated: 2026-12-01T04:22:18+0100
current-owner: main-agent@report-sanitizer
created-by: main-agent@report-sanitizer
task-type: bugfix
min-approval-requirement: none
assignee: main-agent@report-sanitizer
mandate: true
mandated-by: none
approved: true
approval-judge: main-agent@report-sanitizer
approval-datetime: 2026-12-01T04:22:18+0100
---

# Mask whole URL logins without a scheme length limit

One synthetic report probe retained username after password masking. Preserve exact non-login text, marker boundaries, JSONL validity, idempotency, and existing worst-case timing tests.

## Approval log

- 2026-12-01T04:22:18+0100 — MANDATE issued by main-agent@report-sanitizer (min-approval-requirement: none). Pre-approved: issuer authority >= required approver. No approval request was sent.
