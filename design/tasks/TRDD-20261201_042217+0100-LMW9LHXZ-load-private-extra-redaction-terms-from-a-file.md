---
trdd-id: LMW9LHXZ
title: Load private extra redaction terms from a file
column: backburner
status: tasked
created: 2026-12-01T04:22:17+0100
updated: 2026-12-01T08:38:48+0100
current-owner: main-agent@report-sanitizer
created-by: main-agent@report-sanitizer
task-type: feature
min-approval-requirement: none
assignee: main-agent@report-sanitizer
mandate: true
mandated-by: none
approved: true
approval-judge: main-agent@report-sanitizer
approval-datetime: 2026-12-01T04:22:17+0100
implementation-commits: [0affa8b8d8710d36182acbd8886bc3286b3b781c, 868ff5d90f95dd9542c5f95067afdfe675b669e4]
---

# Load private extra redaction terms from a file

Plugin #6. Optional UTF-8 --extra-file, one literal term per line, precedence and validation; fail before writes without echoing terms; user docs and focused checks.

## Approval log

- 2026-12-01T04:22:17+0100 — MANDATE issued by main-agent@report-sanitizer (min-approval-requirement: none). Pre-approved: issuer authority >= required approver. No approval request was sent.

## Implementation evidence

Local acceptance: focused cases passed for UTF-8 literal terms, argv/env combination, fixed errors before writes, and direct/directory/hardlink input overlaps. README and skill document private file placement. Full release suite not run.

## Acceptance checklist

- [x] Focused tests passed for UTF-8 literal terms, argv and env combination, and invalid or overlapping files failing before writes without echoing terms. CLI help, README, and skill document the option and private file placement.
