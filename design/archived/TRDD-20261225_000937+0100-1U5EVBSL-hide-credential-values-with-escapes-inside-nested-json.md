---
trdd-id: 1U5EVBSL
title: Hide credential values with escapes inside nested JSON
column: complete
status: archived
created: 2026-12-25T00:09:37+0100
updated: 2027-01-02T12:47:19+0100
current-owner: main-agent@report-sanitizer
created-by: main-agent@report-sanitizer
task-type: bugfix
min-approval-requirement: none
assignee: main-agent@report-sanitizer
mandate: true
mandated-by: none
approved: true
approval-judge: main-agent@report-sanitizer
approval-datetime: 2026-12-25T00:09:37+0100
implementation-commits: [94e5a985056948dd57e9aa5a13f8ccac5045cdaa]
---

# Hide credential values with escapes inside nested JSON

## Approval log

- 2026-12-25T00:09:37+0100 — MANDATE issued by main-agent@report-sanitizer (min-approval-requirement: none). Pre-approved: issuer authority >= required approver. No approval request was sent.
2026-12-24, owner (verbatim): "fix all", sent twice. Read as: finish the open issues and fix the defects found while checking them. It does not say merge, so PR 7 stays open until the owner approves.
- 2026-12-25T00:48:48+0100 — column → human_review by main-agent@report-sanitizer. Finished and pushed; waits for the owner to approve the merge.
- 2027-01-02T12:47:19+0100 — COMPLETE by user. Merged with pull request 25 on the owner's order of 2027-01-02 (verbatim): merge everything.

## Implementation evidence

Commit 94e5a985056948dd57e9aa5a13f8ccac5045cdaa in PR 7. A second credential rule reads the escapes of a value one JSON string deep. Tests, worst-case timing and 26780 random comparisons with commit 3925c42: no JSON line newly broken. Limit: a value nested deeper stays visible, as on main. One contrived case shows more than before: a term that holds an escaped quote and a part of a credential value (1 of 26780).

## Acceptance checklist

- [x] CRED_ESCAPED hides values with escapes inside nested JSON; tests in tests/test_sanitize_reports.py pass
