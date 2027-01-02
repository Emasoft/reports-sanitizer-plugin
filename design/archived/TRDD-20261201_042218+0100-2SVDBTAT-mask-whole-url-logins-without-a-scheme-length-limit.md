---
trdd-id: 2SVDBTAT
title: Mask whole URL logins without a scheme length limit
column: complete
status: archived
created: 2026-12-01T04:22:18+0100
updated: 2027-01-02T12:45:38+0100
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
implementation-commits: [0affa8b8d8710d36182acbd8886bc3286b3b781c]
---

# Mask whole URL logins without a scheme length limit

One synthetic report probe retained username after password masking. Preserve exact non-login text, marker boundaries, JSONL validity, idempotency, and existing worst-case timing tests.

## Approval log

- 2026-12-01T04:22:18+0100 — MANDATE issued by main-agent@report-sanitizer (min-approval-requirement: none). Pre-approved: issuer authority >= required approver. No approval request was sent.
- 2026-12-25T01:12:40+0100 — column → human_review by main-agent@report-sanitizer. Finished in PR 7; waits for the owner to approve the merge.
- 2027-01-02T12:45:38+0100 — COMPLETE by user. Merged with pull request 25 on the owner's order of 2027-01-02 (verbatim): merge everything.

## Implementation evidence

Local acceptance: inert long-scheme regression fixed; focused exact decoded JSONL test passed for non-login text, markers, and idempotence. Existing timing module passed on the earlier URL implementation snapshot. Full release suite not run.

## Acceptance checklist

- [x] The long-scheme regression passed with exact decoded JSONL, unchanged non-login text and markers, and an identical second pass. All seven timing tests passed on fd7c34f.
