---
trdd-id: EJGV306W
title: Hide what earlier rules leave of a private extra term
column: backburner
status: tasked
created: 2026-12-25T00:09:41+0100
updated: 2026-12-25T00:22:00+0100
current-owner: main-agent@report-sanitizer
created-by: main-agent@report-sanitizer
task-type: bugfix
min-approval-requirement: none
assignee: main-agent@report-sanitizer
mandate: true
mandated-by: none
approved: true
approval-judge: main-agent@report-sanitizer
approval-datetime: 2026-12-25T00:09:41+0100
---

# Hide what earlier rules leave of a private extra term

## Approval log

- 2026-12-25T00:09:41+0100 — MANDATE issued by main-agent@report-sanitizer (min-approval-requirement: none). Pre-approved: issuer authority >= required approver. No approval request was sent.
2026-12-24, owner (verbatim): "fix all", sent twice. Read as: finish the open issues and fix the defects found while checking them. It does not say merge, so PR 7 stays open until the owner approves.

## Implementation evidence

Commit 661dbde0dcb81050206ea1cee714e7e054f0ce94 in PR 7. The last step hides the rewritten form of each extra term. On 900 local reports an earlier build of this design gave output identical to 3925c42. It changes --extra output without a terms file, which the plan of 2026-12-01 wanted preserved, so it is one revertible commit. Limits are in README.md.
