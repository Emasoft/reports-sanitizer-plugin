---
trdd-id: MRU56J4R
title: opt-in group uuid that redacts UUID-shaped session and message ids (issue 1)
column: backburner
status: tasked
created: 2026-11-28T06:02:57+0100
updated: 2026-11-28T06:02:58+0100
current-owner: main-agent@report-sanitizer
created-by: main-agent@report-sanitizer
task-type: feature
min-approval-requirement: none
assignee: main-agent@report-sanitizer
mandate: true
mandated-by: none
approved: true
approval-judge: main-agent@report-sanitizer
approval-datetime: 2026-11-28T06:02:57+0100
---

# opt-in group uuid that redacts UUID-shaped session and message ids (issue 1)

## Approval log

- 2026-11-28T06:02:57+0100 — MANDATE issued by main-agent@report-sanitizer (min-approval-requirement: none). Pre-approved: issuer authority >= required approver. No approval request was sent.

## Source

Requested 2026-11-28 by the Claude session "Fix CLI parsing of config paths that start with --" in Emasoft/reports-sanitizer-plugin#1: tracked reports carried transcript message ids (id=<uuid>:0), trufflehog's NpmToken detector flagged them and blocked a release, and sanitize-reports changed 0 lines, so 35 --extra flags were needed. Ask: --group uuid. Not assigned by the owner yet (RULE 1): parked in backburner.
