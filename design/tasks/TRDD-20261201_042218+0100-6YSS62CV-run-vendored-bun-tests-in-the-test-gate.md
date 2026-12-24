---
trdd-id: 6YSS62CV
title: Run vendored Bun tests in the Test gate
column: backburner
status: tasked
created: 2026-12-01T04:22:18+0100
updated: 2026-12-01T07:54:35+0100
current-owner: main-agent@report-sanitizer
created-by: main-agent@report-sanitizer
task-type: infra
min-approval-requirement: none
assignee: main-agent@report-sanitizer
mandate: true
mandated-by: none
approved: true
approval-judge: main-agent@report-sanitizer
approval-datetime: 2026-12-01T04:22:18+0100
implementation-commits: [a35f8e0febdac26985cb4de6be127236ba843793]
---

# Run vendored Bun tests in the Test gate

Plugin #6. Both vendored suites once per tested OS alongside pytest; preserve required Test gate and workflow permissions; audit action refs; Windows is untested, not a new lane.

## Approval log

- 2026-12-01T04:22:18+0100 — MANDATE issued by main-agent@report-sanitizer (min-approval-requirement: none). Pre-approved: issuer authority >= required approver. No approval request was sent.

## Implementation evidence

2026-12-24: the core tests no longer ship with the plugin. CI checks out the commit pinned in UPSTREAM.json, runs scripts/sync_core.py --check on it and then plain bun test inside it, once per tested OS in the existing Test gate (3663cf1). Actionlint passed locally. Candidate GitHub CI not run; Windows remains untested.
