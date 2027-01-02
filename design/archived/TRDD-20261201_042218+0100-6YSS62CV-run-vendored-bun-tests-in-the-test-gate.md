---
trdd-id: 6YSS62CV
title: Run vendored Bun tests in the Test gate
column: complete
status: archived
created: 2026-12-01T04:22:18+0100
updated: 2027-01-02T12:47:14+0100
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
- 2026-12-25T01:12:46+0100 — column → human_review by main-agent@report-sanitizer. Finished in PR 7; waits for the owner to approve the merge.
- 2027-01-02T12:47:14+0100 — COMPLETE by user. Merged with pull request 25 on the owner's order of 2027-01-02 (verbatim): merge everything.

## Implementation evidence

2026-12-24: the core tests no longer ship with the plugin. CI checks out the commit pinned in UPSTREAM.json, runs scripts/sync_core.py --check on it and then plain bun test inside it, once per tested OS in the existing Test gate (3663cf1). Actionlint passed locally. Candidate GitHub CI not run; Windows remains untested.
2026-12-25: commit d024198c092b64b850baf39dc17931c8e633a603. sync_core.py also hashes the vendored copy and refuses an empty path; tests use a temporary vault. On 2026-12-24 a test run without this wrote one made-up key into the real vault of the owner's machine; the owner was told.

## Acceptance checklist

- [x] CI runs the tests of the pinned core from a checkout of its commit (.github/workflows/ci.yml); green on pull request 25
