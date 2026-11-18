---
trdd-id: HFJT8QHV
title: design/specs/sanitize-reports-spec.md still names core/ and specgrep cannot edit a record-less spec
column: backburner
status: tasked
created: 2026-11-18T16:59:10+0100
updated: 2026-11-18T16:59:10+0100
current-owner: main-agent@report-sanitizer
created-by: main-agent@report-sanitizer
task-type: docs
min-approval-requirement: none
assignee: main-agent@report-sanitizer
mandate: true
mandated-by: none
approved: true
approval-judge: main-agent@report-sanitizer
approval-datetime: 2026-11-18T16:59:10+0100
parent-trdd: S9Y7FUSR
---

# design/specs/sanitize-reports-spec.md still names core/ and specgrep cannot edit a record-less spec

Lines 7 and 24 of design/specs/sanitize-reports-spec.md still name core/. Line 7: the shield core in core/ runs in bun. Line 24: core/cards.ts and core/KNOWN-MISSES.md. Target: line 7 names hooks/secret-shield/; line 24 names hooks/secret-shield/cards.ts and hooks/secret-shield/KNOWN-MISSES.md. The spec cannot be edited with specgrep: specgrep edit takes only a record id, and specgrep lint reports 1 document and 0 record(s) for this spec, so a path or document edit form is needed or the spec must gain a record.

## Approval log

- 2026-11-18T16:59:10+0100 — MANDATE issued by main-agent@report-sanitizer (min-approval-requirement: none). Pre-approved: issuer authority >= required approver. No approval request was sent.
