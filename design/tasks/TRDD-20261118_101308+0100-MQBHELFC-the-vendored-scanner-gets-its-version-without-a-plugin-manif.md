---
trdd-id: MQBHELFC
title: the vendored scanner gets its version without a plugin manifest
column: todo
status: tasked
created: 2026-11-18T10:13:08+0100
updated: 2026-11-18T10:13:08+0100
current-owner: main-agent@report-sanitizer
created-by: main-agent@report-sanitizer
task-type: feature
min-approval-requirement: none
assignee: main-agent@report-sanitizer
mandate: true
mandated-by: none
approved: true
approval-judge: main-agent@report-sanitizer
approval-datetime: 2026-11-18T10:13:08+0100
parent-trdd: S9Y7FUSR
---

# the vendored scanner gets its version without a plugin manifest

Increment 3, decision D2 (open). scan.ts lines 175-177 read .claude-plugin/plugin.json under the plugin root, which this repo does not have, so a scan exits 2. Preferred: a janitor-side change of the version source, then a re-pin, so the vendored file stays byte-identical; the alternatives are a minimal .claude-plugin/plugin.json here or one recorded local patch. Check: a parity run of the janitor scan.ts and this repo scan.ts on one fixture tree under scripts_dev/, comparing only core_sha256 and the per-kind counts of the summary; both exit 0 or 1, never 2.

## Approval log

- 2026-11-18T10:13:08+0100 — MANDATE issued by main-agent@report-sanitizer (min-approval-requirement: none). Pre-approved: issuer authority >= required approver. No approval request was sent.
