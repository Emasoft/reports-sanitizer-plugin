---
trdd-id: KCU6MPCK
title: vendor the janitor scripts/shield_scan byte for byte under a second pin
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

# vendor the janitor scripts/shield_scan byte for byte under a second pin

Increment 2, after increment 1b and after the janitor fix of TRDD-JYZAL6HW. Files: scripts/shield_scan/ (scan.ts, worker.ts, fileset.ts, redact.ts, jsonl.ts, vault.ts, restore.ts, writeguard.ts) and its tests (jsonl.test.ts, vault.test.ts), scripts/shield_scan/UPSTREAM.json (a new pin, sha256 per file), scripts/sync_core.py (a list of pins), tests/test_core_pin.py (the scanner folder). Check: diff -r of the janitor scripts/shield_scan against this one is empty apart from UPSTREAM.json; bun test on the two test files by absolute path. scan.ts still exits 2 until increment 3.

## Approval log

- 2026-11-18T10:13:08+0100 — MANDATE issued by main-agent@report-sanitizer (min-approval-requirement: none). Pre-approved: issuer authority >= required approver. No approval request was sent.
