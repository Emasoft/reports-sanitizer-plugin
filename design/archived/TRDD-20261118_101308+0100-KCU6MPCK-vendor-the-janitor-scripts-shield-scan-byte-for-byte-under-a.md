---
trdd-id: KCU6MPCK
title: vendor the janitor scripts/shield_scan byte for byte under a second pin
column: complete
status: archived
created: 2026-11-18T10:13:08+0100
updated: 2026-11-18T16:58:50+0100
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
implementation-commits: [cac940d]
---

# vendor the janitor scripts/shield_scan byte for byte under a second pin

Increment 2, after increment 1b. The pin no longer waits for the janitor fix of TRDD-JYZAL6HW (pin note under ## Notes). Files: scripts/shield_scan/ (scan.ts, worker.ts, fileset.ts, redact.ts, jsonl.ts, vault.ts, restore.ts, writeguard.ts) and its tests (jsonl.test.ts, vault.test.ts), scripts/shield_scan/UPSTREAM.json (a new pin, sha256 per file), scripts/sync_core.py (a list of pins), tests/test_core_pin.py (the scanner folder). Check: diff -r of the janitor scripts/shield_scan against this one is empty apart from UPSTREAM.json; bun test on the two test files by absolute path. scan.ts still exits 2 until increment 3.

## Approval log

- 2026-11-18T10:13:08+0100 — MANDATE issued by main-agent@report-sanitizer (min-approval-requirement: none). Pre-approved: issuer authority >= required approver. No approval request was sent.
- 2026-11-18T16:58:41+0100 — acceptance boxes 1 to 4 ticked, by cheap-worker for main-agent: box 1 per main-agent evidence (cmp of each file) and the cac940d --stat (the 10 files plus UPSTREAM.json); box 2 per main-agent evidence and the cac940d diff of scripts/sync_core.py (PIN_FOLDERS list, git grep at cac940d: line 23); box 3 per main-agent evidence (8 passed) and the cac940d diff of tests/test_core_pin.py (git grep at cac940d shows shield_scan refs, lines 14 to 119); box 4 per the worker report reports/sonnet-worker/20261118_164054+0100-kcu6mpck.md (bun test jsonl and vault: 29 pass, 0 fail); the Notes line records the rationale for one commit for both pins, and implementation-commits is set to cac940d
- 2026-11-18T16:58:50+0100 — COMPLETE by main-agent@report-sanitizer. Acceptance checklist 4 of 4 ticked: scanner folder pinned at aac4efb4 per main-agent evidence and worker report; both pins move together.

## STATE

Pin status 2026-11-18: the scanner pin no longer waits; janitor commit aac4efb4 is the pin (details under ## Notes).

## Notes

The scanner pin no longer waits for the janitor prerequisite; pin janitor commit aac4efb4, which holds the version change and the vault fix 3b77af8d (secure_delete ON with readback, WAL checkpoint after delete).
both pins move together on --pull because scan.ts imports the core and must never run on a different janitor commit; cost: the two folders cannot be pinned apart

## Acceptance checklist

- [x] scripts/shield_scan holds the 10 files of janitor aac4efb4 byte for byte plus its own UPSTREAM.json (per main-agent evidence: cmp of each file)
- [x] sync_core.py keeps a list of pins and --check exits 0 (per main-agent evidence)
- [x] tests/test_core_pin.py covers the scanner folder (per main-agent evidence: 8 passed)
- [x] bun test of jsonl.test.ts and vault.test.ts passes (by the worker report reports/sonnet-worker/20261118_164054+0100-kcu6mpck.md: 29 pass)
