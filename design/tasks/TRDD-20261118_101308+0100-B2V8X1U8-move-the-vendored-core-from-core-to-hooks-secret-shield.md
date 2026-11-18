---
trdd-id: B2V8X1U8
title: move the vendored core from core to hooks/secret-shield
column: todo
status: tasked
created: 2026-11-18T10:13:08+0100
updated: 2026-11-18T16:42:53+0100
current-owner: main-agent@report-sanitizer
created-by: main-agent@report-sanitizer
task-type: refactor
min-approval-requirement: none
assignee: main-agent@report-sanitizer
mandate: true
mandated-by: none
approved: true
approval-judge: main-agent@report-sanitizer
approval-datetime: 2026-11-18T10:13:08+0100
parent-trdd: S9Y7FUSR
implementation-commits: [cbb7bfc]
---

# move the vendored core from core to hooks/secret-shield

Increment 1b (decision D1 option b). git mv core/ hooks/secret-shield/ (own files too); update shield_bridge.ts lines 13-14, scripts/sync_core.py line 19, tests/test_core_pin.py (CORE, OWN_FILES, docstring) and tests/test_drive_guard_timing.py (the comment that names core/home.ts). Vendor redact_bridge.ts, register.ts and rows.ts too, so the core hash equals the janitor core hash. Check: uv run pytest tests/test_core_pin.py tests/test_shield_bridge.py. The edits are predicted from a read, not tested.

## Approval log

- 2026-11-18T10:13:08+0100 — MANDATE issued by main-agent@report-sanitizer (min-approval-requirement: none). Pre-approved: issuer authority >= required approver. No approval request was sent.
