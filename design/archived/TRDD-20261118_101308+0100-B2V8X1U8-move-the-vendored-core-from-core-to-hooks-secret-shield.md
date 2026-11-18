---
trdd-id: B2V8X1U8
title: move the vendored core from core to hooks/secret-shield
column: complete
status: archived
created: 2026-11-18T10:13:08+0100
updated: 2026-11-18T16:56:33+0100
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
- 2026-11-18T16:56:22+0100 — acceptance boxes 1 to 4 ticked, by cheap-worker for main-agent: box 1 per commit cbb7bfc --stat (core files renamed to hooks/secret-shield, git ls-files core lists 0 files) and the card Files sentence; box 2 per worker report reports/cheap-worker/20261118_162506+0100-inc1b.md (repo and janitor coreSha256 both 0ab2ac7d...) plus main-agent evidence that the three added files are byte-identical to janitor 507c5f7c; box 3 per the cbb7bfc diff (sync_core.py, shield_bridge.ts, sanitize_reports.py, README.md, tests/test_core_pin.py, tests/test_drive_guard_timing.py, tests/test_shield_bridge.py now name hooks/secret-shield, and grep of core/ in those files finds nothing); box 4 per main-agent evidence (41 passed)
- 2026-11-18T16:56:33+0100 — COMPLETE by main-agent@report-sanitizer. Acceptance checklist 4 of 4 ticked: core move verified against commit cbb7bfc, worker report inc1b and main-agent test evidence.

## Acceptance checklist

- [x] every vendored core file lives under hooks/secret-shield/ at its janitor-relative path (cbb7bfc renames)
- [x] the core hash of this tree equals the janitor one (by the worker report reports/cheap-worker/20261118_162506+0100-inc1b.md; the three added files are byte-identical to janitor 507c5f7c, per main-agent evidence)
- [x] the paths in sync_core.py, shield_bridge.ts, the tests, sanitize_reports.py and README.md follow the move (cbb7bfc diff)
- [x] sync_core.py --check exits 0 and test_core_pin.py with test_shield_bridge.py pass (per main-agent evidence: 41 passed)
