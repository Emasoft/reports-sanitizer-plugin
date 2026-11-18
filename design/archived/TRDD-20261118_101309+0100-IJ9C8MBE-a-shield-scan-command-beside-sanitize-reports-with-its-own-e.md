---
trdd-id: IJ9C8MBE
title: a shield-scan command beside sanitize-reports with its own exit codes
column: complete
status: archived
created: 2026-11-18T10:13:09+0100
updated: 2026-11-18T17:16:31+0100
current-owner: main-agent@report-sanitizer
created-by: main-agent@report-sanitizer
task-type: feature
min-approval-requirement: none
assignee: main-agent@report-sanitizer
mandate: true
mandated-by: none
approved: true
approval-judge: main-agent@report-sanitizer
approval-datetime: 2026-11-18T10:13:09+0100
parent-trdd: S9Y7FUSR
implementation-commits: [8ea5028]
---

# a shield-scan command beside sanitize-reports with its own exit codes

Increment 4, decision D3. A Python wrapper for the scanner (name to choose), a pyproject.toml scripts entry, tests/test_shield_scan_cli.py. The output and exit codes of sanitize_reports.py do not change: the janitor parses its summary line and blocks a commit on any non-zero exit (janitor scripts/lib/redact_staged_reports.py lines 34 and 92). Check: uv run pytest tests/test_sanitize_reports.py tests/test_stdin_mode.py tests/test_scan_mode.py tests/test_groups.py; the janitor tests/test_redact_staged_reports.py against the installed sanitize-reports.

## Approval log

- 2026-11-18T10:13:09+0100 — MANDATE issued by main-agent@report-sanitizer (min-approval-requirement: none). Pre-approved: issuer authority >= required approver. No approval request was sent.
- 2026-11-18T17:16:31+0100 — COMPLETE by main-agent@report-sanitizer. archived as complete (from column todo).

## Acceptance checklist

- [x] a shield-scan command (shield_scan_cli.py) with scan.ts exit codes plus 4 (no bun) and 2 (scan.ts or pyproject unreadable), and sanitize-reports unchanged (by main-agent run: tests/test_shield_scan_cli.py 13 passed, ruff clean)
- [x] bun never runs in the scanned folder: a preload bunfig.toml there does not run (by main-agent run, same 13 tests)
- [x] the card check: the four sanitize-reports test files pass (by main-agent run: 133 passed) and janitor tests/test_redact_staged_reports.py against the installed sanitize-reports passes (by main-agent run: 5 passed)

## Notes

[project.scripts] is declarative only; the repo has no [build-system]; the install is the README symlink.
