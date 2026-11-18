---
trdd-id: IJ9C8MBE
title: a shield-scan command beside sanitize-reports with its own exit codes
column: todo
status: tasked
created: 2026-11-18T10:13:09+0100
updated: 2026-11-18T10:13:09+0100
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
---

# a shield-scan command beside sanitize-reports with its own exit codes

Increment 4, decision D3. A Python wrapper for the scanner (name to choose), a pyproject.toml scripts entry, tests/test_shield_scan_cli.py. The output and exit codes of sanitize_reports.py do not change: the janitor parses its summary line and blocks a commit on any non-zero exit (janitor scripts/lib/redact_staged_reports.py lines 34 and 92). Check: uv run pytest tests/test_sanitize_reports.py tests/test_stdin_mode.py tests/test_scan_mode.py tests/test_groups.py; the janitor tests/test_redact_staged_reports.py against the installed sanitize-reports.

## Approval log

- 2026-11-18T10:13:09+0100 — MANDATE issued by main-agent@report-sanitizer (min-approval-requirement: none). Pre-approved: issuer authority >= required approver. No approval request was sent.
