---
trdd-id: RMZBXBU1
title: sanitize-reports leaves shield markers alone and the email gap is recorded
column: todo
status: tasked
created: 2026-11-18T10:13:09+0100
updated: 2026-11-18T10:13:09+0100
current-owner: main-agent@report-sanitizer
created-by: main-agent@report-sanitizer
task-type: security
min-approval-requirement: none
assignee: main-agent@report-sanitizer
mandate: true
mandated-by: none
approved: true
approval-judge: main-agent@report-sanitizer
approval-datetime: 2026-11-18T10:13:09+0100
parent-trdd: S9Y7FUSR
---

# sanitize-reports leaves shield markers alone and the email gap is recorded

Increment 5, decision D6. PROTECT in sanitize_reports.py line 70 does not match the shield marker [REDACTED-BY-SECRET-SHIELD. Type: K. ID: UUID] (inferred from the regex, not run), so the Python rules could rewrite inside a marker. Add the marker shape to PROTECT; new tests/test_shield_marker.py: a marker gets 0 replacements, a second run changes nothing, and the email gap is shown (an address hidden by sanitize-reports is shown by the scanner unless its email pass runs). Check: the new test file; a dry run over reports/ gives 0 replacements.

## Approval log

- 2026-11-18T10:13:09+0100 — MANDATE issued by main-agent@report-sanitizer (min-approval-requirement: none). Pre-approved: issuer authority >= required approver. No approval request was sent.
