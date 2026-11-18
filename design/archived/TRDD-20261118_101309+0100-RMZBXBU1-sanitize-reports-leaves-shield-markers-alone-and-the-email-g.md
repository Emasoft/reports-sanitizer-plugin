---
trdd-id: RMZBXBU1
title: sanitize-reports leaves shield markers alone and the email gap is recorded
column: complete
status: archived
created: 2026-11-18T10:13:09+0100
updated: 2026-11-18T17:16:23+0100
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
implementation-commits: [3b3cb85]
---

# sanitize-reports leaves shield markers alone and the email gap is recorded

Increment 5, decision D6. PROTECT in sanitize_reports.py line 70 does not match the shield marker [REDACTED-BY-SECRET-SHIELD. Type: K. ID: UUID] (inferred from the regex, not run), so the Python rules could rewrite inside a marker. Add the marker shape to PROTECT; new tests/test_shield_marker.py: a marker gets 0 replacements, a second run changes nothing, and the email gap is shown (an address hidden by sanitize-reports is shown by the scanner unless its email pass runs). Check: the new test file; a dry run over reports/ gives 0 replacements.

## Approval log

- 2026-11-18T10:13:09+0100 — MANDATE issued by main-agent@report-sanitizer (min-approval-requirement: none). Pre-approved: issuer authority >= required approver. No approval request was sent.
- 2026-11-18T17:16:23+0100 — COMPLETE by main-agent@report-sanitizer. archived as complete (from column todo).

## Acceptance checklist

- [x] shield and janitor markers are never rewritten by term rules (by main-agent run: the old 568ab6e code rewrote the marker for --extra stripe, --extra 3f2a9c1e, --user stripe, --host stripe, e.g. Type: [REDACTED]-key; the 3b3cb85 code left all four byte for byte)
- [x] tests/test_shield_marker.py covers markers, a second run, the email gap, the term cases and the pattern equality with redact.ts (by main-agent run: 133 passed over the seven shared test files; the test_e mutation check by worker report)
- [x] a dry run over reports/ gives 0 replacements, and the dry run does scan files (by main-agent run: 0 replacements, 1 skipped reports/.DS_Store; a probe copy with one fake address gave 1 replacement)
