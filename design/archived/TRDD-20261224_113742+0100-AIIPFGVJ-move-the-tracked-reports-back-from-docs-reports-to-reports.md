---
trdd-id: AIIPFGVJ
title: Move the tracked reports back from docs/reports to reports
column: complete
status: archived
created: 2026-12-24T11:37:42+0100
updated: 2027-01-02T12:47:16+0100
current-owner: main-agent@report-sanitizer
created-by: main-agent@report-sanitizer
task-type: infra
min-approval-requirement: none
assignee: main-agent@report-sanitizer
mandate: true
mandated-by: none
approved: true
approval-judge: main-agent@report-sanitizer
approval-datetime: 2026-12-24T11:37:42+0100
implementation-commits: [1d6ffca808246fadf9fa573b2826a86e17eca5f9, 797898176be2b3d71df02abd259773da765ce226]
---

# Move the tracked reports back from docs/reports to reports

The .gitignore comment calls /reports/ ignored and docs/reports/ TEMPORARY until CPV drops its rule. Emasoft/claude-plugins-validation#275 closed on 2026-11-28, and the owner rule is that reports/ is tracked. Steps: in a clone, remove the .gitignore block, git mv docs/reports to reports, run the pinned strict validator, Checkov, cspell and sanitize-reports --scan reports. Known: sanitize-reports flags 3 version strings in 2 files; reword them. Remove private details first: local machine paths, a session scratch path and a listing of the user's shield folder. The pinned validator was not yet tested without the .gitignore line. Move only if all pass. Not part of PR 7: the moved files would enter its Lint scope. The 15 files are old worker reports; nothing outside design/archived links to them.

## Approval log

- 2026-12-24T11:37:42+0100 — MANDATE issued by main-agent@report-sanitizer (min-approval-requirement: none). Pre-approved: issuer authority >= required approver. No approval request was sent.
2026-12-24, owner (verbatim): "fix all", sent twice. Read as: finish the open issues and fix the defects found while checking them. It does not say merge, so PR 7 stays open until the owner approves.
- 2026-12-25T00:48:55+0100 — column → human_review by main-agent@report-sanitizer. Finished and pushed; waits for the owner to approve the merge.
- 2027-01-02T12:47:16+0100 — COMPLETE by user. Merged with pull request 25 on the owner's order of 2027-01-02 (verbatim): merge everything.

## Implementation evidence

2026-12-25: done in its own branch from main, chore/tracked-reports. The pinned strict validator accepts reports/ without the ignore line.

## Acceptance checklist

- [x] The tracked reports stand in reports/ and the folder is not ignored
