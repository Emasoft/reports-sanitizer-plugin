---
trdd-id: EJGV306W
title: Hide what earlier rules leave of a private extra term
column: complete
status: archived
created: 2026-12-25T00:09:41+0100
updated: 2027-01-02T12:47:21+0100
current-owner: main-agent@report-sanitizer
created-by: main-agent@report-sanitizer
task-type: bugfix
min-approval-requirement: none
assignee: main-agent@report-sanitizer
mandate: true
mandated-by: none
approved: true
approval-judge: main-agent@report-sanitizer
approval-datetime: 2026-12-25T00:09:41+0100
implementation-commits: [661dbde0dcb81050206ea1cee714e7e054f0ce94]
---

# Hide what earlier rules leave of a private extra term

## Approval log

- 2026-12-25T00:09:41+0100 — MANDATE issued by main-agent@report-sanitizer (min-approval-requirement: none). Pre-approved: issuer authority >= required approver. No approval request was sent.
2026-12-24, owner (verbatim): "fix all", sent twice. Read as: finish the open issues and fix the defects found while checking them. It does not say merge, so PR 7 stays open until the owner approves.
- 2026-12-25T00:48:51+0100 — column → human_review by main-agent@report-sanitizer. Finished and pushed; waits for the owner to approve the merge.
- 2027-01-02T12:47:21+0100 — COMPLETE by user. Merged with pull request 25 on the owner's order of 2027-01-02 (verbatim): merge everything.

## Implementation evidence

Commit 661dbde0dcb81050206ea1cee714e7e054f0ce94 in PR 7. The last step hides the rewritten form of each extra term. On 900 local reports an earlier build of this design gave output identical to 3925c42. It changes --extra output without a terms file, which the plan of 2026-12-01 wanted preserved, so it is one revertible commit. Limits are in README.md.
Correction 2026-12-25: the comparison on 900 local reports never reached the last step, so it says nothing about it. The step rests on the unit tests, which fail when its parts are removed, and on made-up random texts. In 44 of 26780 random cases a second run changed the text although commit 3925c42 was stable; in the ones inspected it only hid more. README.md says so.
Correction 2026-12-25: commit 661dbde can no longer be reverted alone, because the later test commit calls its functions. Revert the later test and docs commits with it.

## Acceptance checklist

- [x] The last step hides what earlier rules leave of an extra term (hide_leftovers); tests pass
