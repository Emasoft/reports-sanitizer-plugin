---
trdd-id: RBN29LYO
title: Import a reviewed Core tag with coverage fixes
column: complete
status: archived
created: 2026-12-01T04:22:19+0100
updated: 2027-01-02T12:47:26+0100
current-owner: main-agent@report-sanitizer
created-by: main-agent@report-sanitizer
task-type: infra
min-approval-requirement: none
assignee: main-agent@report-sanitizer
mandate: true
mandated-by: none
approved: true
approval-judge: main-agent@report-sanitizer
approval-datetime: 2026-12-01T04:22:19+0100
unblock-when: [decision:reviewed-core-tag]
blocked-by: []
blocker-probe: gh issue view 22 --repo Emasoft/secrets-shield-core --json state --jq .state
blocker-holds-if: not-match:^CLOSED$
pre-block-column: 
---

# Import a reviewed Core tag with coverage fixes

## ⏵ STATE — READ THIS FIRST ON RESUME (authoritative; supersedes the body) — 2026-12-01

2027-01-02: the pin stands at v0.4.4 on branch chore/cloud-migration (issues #24 and #26), not merged. What is left: the merge, then close this card. Everything below is history. 2026-12-24: PR 7 ships core v0.2.1 (the target of the owner approval of 2026-12-11), runtime files and licence texts only (vendor_into.py --only, 3663cf1), so the upstream tests no longer ship; CI runs them from a checkout of the pinned commit. OPEN on this card: the update to v0.4.0, the latest stable core. It is tested (247 Python tests, output compared on 2569 reports) but the commit gate refused it, and it exists only as local commit 4b8c4dc, which the claude-autocommit plugin made with git hooks off (ai-maestro-janitor issue 460), so that commit is not an approval. UBS reports one critical in vendored core/patterns.ts:880, a false positive (it compares a quote character; secrets-shield-core issue 22). NEXT ACTION: update to a core release without the finding, or to v0.4.0 if the owner allows the exception; redo the comparison for any newer version. 2026-12-11: the owner ordered the newest core release; v0.2.1 was committed as ff116bd. Older note: The probe checks one necessary condition; issue closure does not certify a tag.

Core tag wait waived by the owner 2026-12-11; target of the open update v0.4.0 or later. Core suite at v0.4.0: 17 timing failures at host load 180, to be read again on CI. Memory pages updated 2026-12-24. Never edit vendor manually; verify hashes and both consumers.
Validator check (2026-12-01T06:53:43+0100): error-level validation still reports BLOCKER-RELEASED for the external-only Core dependency (3-pillars-tasks-management issue #3). This does not resolve the upstream prerequisites.

## Approval log

- 2026-12-01T04:22:19+0100 — MANDATE issued by main-agent@report-sanitizer (min-approval-requirement: none). Pre-approved: issuer authority >= required approver. No approval request was sent.
- 2026-12-01T05:45:12+0100 — column → blocked. No reviewed Core tag covers the agreed cases; v0.1.2 remains the newest verified tag. Upstream issues #7, #8, and #9 remain open.
- 2026-12-11T17:23:01+0100 — OWNER ORDER (verbatim): "use the most up to date secrets-shield-core and publish". Target is core tag v0.2.1. Vendored and staged, not committed: UBS refuses 20 critical findings in vendor/secrets-shield-core/core/tests/patterns.test.ts; waiting for the owner.
- 2026-12-11T21:48:38+0100 — OWNER (verbatim): "go on", answering: commit the vendored core with UBS in advisory mode for that one commit, push the branch, merge PR #7 once its checks pass, run publish.py on main.
- 2027-01-02T12:29:00+0100 — note by main-agent@report-sanitizer: pin moved to v0.4.3 (issue #24), then to v0.4.4 (issue #26). Whole output lines compared with v0.4.3 and v0.4.2: 22,001 made-up lines, none differs. 1,595 tests of the core pass.
- 2027-01-02T12:47:26+0100 — COMPLETE by user. Merged with pull request 25 on the owner's order of 2027-01-02 (verbatim): merge everything. Cleared blocked-by (--clear-blocker override).

## Acceptance checklist

- [x] The pin stands at v0.4.4 and sync_core.py --check finds no difference
- [x] 22,001 made-up lines come out the same as with v0.4.2
