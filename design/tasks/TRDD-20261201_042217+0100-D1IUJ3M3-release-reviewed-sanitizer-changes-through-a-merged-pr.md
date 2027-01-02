---
trdd-id: D1IUJ3M3
title: Release reviewed sanitizer changes through a merged PR
column: blocked
status: tasked
created: 2026-12-01T04:22:17+0100
updated: 2026-12-25T00:13:43+0100
current-owner: main-agent@report-sanitizer
created-by: main-agent@report-sanitizer
task-type: infra
min-approval-requirement: none
assignee: main-agent@report-sanitizer
mandate: true
mandated-by: none
approved: true
approval-judge: main-agent@report-sanitizer
approval-datetime: 2026-12-01T04:22:17+0100
unblock-when: [trdd:RBN29LYO terminal, decision:verified-pr-first-publisher]
blocked-by: [TRDD-RBN29LYO, gh:Emasoft/claude-plugins-validation#313]
blocker-probe: gh issue view 313 --repo Emasoft/claude-plugins-validation --json state --jq .state
blocker-holds-if: not-match:^CLOSED$
pre-block-column: backburner
---

# Release reviewed sanitizer changes through a merged PR

## ⏵ STATE — READ THIS FIRST ON RESUME (authoritative; supersedes the body) — 2026-12-01

2027-01-02: pull request 25 is merged (91f6971); it holds everything since 0.3.3 and core v0.4.4. The next release is not prepared and not approved by the owner. It changes exit codes and the place of the scripts, so the version goes up by more than a patch; docs/HANDOFF.md lists what changes for users. The marketplace entry names no tag, so new installs already take main. Everything below is history. 2026-12-24: PR 7 ships core v0.2.1 without its tests, which clears the Checkov failure in Lint; it is to be merged under the owner approval of 2026-12-11 (push, merge once its checks pass) and only when they pass. Publishing is a separate step and not done. publish.py checks no branch: run it only on an up-to-date main, with no other session or auto-commit writing in the folder. Its secret scan skips .github and .gitignore; both were scanned by hand on 2026-12-24, 0 findings. CPV v5.39.7 has a PR-first release (publish.py --prepare, then --release-reviewed), seen in its template and not tried here. 2026-12-11: the owner ordered a publish with core v0.2.1 and answered go on to: vendor commit with UBS advisory for that one commit, push the branch, merge PR #7 after its checks pass, run publish.py on main (direct push, CPV #313 waived for this release only). Every other release condition below stays in force. Older note: The verified Core tag inventory remains at v0.1.2; Core issues #7, #8 and #9 and CPV #313 are open. Local checkpoints: CI a35f8e0, docs 868ff5d, Python and tests 0affa8b, dependency metadata b3b3e45. Focused Python checks and scoped UBS passed. Pinned strict CPV with native skillaudit exited 0 with five pipeline-drift warnings; the unchanged publisher credential scan exited 0, no credentials detected. Candidate checks do not replace pre-push full suites or release verification. No push or release. NEXT ACTION: verify and import a reviewed Core tag, verify the supported PR-first publisher path, then run all release gates. Closing #313 alone does not establish that path.

Publish only after a reviewed Core tag, passing full Python and Bun suites, strict validation and credential checks, and a supported release path for the reviewed merge commit. Verify both tags, GitHub Release, marketplace notification, and installation. Do not publish from an unmerged branch or commit directly to main.
Validator check (2026-12-01T06:53:43+0100): error-level validation still reports BLOCKER-RELEASED for the external-only Core dependency (3-pillars-tasks-management issue #3). This does not resolve the upstream prerequisites.

## Approval log

- 2026-12-01T04:22:17+0100 — MANDATE issued by main-agent@report-sanitizer (min-approval-requirement: none). Pre-approved: issuer authority >= required approver. No approval request was sent.
“approve the plan and go” — covers the release plan.
“i approve, go on” — covers the guarded local switch.
- 2026-12-01T05:45:18+0100 — column → blocked. Blocked on TRDD-RBN29LYO and CPV Emasoft/claude-plugins-validation#313; no supported reviewed-merge release path verified in pinned publisher. Do not tag an unmerged commit.
- 2026-12-11T17:23:02+0100 — OWNER ORDER (verbatim): "use the most up to date secrets-shield-core and publish". Target is core tag v0.2.1. Vendored and staged, not committed: UBS refuses 20 critical findings in vendor/secrets-shield-core/core/tests/patterns.test.ts; waiting for the owner.
- 2026-12-11T21:48:39+0100 — OWNER (verbatim): "go on", answering: commit the vendored core with UBS in advisory mode for that one commit, push the branch, merge PR #7 once its checks pass, run publish.py on main. This waives CPV #313 and the no-direct-push condition for this release only.
2026-12-24, owner (verbatim): "fix all", sent twice. Read as: finish the open issues and fix the defects found while checking them. It does not say merge, so PR 7 stays open until the owner approves.
