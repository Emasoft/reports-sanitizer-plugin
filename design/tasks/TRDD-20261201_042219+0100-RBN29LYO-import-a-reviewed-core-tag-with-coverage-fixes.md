---
trdd-id: RBN29LYO
title: Import a reviewed Core tag with coverage fixes
column: blocked
status: tasked
created: 2026-12-01T04:22:19+0100
updated: 2026-12-11T21:48:52+0100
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
blocker-probe: gh issue view 7 --repo Emasoft/secrets-shield-core --json state --jq .state
blocker-holds-if: not-match:^CLOSED$
pre-block-column: backburner
---

# Import a reviewed Core tag with coverage fixes

## ⏵ STATE — READ THIS FIRST ON RESUME (authoritative; supersedes the body) — 2026-12-01

2026-12-11: the owner ordered the newest core release; the wait for a core tag is waived and the target is tag v0.2.1, vendored and staged. Older note: The probe checks one necessary condition; issue closure does not certify a tag. NEXT ACTION: verify a reviewed released tag against the agreed cases, then import it with the approved upstream tool and check hashes and both consumers.

Core #7/#8 still open, v0.1.2 latest verified tag; upstream header correction needed. Core tag wait waived by the owner 2026-12-11 (target v0.2.1); never edit vendor manually; verify hashes and both consumers.
Validator check (2026-12-01T06:53:43+0100): error-level validation still reports BLOCKER-RELEASED for the external-only Core dependency (3-pillars-tasks-management issue #3). This does not resolve the upstream prerequisites.

## Approval log

- 2026-12-01T04:22:19+0100 — MANDATE issued by main-agent@report-sanitizer (min-approval-requirement: none). Pre-approved: issuer authority >= required approver. No approval request was sent.
- 2026-12-01T05:45:12+0100 — column → blocked. No reviewed Core tag covers the agreed cases; v0.1.2 remains the newest verified tag. Upstream issues #7, #8, and #9 remain open.
- 2026-12-11T17:23:01+0100 — OWNER ORDER (verbatim): "use the most up to date secrets-shield-core and publish". Target is core tag v0.2.1. Vendored and staged, not committed: UBS refuses 20 critical findings in vendor/secrets-shield-core/core/tests/patterns.test.ts; waiting for the owner.
- 2026-12-11T21:48:38+0100 — OWNER (verbatim): "go on", answering: commit the vendored core with UBS in advisory mode for that one commit, push the branch, merge PR #7 once its checks pass, run publish.py on main.
