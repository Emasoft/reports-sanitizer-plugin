---
trdd-id: B9TH95IR
title: Fix the findings of the plugin audit
column: complete
status: archived
created: 2026-12-25T17:41:27+0100
updated: 2027-01-02T12:47:31+0100
current-owner: main-agent@report-sanitizer
created-by: main-agent@report-sanitizer
task-type: audit
min-approval-requirement: none
assignee: main-agent@report-sanitizer
mandate: true
mandated-by: none
approved: true
approval-judge: main-agent@report-sanitizer
approval-datetime: 2026-12-25T17:41:27+0100
---

# Fix the findings of the plugin audit

## STATE — READ THIS FIRST ON RESUME (authoritative) — 2026-12-25

Owner order, 2026-12-25 (verbatim): "audit the whole plugin for issues and shortcomings. solve all open issues on github. integrate the last version of the secrets-shield-core library."

Audit at commit 33231c6: four areas, 43 findings, all confirmed by an independent checker, and 5 more from a last pass, all reproduced by the main agent. scripts/publish.py and its helper were left out, because they are CPV templates. The findings are issues 12 to 16 of this repository and issues 30 to 35 of Emasoft/secrets-shield-core.

- Issue 14, file handling: fixed on fix/audit-findings, pull request 17. The review bot found two faults in the first version, both fixed there with tests.
- Issue 12, text deleted by redaction: in work. The owner has to approve the narrower rule for private keys, because text after a mentioned key header becomes visible.
- Issue 13, secrets that stay visible: open. JSON text needs the jsonl operation of core v0.4.2, whole document in one request. When it refuses, use the plain passes in a new process and check that the result still parses.
- Issue 15, gitignore-audit: open.
- Issue 16, workflows, tests and documentation: open. The pre-push hook waits for TRDD-NYQANK3P.

Core: pull request 11 brings v0.4.2 (TRDD-RBN29LYO). The core branch and the fix branch were not tested together yet: run the full suite on the combination before the second merge.

NEXT ACTION: merge pull request 11, then update 17 from main, test both together and merge it, both only with the owner's approval. Then finish issue 12.

## Approval log

- 2026-12-25T17:41:27+0100 — MANDATE issued by main-agent@report-sanitizer (min-approval-requirement: none). Pre-approved: issuer authority >= required approver. No approval request was sent.
- 2027-01-02T12:47:31+0100 — COMPLETE by user. Merged with pull request 25 on the owner's order of 2027-01-02 (verbatim): merge everything.

## Acceptance checklist

- [x] Issues 12 to 16 have a fix with tests in pull request 25
- [x] 1,525 tests pass and strict validation has no blocking finding
