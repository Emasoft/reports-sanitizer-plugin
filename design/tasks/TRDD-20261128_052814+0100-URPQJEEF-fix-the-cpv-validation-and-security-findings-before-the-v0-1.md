---
trdd-id: URPQJEEF
title: fix the CPV validation and security findings before the v0.1.4 publish
column: dev
status: tasked
created: 2026-11-28T05:28:14+0100
updated: 2026-11-28T05:30:06+0100
current-owner: main-agent@report-sanitizer
created-by: main-agent@report-sanitizer
task-type: bugfix
min-approval-requirement: none
assignee: main-agent@report-sanitizer
mandate: true
mandated-by: none
approved: true
approval-judge: main-agent@report-sanitizer
approval-datetime: 2026-11-28T05:28:14+0100
---

# fix the CPV validation and security findings before the v0.1.4 publish

## Approval log

- 2026-11-28T05:28:14+0100 — MANDATE issued by main-agent@report-sanitizer (min-approval-requirement: none). Pre-approved: issuer authority >= required approver. No approval request was sent.

## Owner order (verbatim, 2026-11-28)

"fix all issues. use the cpv agent to devitalize the secrets patterns if they won't pass the cpv security scan."

## Findings (CPV 5.28.0 by hand, tirith 0.5.0 on a git archive export, 2026-11-28)

- MAJOR RC-164 scripts/sync_core.py:86: --pull writes fetched .ts files into the shipped tree (vendor/). A true positive: it is the threat the rule names. Not suppressed (owner rule: never bypass validation).
- MINOR semgrep dynamic-urllib scripts/publish.py:3578: CPV canon code with a fixed https constant; report upstream to Emasoft/claude-plugins-validation, do not edit canon.
- WARNING tirith: CPV parsed 0 of 299 self-reported findings; the 299 are in gitignored reports_dev/ and scripts_dev/ (tirith schema 5). A CPV defect; report upstream.
- tirith on tracked files: private_key_exposed x2 in tests/test_sanitize_reports.py (lines 61, 276, fake fixtures), sent to cpv-plugin-devitalizer-agent; 3 HIGH analysis_incomplete on workflow run blocks (not code findings). The vendored core patterns raised no finding in any scanner.
- WARNINGs: README has no installation section and no version badge; skills/sanitize-reports/SKILL.md named by no test; pipeline drift in .ruff.toml and .mega-linter.yml (comments only) and notify-marketplace.yml (checkout gate, vendor/** path filter); publish.py, pre-push, ci.yml and release.yml drift is by design for the remote-validation profile.
- Janitor proposal ZDNQY0T4: 5 private file classes not covered by .gitignore.

## Scope

In scope: every finding above in this repo. Out of scope here: core issues Emasoft/secrets-shield-core#1 and #2 (the ai-maestro-janitor session is asked who takes them), janitor proposals IVP6QVRK, 51HQU30C and 7R6M6PLL (they clear by a publish or are janitor-side), TRDD-G3MYQGZ3 and TRDD-S9Y7FUSR (not assigned). Push and release wait for the owner.
