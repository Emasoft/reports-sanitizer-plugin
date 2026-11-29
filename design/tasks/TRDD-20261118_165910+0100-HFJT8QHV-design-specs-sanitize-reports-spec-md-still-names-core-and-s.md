---
trdd-id: HFJT8QHV
title: design/specs/sanitize-reports-spec.md still names core/ and specgrep cannot edit a record-less spec
column: blocked
status: tasked
created: 2026-11-18T16:59:10+0100
updated: 2026-11-29T06:22:18+0100
current-owner: main-agent@report-sanitizer
created-by: main-agent@report-sanitizer
task-type: docs
min-approval-requirement: none
assignee: main-agent@report-sanitizer
mandate: true
mandated-by: none
approved: true
approval-judge: main-agent@report-sanitizer
approval-datetime: 2026-11-18T16:59:10+0100
parent-trdd: S9Y7FUSR
unblock-when: [issue:Emasoft/3-pillars-tasks-management#1 closed]
blocked-by: [gh:Emasoft/3-pillars-tasks-management#1]
pre-block-column: backburner
blocker-probe: gh issue view 1 --repo Emasoft/3-pillars-tasks-management --json state --jq .state
blocker-holds-if: not-match:^CLOSED$
---

# design/specs/sanitize-reports-spec.md still names core/ and specgrep cannot edit a record-less spec

Lines 7 and 24 of design/specs/sanitize-reports-spec.md still name core/. Line 7: the shield core in core/ runs in bun. Line 24: core/cards.ts and core/KNOWN-MISSES.md. Target (corrected 2026-11-29: decision D8 was superseded by TRDD-X0AU0JV7, and the core now lives under vendor/secrets-shield-core/, not hooks/secret-shield/): line 7 names vendor/secrets-shield-core/core/; line 24 names vendor/secrets-shield-core/core/cards.ts and vendor/secrets-shield-core/KNOWN-MISSES.md (the file sits at the vendor root), and its sentence 'the only choice is ssh-login' lists every group the code offers (ssh-login, plus uuid once TRDD-MRU56J4R lands). The spec cannot be edited with specgrep: specgrep edit takes only a record id, and specgrep lint reports 1 document and 0 record(s) for this spec, so a path or document edit form is needed or the spec must gain a record.

## Approval log

- 2026-11-18T16:59:10+0100 — MANDATE issued by main-agent@report-sanitizer (min-approval-requirement: none). Pre-approved: issuer authority >= required approver. No approval request was sent.
- 2026-11-29T03:59:54+0100 — column → blocked by main-agent@report-sanitizer. specgrep has no verb that can edit a record-less spec; filed Emasoft/ai-maestro#190

## ⏵ STATE — READ THIS FIRST ON RESUME (authoritative; supersedes the body) — 2026-11-29

CURRENT (2026-11-29): blocked on Emasoft/ai-maestro#190 (filed this day): specgrep has no verb that edits a spec with 0 records and none that adds a record, and its help forbids hand edits (PRRD G12.1). The target paths in the body were corrected the same day (vendor/secrets-shield-core/, not hooks/secret-shield/). trddgrep lint reports BLOCKER-RELEASED on this card: that is a false positive of the doctor, already filed as Emasoft/ai-maestro#188 (a card blocked only by a gh: issue reads as released). NEXT ACTION: when the probe prints CLOSED, restore the card to backburner and make the three spec edits with the new verb. Alternative only on an explicit owner ruling: a one-time fastedit edit of the spec.
2026-11-29 UPDATE: Emasoft/ai-maestro#190 was transferred, on the owner's order, to Emasoft/3-pillars-tasks-management#1 (that plugin now owns trddgrep, prrdgrep, specgrep and the specs); the owner chose to implement the missing specgrep verb there on a branch with a PR. Read every #190 above as that issue.
