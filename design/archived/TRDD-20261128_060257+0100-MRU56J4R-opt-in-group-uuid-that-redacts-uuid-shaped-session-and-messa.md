---
trdd-id: MRU56J4R
title: opt-in group uuid that redacts UUID-shaped session and message ids (issue 1)
column: published
status: archived
created: 2026-11-28T06:02:57+0100
updated: 2026-11-29T05:44:27+0100
current-owner: main-agent@report-sanitizer
created-by: main-agent@report-sanitizer
task-type: feature
min-approval-requirement: none
assignee: main-agent@report-sanitizer
mandate: true
mandated-by: none
approved: true
approval-judge: main-agent@report-sanitizer
approval-datetime: 2026-11-28T06:02:57+0100
implementation-commits: [eca9896]
release-via: publish
---

# opt-in group uuid that redacts UUID-shaped session and message ids (issue 1)

## Approval log

- 2026-11-28T06:02:57+0100 — MANDATE issued by main-agent@report-sanitizer (min-approval-requirement: none). Pre-approved: issuer authority >= required approver. No approval request was sent.
- 2026-11-29T04:24:12+0100 — column → human_review by main-agent@report-sanitizer. implemented and committed (eca9896); only the release box is open, which needs the owner's publish go-ahead
- 2026-11-29T05:44:18+0100 — column → complete. v0.3.0 released, CI green, issue 1 closed
- 2026-11-29T05:44:19+0100 — column → publish. v0.3.0 released, CI green, issue 1 closed
- 2026-11-29T05:44:27+0100 — PUBLISHED by main-agent@report-sanitizer. v0.3.0 released, CI green, issue 1 closed.

## Source

Requested 2026-11-28 by the Claude session "Fix CLI parsing of config paths that start with --" in Emasoft/reports-sanitizer-plugin#1: tracked reports carried transcript message ids (id=<uuid>:0), trufflehog's NpmToken detector flagged them and blocked a release, and sanitize-reports changed 0 lines, so 35 --extra flags were needed. Ask: --group uuid. Not assigned by the owner yet (RULE 1): parked in backburner.

## Acceptance

- [x] --group uuid hides 8-4-4-4-12 hex ids as [REDACTED UUID], kind uuid, off by default (sanitize_reports.py, commit eca9896)
- [x] tests test_s to test_w in tests/test_groups.py pass (25 passed), plus test_shield_marker, test_skill_doc and test_stdin_mode; ruff, mypy, trufflehog and UBS clean
- [x] README and SKILL.md document the group; the spec waits on TRDD-HFJT8QHV
- [x] released in a new version, then issue Emasoft/reports-sanitizer-plugin#1 answered and closed (needs the owner's go-ahead to publish)

## Decisions

2026-11-29 by main-agent@report-sanitizer, on the owner order "complete all TRDDs": (1) post rule run between marker spans, because a secret-shield marker carries a UUID in its ID field that restore parses; (2) label [REDACTED UUID], not the issue's [REDACTED-UUID], because PROTECT matches only the space form, so a second run keeps the label out of the shield; (3) a letter or digit next to the id stops the match, a dash or underscore does not, so agent-<uuid>.jsonl is hidden and in a longer dashed hex chain only the 8-4-4-4-12 run is hidden; (4) a UUID an earlier rule already hid (token: <uuid>) counts under that rule's kind, measured on a mixed and an all-digit UUID, both cred.
(5) 2026-11-29 by main-agent@report-sanitizer, on the owner order (verbatim) "decide by yourself. just base your decisions on verified facts. ask the advisor for complex issues.", given in answer to the question whether to publish: released as v0.3.0, not the v0.2.2 named earlier, because publish.py auto-detected a minor bump from the feat commit eca9896; the issue reply names the label [REDACTED UUID] and why it is not [REDACTED-UUID].

## ⏵ STATE — READ THIS FIRST ON RESUME (authoritative; supersedes the body) — 2026-11-29

CURRENT (2026-11-29, closing): released in v0.3.0 (bump commit 751b082, tags v0.3.0 and reports-sanitizer--v0.3.0, CI green on the released commit, install smoke test passed); issue Emasoft/reports-sanitizer-plugin#1 answered and closed; release box ticked; card moved to complete, publish and published. Everything after this sentence is HISTORY. HISTORY: column human_review. The group is implemented in eca9896 with tests and docs; the line in ## Source that says the card is parked in backburner is history. The jump from backburner to human_review skipped todo to ai_review: the work was assigned by the owner order "complete all TRDDs", and the ai_review step was done by four adversarial review forks in that session, which read the change text and made no tool calls; the tests ran in worker runs. release-via is publish, so the path is complete, publish, published. NEXT ACTION: on the owner's go-ahead, with the card still in human_review: preview the git-cliff changelog through cspell and run the release; answer issue Emasoft/reports-sanitizer-plugin#1 (stating the label [REDACTED UUID] and why it is not [REDACTED-UUID]) and close it; tick the release box; then move the card to complete, publish and published in turn. WHY this order: move complete refused a card with an open box earlier in this repo, so the box is ticked first. Per expectedZone in ai-maestro lib/trdd-vocabulary.ts and a comment in lib/trdd-store.ts (the move verb itself not read), complete does not archive a card with release-via publish; published does.
