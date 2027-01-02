---
trdd-id: LMW9LHXZ
title: Load private extra redaction terms from a file
column: complete
status: archived
created: 2026-12-01T04:22:17+0100
updated: 2027-01-02T12:45:14+0100
current-owner: main-agent@report-sanitizer
created-by: main-agent@report-sanitizer
task-type: feature
min-approval-requirement: none
assignee: main-agent@report-sanitizer
mandate: true
mandated-by: none
approved: true
approval-judge: main-agent@report-sanitizer
approval-datetime: 2026-12-01T04:22:17+0100
implementation-commits: [0affa8b8d8710d36182acbd8886bc3286b3b781c, 868ff5d90f95dd9542c5f95067afdfe675b669e4, e96c2210fc01fde5452e6c1fb2ac48ae5fd840de, 75a3026aa6305e50f60a663c61e50c3ae1267276, af6a66cbd0c538234d7e6d4c28b7b30f1b7ddcca, 37967bcc0b521512fe93e22a22712f8b8c29e08b, cc3741c1b51e96bb27b07afed801114345c84841]
---

# Load private extra redaction terms from a file

Plugin #6. Optional UTF-8 --extra-file, one literal term per line, precedence and validation; fail before writes without echoing terms; user docs and focused checks.

## Approval log

- 2026-12-01T04:22:17+0100 — MANDATE issued by main-agent@report-sanitizer (min-approval-requirement: none). Pre-approved: issuer authority >= required approver. No approval request was sent.
- 2026-12-25T01:12:37+0100 — column → human_review by main-agent@report-sanitizer. Finished in PR 7; waits for the owner to approve the merge.
- 2027-01-02T12:45:14+0100 — COMPLETE by user. Merged with pull request 25 on the owner's order of 2027-01-02 (verbatim): merge everything.

## Implementation evidence

Local acceptance: focused cases passed for UTF-8 literal terms, argv/env combination, fixed errors before writes, and direct/directory/hardlink input overlaps. README and skill document private file placement. Full release suite not run.
2026-12-25: commit dec70acf190cdfb26a7815968a76ab749b47413c. Every repeated file is loaded, a file with no term is refused, argument errors print no term, and a location rewritten in several rounds is counted once (this closes the follow-up named above).

## Acceptance checklist

- [x] Focused tests passed for UTF-8 literal terms, argv and env combination, and invalid or overlapping files failing before writes without echoing terms. CLI help, README, and skill document the option and private file placement.

## Overlap fix 2026-12-06

Commits: e96c221 (review hardening), 75a3026 (tests), af6a66c (fix), 37967bc (tests), cc3741c (docs).
partial-identity expectation changed from alpha-[REDACTED] to USER[REDACTED]: the old value cannot be stable, because on pass two alpha- sits next to a bracket and the identity rule matches.
Design: with a non-empty terms file, terms check a word boundary only on an edge that is a word character; user, host and extra match on the same round input sliced at protected spans; overlapping identity+extra merge to one [REDACTED]; rounds repeat until no change, capped at MAX_TERM_ROUNDS=8, cap = file error, nothing written.
Applies to all terms (detected identities, --extra, env) when a terms file is non-empty; no test covers a detected non-override identity on this path.
Measured max 2 rounds, in-process post stage only; CLI round counts not measured.
Known limits: --json kinds and replacements can count one location twice across rounds; two overlapping extra terms are not merged (ab-cd + cd-ef on ab-cd-ef leave -ef).
Step-1 red/green claims in 75a3026's body rest on the worker report; not independently rerun at 75a3026.
Also implements: e96c221 carries URL-login (TRDD-2SVDBTAT) and README devitalization (TRDD-3CT5ATK4) changes.
Follow-up (unowned until scheduled): fix the round double count by tracking which spans earlier rounds produced, not by matching label text (a source can contain HOST). A label-text attempt and an unneeded UUID guard were discarded 2026-12-06; diff in reports_dev/overlap-fix/20261206-counts-discarded.diff.
