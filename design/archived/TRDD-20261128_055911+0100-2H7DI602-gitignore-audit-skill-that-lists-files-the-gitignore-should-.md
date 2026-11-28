---
trdd-id: 2H7DI602
title: gitignore-audit skill that lists files the gitignore should cover and lets the user pick them by number
column: complete
status: archived
created: 2026-11-28T05:59:11+0100
updated: 2026-11-28T06:07:59+0100
current-owner: main-agent@report-sanitizer
created-by: main-agent@report-sanitizer
task-type: feature
min-approval-requirement: none
assignee: main-agent@report-sanitizer
mandate: true
mandated-by: none
approved: true
approval-judge: main-agent@report-sanitizer
approval-datetime: 2026-11-28T05:59:11+0100
implementation-commits: [e63187f]
---

# gitignore-audit skill that lists files the gitignore should cover and lets the user pick them by number

## Approval log

- 2026-11-28T05:59:11+0100 — MANDATE issued by main-agent@report-sanitizer (min-approval-requirement: none). Pre-approved: issuer authority >= required approver. No approval request was sent.
- 2026-11-28 owner, verbatim: "good. go on." (design approved); then, verbatim: "but also listen to the suggestions of the adversarial review, and verify if they are right."
- 2026-11-28T06:07:59+0100 — COMPLETE by main-agent@report-sanitizer. archived as complete (from column dev).

## Owner order (verbatim, 2026-11-28)

"you should also add a skill to the plugin that will scan the repo and the gitignore to find potential files that should be gitignored and instead are not, and ask the user if he wants to add those to gitignore. but let the user decide from a numbered list what files or folders or patterns he wants to add to gitignore or not. So the user will only have to write the numbers of the elements he wants to include (or exclude)."

## Proposed design (awaiting owner review)

- scripts/gitignore_audit.py (stdlib Python, no LLM): lists candidates = files git does not ignore (tracked, and untracked via git ls-files --others --exclude-standard) that match a private or generated class table (env files, keys and certificates, credentials, logs, OS and editor litter, dependency and build output, caches, *_dev scratch folders), plus untracked files in which the vendored secrets-shield scanner finds a secret. Output: one numbered row per candidate pattern with the pattern, the class, the reason, the match count and whether any match is tracked.
- --apply SELECTION appends the chosen patterns to .gitignore. SELECTION is numbers and ranges (1,3,5-7), or all, or all except a list (-2,4). It never edits the index; for chosen patterns that match tracked files it prints the git rm --cached lines, and the skill runs them only after a second confirmation.
- skills/gitignore-audit/SKILL.md: run the script, show the numbered list verbatim, ask the user for the numbers to include or exclude, run --apply with the answer, report the appended lines. Nothing is written without an answer.
- tests/test_gitignore_audit.py: real git repos in tmp_path; selection parser; apply is idempotent and appends only new lines; tracked files are never untracked by the script.

## Decisions

- D1: the secret check goes through the existing root script shield_scan_cli.py (vendored scan.ts, needs bun); without bun it prints one warning and lists the pattern candidates only.
- D2 (review finding 2, verified: shield_scan_cli scans a whole folder): the secret check scans only untracked-not-ignored files outside listed folder classes, at most 1 MiB, non-binary.
- D3 (review finding 3, verified: -2 beside 5-7 reads two ways): the selection grammar is all, numbers and ranges, or all except <list>.
- D4 (review findings 4 and 6): rows with tracked matches carry an "already tracked" note; the test names skills/gitignore-audit/SKILL.md for CPV test coverage. Finding 5 rejected: the owner approved, so the card is in dev.
- D5 (review NOT-DO, verified): the class table duplicates the janitor's lib/gitignore_coverage.py, which this plugin cannot import. Follow-up once the shared-core mechanism is decided: propose the table to Emasoft/secrets-shield-core so both plugins read one copy.

## Result

- 2026-11-28: committed as e63187f. 11 tests pass, ruff, mypy, cspell, UBS 0 critical. Verified in the code by the orchestrator: the ! grammar (no all except left), mkdtemp plus rmtree in finally, SCAN_MAX_BYTES 1 MiB, binary probe, SCAN_TIMEOUT_S, quoted examples. The scanner's assignment hit on the test file is a core false positive, filed as Emasoft/secrets-shield-core#3.

## Acceptance checklist

- [x] gitignore_audit.py lists class-table and secret-finding candidates as a numbered list, with an already-tracked note
- [x] --apply takes all, 1,3,5-7 and '!2,4', appends only chosen lines once, prints git rm --cached lines and never touches the index
- [x] the secret check is capped (untracked, outside listed folders, 1 MiB, non-binary) and its temp copy is 0700 and removed in finally
- [x] skills/gitignore-audit/SKILL.md asks for the numbers, quotes the answer, and gates git rm --cached on a second confirmation
- [x] tests/test_gitignore_audit.py passes (11), ruff, mypy, cspell and UBS 0 critical
