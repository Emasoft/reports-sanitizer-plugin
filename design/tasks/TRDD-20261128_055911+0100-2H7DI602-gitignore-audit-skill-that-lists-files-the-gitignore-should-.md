---
trdd-id: 2H7DI602
title: gitignore-audit skill that lists files the gitignore should cover and lets the user pick them by number
column: todo
status: tasked
created: 2026-11-28T05:59:11+0100
updated: 2026-11-28T05:59:24+0100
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
---

# gitignore-audit skill that lists files the gitignore should cover and lets the user pick them by number

## Approval log

- 2026-11-28T05:59:11+0100 — MANDATE issued by main-agent@report-sanitizer (min-approval-requirement: none). Pre-approved: issuer authority >= required approver. No approval request was sent.

## Owner order (verbatim, 2026-11-28)

"you should also add a skill to the plugin that will scan the repo and the gitignore to find potential files that should be gitignored and instead are not, and ask the user if he wants to add those to gitignore. but let the user decide from a numbered list what files or folders or patterns he wants to add to gitignore or not. So the user will only have to write the numbers of the elements he wants to include (or exclude)."

## Proposed design (awaiting owner review)

- scripts/gitignore_audit.py (stdlib Python, no LLM): lists candidates = files git does not ignore (tracked, and untracked via git ls-files --others --exclude-standard) that match a private or generated class table (env files, keys and certificates, credentials, logs, OS and editor litter, dependency and build output, caches, *_dev scratch folders), plus untracked files in which the vendored secrets-shield scanner finds a secret. Output: one numbered row per candidate pattern with the pattern, the class, the reason, the match count and whether any match is tracked.
- --apply SELECTION appends the chosen patterns to .gitignore. SELECTION is numbers and ranges (1,3,5-7), or all, or all except a list (-2,4). It never edits the index; for chosen patterns that match tracked files it prints the git rm --cached lines, and the skill runs them only after a second confirmation.
- skills/gitignore-audit/SKILL.md: run the script, show the numbered list verbatim, ask the user for the numbers to include or exclude, run --apply with the answer, report the appended lines. Nothing is written without an answer.
- tests/test_gitignore_audit.py: real git repos in tmp_path; selection parser; apply is idempotent and appends only new lines; tracked files are never untracked by the script.
