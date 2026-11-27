---
trdd-id: S9Y7FUSR
title: report-sanitizer vendors the janitor secrets-shield scanner as a second command
column: todo
status: tasked
created: 2026-11-18T10:12:50+0100
updated: 2026-11-27T08:35:25+0100
current-owner: main-agent@report-sanitizer
created-by: main-agent@report-sanitizer
task-type: feature
min-approval-requirement: none
assignee: main-agent@report-sanitizer
mandate: true
mandated-by: none
approved: true
approval-judge: main-agent@report-sanitizer
approval-datetime: 2026-11-18T10:12:50+0100
---

# report-sanitizer vendors the janitor secrets-shield scanner as a second command

Owner goal 2026-11-15 (verbatim): "complete and improve the `~/Code/report-sanitizer` project, merging into it the secrets-shield code of the scanner, to create a powerful universal scanner and redactor." Plan: reports_dev/cheap-worker/rs-merge-plan/20261118_090934+0100-plan.md (gitignored; sections 4 to 7). Decisions by main-agent@ai-maestro-janitor under the owner ruling to decide alone (2026-11-18): D8 the janitor stays the source of the rule core and of the scanner, and this repo vendors both byte for byte under two pins (recorded on janitor TRDD-NRF7OJ5H); D1 option b, core/ moves to hooks/secret-shield/ so the scanner relative imports and its core hash work unchanged; D3 sanitize-reports keeps its output and exit codes, and the scanner is a separate command with its own exit map; D4 the vendored scanner writes the same vault as the janitor (~/.secrets_shield/vault.db, plain SQLite, owner decision in janitor TRDD-QM8YRCZ5); D5 no change: sanitize-reports keeps its home rewrite on by default (owner order of 2026-11-16) and the scanner keeps home opt-in because a home rewrite cannot be restored; D6 the PROTECT pattern learns the shield marker in increment 5; D7 each command keeps its own scope (sanitize-reports: git top level plus reports; scanner: the .gitignore-aware walk). Decision D2 (decided 2026-11-18): the vendored scan.ts reads SECRETS_SHIELD_SCAN_VERSION from the environment when set (janitor commit aac4efb4); a malformed value exits 2 with the fixed text, with no manifest fallback; the full decision is under ## Decisions. The scanner pin no longer waits for its janitor prerequisite; it can use janitor commit aac4efb4, which also contains vault fix 3b77af8d (secure_delete ON with readback, WAL checkpoint after delete); the marker charset change (janitor TRDD-ANTE5721) can follow as a re-pin. Children: increments 1a, 1b, 2, 3, 4 and 5, one card each.

## Approval log

- 2026-11-18T10:12:50+0100 — MANDATE issued by main-agent@report-sanitizer (min-approval-requirement: none). Pre-approved: issuer authority >= required approver. No approval request was sent.

## STATE

D2 decided 2026-11-18 by the main agent: the vendored scanner reads SECRETS_SHIELD_SCAN_VERSION from the environment when set (details under ## Decisions); janitor commit aac4efb4.

## Decisions

D2 decided 2026-11-18 by the main agent. (1) The vendored scan.ts reads its version from the environment variable SECRETS_SHIELD_SCAN_VERSION when it is set, instead of .claude-plugin/plugin.json. (2) A set value that is empty, longer than 64 characters, or contains whitespace or a control character makes the scan exit 2 with the fixed text "SECRETS_SHIELD_SCAN_VERSION is set but empty or malformed"; there is no fallback to the manifest, and the check runs before any file, findings file or vault is touched. (3) Unset, the janitor behaviour is unchanged. (4) Rejected: a version_source field in the summary JSON (a schema change every consumer would have to follow). (5) The scanner pin for TRDD-KCU6MPCK can use janitor commit aac4efb4, which also contains vault fix 3b77af8d (secure_delete ON with readback, WAL checkpoint after delete).
D8 superseded 2026-11-27 by TRDD-X0AU0JV7 (owner order of 2026-11-27): the shared repo Emasoft/secrets-shield-core, not the janitor, is now the source of the core and the scanner; this repo vendors it at a tag under vendor/secrets-shield-core.
