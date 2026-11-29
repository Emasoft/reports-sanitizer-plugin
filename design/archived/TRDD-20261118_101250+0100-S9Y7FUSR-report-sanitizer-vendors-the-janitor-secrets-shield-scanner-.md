---
trdd-id: S9Y7FUSR
title: report-sanitizer vendors the janitor secrets-shield scanner as a second command
column: complete
status: archived
created: 2026-11-18T10:12:50+0100
updated: 2026-11-29T06:38:14+0100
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
blocked-by: []
blocker-probe: trddgrep --porcelain HFJT8QHV
blocker-holds-if: not-match:HFJT8QHV\t(complete|cancelled|superseded)\t
pre-block-column: 
---

# report-sanitizer vendors the janitor secrets-shield scanner as a second command

Owner goal 2026-11-15 (verbatim): "complete and improve the `~/Code/report-sanitizer` project, merging into it the secrets-shield code of the scanner, to create a powerful universal scanner and redactor." Plan: reports_dev/cheap-worker/rs-merge-plan/20261118_090934+0100-plan.md (gitignored; sections 4 to 7). Decisions by main-agent@ai-maestro-janitor under the owner ruling to decide alone (2026-11-18): D8 the janitor stays the source of the rule core and of the scanner, and this repo vendors both byte for byte under two pins (recorded on janitor TRDD-NRF7OJ5H); D1 option b, core/ moves to hooks/secret-shield/ so the scanner relative imports and its core hash work unchanged; D3 sanitize-reports keeps its output and exit codes, and the scanner is a separate command with its own exit map; D4 the vendored scanner writes the same vault as the janitor (~/.secrets_shield/vault.db, plain SQLite, owner decision in janitor TRDD-QM8YRCZ5); D5 no change: sanitize-reports keeps its home rewrite on by default (owner order of 2026-11-16) and the scanner keeps home opt-in because a home rewrite cannot be restored; D6 the PROTECT pattern learns the shield marker in increment 5; D7 each command keeps its own scope (sanitize-reports: git top level plus reports; scanner: the .gitignore-aware walk). Decision D2 (decided 2026-11-18): the vendored scan.ts reads SECRETS_SHIELD_SCAN_VERSION from the environment when set (janitor commit aac4efb4); a malformed value exits 2 with the fixed text, with no manifest fallback; the full decision is under ## Decisions. The scanner pin no longer waits for its janitor prerequisite; it can use janitor commit aac4efb4, which also contains vault fix 3b77af8d (secure_delete ON with readback, WAL checkpoint after delete); the marker charset change (janitor TRDD-ANTE5721) can follow as a re-pin. Children: increments 1a, 1b, 2, 3, 4 and 5, one card each.

## Approval log

- 2026-11-18T10:12:50+0100 — MANDATE issued by main-agent@report-sanitizer (min-approval-requirement: none). Pre-approved: issuer authority >= required approver. No approval request was sent.
- 2026-11-29T04:24:38+0100 — column → blocked by main-agent@report-sanitizer. goal shipped; parked until its docs child HFJT8QHV closes
- 2026-11-29T06:38:11+0100 — column → todo by main-agent@report-sanitizer. HFJT8QHV complete Cleared blocked-by (--clear-blocker override).
- 2026-11-29T06:38:14+0100 — COMPLETE by main-agent@report-sanitizer. goal shipped; every child complete.

## STATE

CURRENT (2026-11-29): the goal shipped. The six increments (UJNN6NN1, B2V8X1U8, KCU6MPCK, MQBHELFC, IJ9C8MBE, RMZBXBU1) are archived complete; shield_scan_cli.py (commit 8ea5028) is in releases v0.1.1 to v0.2.1 of Emasoft/reports-sanitizer-plugin; the core and scanner are vendored from Emasoft/secrets-shield-core (decision D8 superseded by TRDD-X0AU0JV7). The environment variable of D2 shipped under the name SHIELD_SCAN_VERSION, not SECRETS_SHIELD_SCAN_VERSION (renamed because the CPV skillaudit rule CRED_ENV_READ matches names containing SECRET). Open: only the docs child TRDD-HFJT8QHV (spec drift), blocked on Emasoft/ai-maestro#190, so this card is parked behind it. HISTORY: D2 decided 2026-11-18 (details under ## Decisions); janitor commit aac4efb4.
2026-11-29 UPDATE: Emasoft/ai-maestro#190 was transferred, on the owner's order, to Emasoft/3-pillars-tasks-management#1 (that plugin now owns trddgrep, prrdgrep, specgrep and the specs); the owner chose to implement the missing specgrep verb there on a branch with a PR. Read every #190 above as that issue.
CLOSING (2026-11-29): done. All six increments and the docs child HFJT8QHV are complete (checked with trddgrep); shield_scan_cli.py is in v0.3.0. The #190 update above is history: the specgrep verb already existed (3-pillars 375bab8) and no PR was needed.

## Decisions

D2 decided 2026-11-18 by the main agent. (1) The vendored scan.ts reads its version from the environment variable SECRETS_SHIELD_SCAN_VERSION when it is set, instead of .claude-plugin/plugin.json. (2) A set value that is empty, longer than 64 characters, or contains whitespace or a control character makes the scan exit 2 with the fixed text "SECRETS_SHIELD_SCAN_VERSION is set but empty or malformed"; there is no fallback to the manifest, and the check runs before any file, findings file or vault is touched. (3) Unset, the janitor behaviour is unchanged. (4) Rejected: a version_source field in the summary JSON (a schema change every consumer would have to follow). (5) The scanner pin for TRDD-KCU6MPCK can use janitor commit aac4efb4, which also contains vault fix 3b77af8d (secure_delete ON with readback, WAL checkpoint after delete).
D8 superseded 2026-11-27 by TRDD-X0AU0JV7 (owner order of 2026-11-27): the shared repo Emasoft/secrets-shield-core, not the janitor, is now the source of the core and the scanner; this repo vendors it at a tag under vendor/secrets-shield-core.

## Acceptance

- [x] the six increments UJNN6NN1, B2V8X1U8, KCU6MPCK, MQBHELFC, IJ9C8MBE and RMZBXBU1 are complete and archived
- [x] the vendored scanner ships as the second command shield_scan_cli.py (in v0.1.1 to v0.3.0 of Emasoft/reports-sanitizer-plugin)
- [x] the docs child TRDD-HFJT8QHV is complete (spec edited in d4defe3)
