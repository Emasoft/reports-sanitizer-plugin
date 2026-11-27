---
trdd-id: X0AU0JV7
title: vendor secrets-shield-core v0.1.1 as one pinned directory
column: dev
status: tasked
created: 2026-11-27T08:35:16+0100
updated: 2026-11-27T08:35:16+0100
current-owner: main-agent@report-sanitizer
created-by: main-agent@report-sanitizer
task-type: refactor
min-approval-requirement: none
assignee: main-agent@report-sanitizer
mandate: true
mandated-by: none
approved: true
approval-judge: main-agent@report-sanitizer
approval-datetime: 2026-11-27T08:35:16+0100
---

# vendor secrets-shield-core v0.1.1 as one pinned directory

## ⏵ STATE — READ THIS FIRST ON RESUME (authoritative; supersedes the body) — 2026-11-27

NEXT ACTION: move hooks/secret-shield and scripts/shield_scan into vendor/secrets-shield-core (git mv), make that directory equal git archive v0.1.1 of Emasoft/secrets-shield-core, repoint sync_core.py and the path references, run the gates, commit, report to the janitor session. No push or publish without the owner.

## Owner order (verbatim, 2026-11-27)

"coordinate with the janitor plugin claude instance to make sure the reports-sanitizer-plugin will use the same scanner core (called secrets-shield) of the janitor plugin. i asked the janitor to publish the core into an independent github repo so both thenjanitor plugin and the reports-sanitizer-plugin will be able to install the secrets-shield from that and share it, making easier to develop the core without duplicating the work. use sendmessage to report the status off this project and ask guidance for the changes to make the sharing of the core."

## Guidance from the ai-maestro-janitor session (2026-11-27, checked by it against secrets-shield-core 73c9e997 = tag v0.1.1)

1. Install: vendor the files pinned to tag v0.1.1 plus per-file sha256; no submodule and no bun add, because a marketplace install copies the plugin tree. The janitor does not consume the repo yet (open part of its TRDD-030OUBEO).
2. Layout: core/ and scan/ side by side; scan/redact.ts, jsonl.ts, worker.ts and scan.ts import from ../core.
3. register.ts is the janitor mod entry point; a non-mod consumer drops it. known.ts is imported by no runtime file; vendor the whole core/ anyway.
4. SHIELD_SCAN_VERSION: the caller passes its own plugin version; contract fixed for v0.1.x.
5. Fixes land as issues or PRs on Emasoft/secrets-shield-core, then a tag, then each consumer bumps its pin.
6. The redact_bridge.ts op protocol is stable across v0.1.x. This repo does not use it: sanitize_reports.py spawns its own shield_bridge.ts.

## Decisions

- D1: the vendored copy lives in vendor/secrets-shield-core/ and equals git archive v0.1.1 of the core repo byte for byte, plus one UPSTREAM.json (source, tag, commit, path, per-file sha256). WHY one directory: the core's own tsconfig paths, package.json and scan.ts PLUGIN_ROOT (= HERE/..) all work unedited, and the pin is one folder with no per-file exceptions.
- D2: this supersedes decision D8 of TRDD-S9Y7FUSR (the janitor as the source).
- D3: tests/string-spans.test.ts is this repo's own test, not upstream; it moves to tests/ts/string-spans.test.ts with its imports pointed at the vendor path and bun:test. No gate runs the bun core tests; it runs by hand, and it is offered upstream as an issue.
- D4: the scan summary field core_sha256 changes (known.ts joins core/, register.ts leaves); no test pins its value, so the new value is expected.
- D5: the hash equality claim rests on a sha256 comparison of every file (2026-11-27): engine files identical; scan/jsonl.ts, redact.ts, scan.ts, worker.ts and tests/jsonl.test.ts differ only in the import paths and the core folder path.

## Acceptance checklist

- [ ] vendor/secrets-shield-core equals git archive v0.1.1 plus UPSTREAM.json; sync_core.py --check exits 0
- [ ] no live file names hooks/secret-shield or scripts/shield_scan (archived cards, old reports and past CHANGELOG entries excepted)
- [ ] the affected pytest files pass and bun test passes in vendor/secrets-shield-core
- [ ] UBS, cspell and trufflehog pass on the files new to this repo
- [ ] commit made and reported to the janitor session

## Approval log

- 2026-11-27T08:35:16+0100 — MANDATE issued by main-agent@report-sanitizer (min-approval-requirement: none). Pre-approved: issuer authority >= required approver. No approval request was sent.
