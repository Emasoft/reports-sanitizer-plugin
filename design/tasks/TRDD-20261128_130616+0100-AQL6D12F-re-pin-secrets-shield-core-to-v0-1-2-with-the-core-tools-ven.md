---
trdd-id: AQL6D12F
title: re-pin secrets-shield-core to v0.1.2 with the core tools/vendor_into.py
column: dev
status: tasked
created: 2026-11-28T13:06:16+0100
updated: 2026-11-28T13:09:04+0100
current-owner: main-agent@report-sanitizer
created-by: main-agent@report-sanitizer
task-type: refactor
min-approval-requirement: none
assignee: main-agent@report-sanitizer
mandate: true
mandated-by: none
approved: true
approval-judge: main-agent@report-sanitizer
approval-datetime: 2026-11-28T13:06:16+0100
---

# re-pin secrets-shield-core to v0.1.2 with the core tools/vendor_into.py

## ⏵ STATE — READ THIS FIRST ON RESUME (authoritative; supersedes the body) — 2026-11-28

2026-11-28: card created, Step 1 only; no re-pin, gate run, tag or push done yet. The core commits da963f1..5dc2b1a are the main agent's report, not verified in this card. NEXT: vendor core 5dc2b1a into this repo, run the gates, tag v0.1.2 on 5dc2b1a after they pass, push the core, re-pin with --ref v0.1.2, commit here. sync_core.py docstring edit (Step 2) waits for the range to be confirmed.

## Approval log

- 2026-11-28T13:06:16+0100 — MANDATE issued by main-agent@report-sanitizer (min-approval-requirement: none). Pre-approved: issuer authority >= required approver. No approval request was sent.

## Owner order (verbatim, 2026-11-28)

"go ahead with the secrets-shield-core"
Context: the proposal it answered was: build tools/vendor_into.py in Emasoft/secrets-shield-core, fix core issues #1, #2 and #3, set package.json to 0.1.2, tag v0.1.2, then re-pin this plugin with the new tool and re-run the gates.

## Decisions

- D1: the re-pin uses the core's own writer, tools/vendor_into.py (core commit a233a76); this plugin keeps only scripts/sync_core.py --check (CPV RC-164, TRDD-URPQJEEF D1/D6, TRDD-X0AU0JV7 D8).
- D2: the core is vendored first at the untagged commit 5dc2b1a and this plugin's gates run on it; the tag v0.1.2 is created on that same commit only after they pass, then the pin is rewritten with --ref v0.1.2, whose only change is the tag field.
- D3: tests/ts/string-spans.test.ts is removed here; the same four tests now ship in the core as core/tests/string-spans.test.ts (core#2).
- D4: core fixes in this pin: #1 non-null assertion guards in core/known.ts and its test, #3 an escape pair counts as one character of a quoted value in looksSecret (the false positive that made gitignore-audit propose a test file).
- D5: publishing this plugin is not covered by the owner order; it waits for the owner.

## Acceptance

- [ ] vendor/secrets-shield-core equals core tag v0.1.2 plus UPSTREAM.json; sync_core.py --check exits 0 against the core checkout
- [ ] CPV cpv-remote-validate plugin . --strict and ci-preflight pass on the re-pinned tree
- [ ] core issues #1, #2 and #3 closed after the tag is pushed
