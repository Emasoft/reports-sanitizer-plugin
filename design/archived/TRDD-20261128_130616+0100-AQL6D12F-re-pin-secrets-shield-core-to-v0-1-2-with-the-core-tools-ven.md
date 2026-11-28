---
trdd-id: AQL6D12F
title: re-pin secrets-shield-core to v0.1.2 with the core tools/vendor_into.py
column: complete
status: archived
created: 2026-11-28T13:06:16+0100
updated: 2026-11-28T15:20:38+0100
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

2026-11-28 15:00: gh re-authenticated; core main pushed (73c9e99..52f5c35) and tag v0.1.2 pushed; core issues #1 #2 #3 closed with a comment each; pre-existing tsc errors filed as core#4. Earlier, 13:20: core commits da963f1..52f5c35 made and tag v0.1.2 created on 52f5c35, all local; NOT pushed: the gh token in the keyring returns HTTP 401, the owner must re-authenticate (gh auth refresh -h github.com). Here: re-pinned at 52f5c35 (57dd65d), then at tag v0.1.2 (aad815c, tag field only); gates on 57dd65d all passed (sync_core --check 0, test_core_pin 5 passed, trufflehog 0, CPV strict 0 blocking 5 warnings, ci-preflight PARITY-CLEAN 12/12). Janitor session told 15:05 (msg 6de0c72b). NEXT: nothing left in scope; publishing this plugin waits for the owner (D5).

## Approval log

- 2026-11-28T13:06:16+0100 — MANDATE issued by main-agent@report-sanitizer (min-approval-requirement: none). Pre-approved: issuer authority >= required approver. No approval request was sent.
- 2026-11-28T15:20:38+0100 — COMPLETE by main-agent@report-sanitizer. all acceptance boxes ticked; core v0.1.2 pushed; janitor told; publishing waits for owner (D5).

## Owner order (verbatim, 2026-11-28)

"go ahead with the secrets-shield-core"
Context: the proposal it answered was: build tools/vendor_into.py in Emasoft/secrets-shield-core, fix core issues #1, #2 and #3, set package.json to 0.1.2, tag v0.1.2, then re-pin this plugin with the new tool and re-run the gates.

## Decisions

- D1: the re-pin uses the core's own writer, tools/vendor_into.py (core commit a233a76); this plugin keeps only scripts/sync_core.py --check (CPV RC-164, TRDD-URPQJEEF D1/D6, TRDD-X0AU0JV7 D8).
- D2: the core is vendored first at an untagged commit and this plugin's gates run on it; the tag v0.1.2 is created on that commit only after they pass, then the pin is rewritten with --ref v0.1.2, whose only change is the tag field. The first candidate 5dc2b1a failed this plugin's cspell gate on base64-looking fixture text, so the core got 52f5c35 and the tag went there.
- D3: tests/ts/string-spans.test.ts is removed here; the same four tests now ship in the core as core/tests/string-spans.test.ts (core#2).
- D4: core fixes in this pin: #1 non-null assertion guards in core/known.ts and its test, #3 an escape pair counts as one character of a quoted value in looksSecret (the false positive that made gitignore-audit propose a test file).
- D5: publishing this plugin is not covered by the owner order; it waits for the owner.

## Acceptance

- [x] vendor/secrets-shield-core equals core tag v0.1.2 plus UPSTREAM.json; sync_core.py --check exits 0 against the core checkout
- [x] CPV cpv-remote-validate plugin . --strict and ci-preflight pass on the re-pinned tree
- [x] core issues #1, #2 and #3 closed after the tag is pushed
