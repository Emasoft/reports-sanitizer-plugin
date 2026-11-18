---
trdd-id: UJNN6NN1
title: re-pin the vendored core to a janitor commit that has stringSpans
column: complete
status: archived
created: 2026-11-18T10:13:07+0100
updated: 2026-11-18T16:57:31+0100
current-owner: main-agent@report-sanitizer
created-by: main-agent@report-sanitizer
task-type: feature
min-approval-requirement: none
assignee: main-agent@report-sanitizer
mandate: true
mandated-by: none
approved: true
approval-judge: main-agent@report-sanitizer
approval-datetime: 2026-11-18T10:13:07+0100
parent-trdd: S9Y7FUSR
implementation-commits: [4ae7fbf]
---

# re-pin the vendored core to a janitor commit that has stringSpans

Increment 1a of the merge plan (section 7). Files: core/patterns.ts, core/UPSTREAM.json (python3 -I scripts/sync_core.py --pull), core/tests/json-line.test.ts (new, pinned). Pin source: a committed janitor sha whose hooks/secret-shield equals 8b5fe69f plus stringSpans (507c5f7c qualifies). Check: python3 -I scripts/sync_core.py --check <janitor checkout> exits 0 with the janitor at that sha; uv run pytest tests/test_core_pin.py; bun test core/tests/json-line.test.ts by absolute path.

## Approval log

- 2026-11-18T10:13:07+0100 — MANDATE issued by main-agent@report-sanitizer (min-approval-requirement: none). Pre-approved: issuer authority >= required approver. No approval request was sent.
2026-11-18T16:43:02+0100 — by cheap-worker for main-agent: line 23 (core/ paths) is historical plan text from before the move to hooks/secret-shield in commit cbb7bfc
- 2026-11-18T16:57:18+0100 — acceptance boxes 1 to 3 ticked, by cheap-worker for main-agent: box 1 per commit 4ae7fbf diff (core/UPSTREAM.json commit moves from 8b5fe69f to 507c5f7c; core/patterns.ts exports stringSpans); box 2 per the 4ae7fbf diff (core/UPSTREAM.json adds the pin tests/json-line.test.ts 02f38f02...; core/tests/json-line.test.ts added, 374 lines; now at hooks/secret-shield/tests/ after cbb7bfc); box 3 per the 4ae7fbf commit message Checks line (worker run: sync_core --check 0, pytest test_core_pin 6 passed, bun json-line 146 pass), not re-run here; later commit cac940d moved the core pin to aac4efb4 with equal core hashes (its UPSTREAM.json change is one commit field, per its message and stat)
- 2026-11-18T16:57:31+0100 — COMPLETE by main-agent@report-sanitizer. Acceptance checklist 3 of 3 ticked: pin to janitor 507c5f7c verified against commit 4ae7fbf; check commands per its commit message.

## Acceptance checklist

- [x] the vendored core is re-pinned to janitor commit 507c5f7c, which exports stringSpans (core/patterns.ts and core/UPSTREAM.json at 4ae7fbf; now under hooks/secret-shield/ after cbb7bfc)
- [x] tests/json-line.test.ts is vendored and in the pin list (core/tests/json-line.test.ts at 4ae7fbf; now hooks/secret-shield/tests/json-line.test.ts)
- [x] the check commands pass: sync_core.py --check exits 0, pytest tests/test_core_pin.py passes, and bun test of json-line.test.ts passes (4ae7fbf commit message Checks line, worker run, not re-run here)
