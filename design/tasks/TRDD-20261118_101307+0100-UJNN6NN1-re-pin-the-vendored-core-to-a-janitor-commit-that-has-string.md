---
trdd-id: UJNN6NN1
title: re-pin the vendored core to a janitor commit that has stringSpans
column: todo
status: tasked
created: 2026-11-18T10:13:07+0100
updated: 2026-11-18T16:43:02+0100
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
