---
trdd-id: NYQANK3P
title: Move the publishing pipeline to the strict CPV canon
column: blocked
status: tasked
created: 2026-12-25T07:23:01+0100
updated: 2026-12-25T07:42:32+0100
current-owner: main-agent@report-sanitizer
created-by: main-agent@report-sanitizer
task-type: infra
min-approval-requirement: none
assignee: main-agent@report-sanitizer
mandate: true
mandated-by: none
approved: true
approval-judge: main-agent@report-sanitizer
approval-datetime: 2026-12-25T07:23:01+0100
blocked-by: [gh:Emasoft/claude-plugins-validation#400, gh:Emasoft/secrets-shield-core#28]
pre-block-column: dev
blocker-probe: gh api graphql -f query='{a:repository(owner:"Emasoft",name:"claude-plugins-validation"){issue(number:400){state}} b:repository(owner:"Emasoft",name:"secrets-shield-core"){issue(number:28){state}}}' --jq '[.data[].issue.state]|unique|join("+")'
blocker-holds-if: not-match:^CLOSED$
implementation-commits: [7f17689]
---

# Move the publishing pipeline to the strict CPV canon

## STATE — READ THIS FIRST ON RESUME (authoritative) — 2026-12-25

Owner order, 2026-12-25 (verbatim): "update the plugin publishing pipeline to make it strict canonical"

The work is on the local branch chore/canonical-pipeline in a separate clone, on top of the corrected history of PR 7 (c404567). Nothing is pushed.

Done:

- scripts/publish.py, git-hooks/pre-push, cliff.toml, .markdownlint.json and the new UBS ignore file are byte-identical to a fresh standardize run of CPV 5.39.7.
- ci.yml and release.yml were merged by hand, notify-marketplace.yml keeps `vendor/**`. CPV is pinned at v5.39.7.
- 467 Python tests pass, actionlint and offline zizmor are clean, and the vendored core matches its pinned commit.

Blocked by two findings of CPV 5.39.7 in the pinned vendored core, which must not be edited here:

- home.ts line 11, MAJOR: false alarm on an example path in a comment, Emasoft/claude-plugins-validation#400.
- patterns.ts line 557, MINOR: a real slowdown on a long run of spaces, Emasoft/secrets-shield-core#28. The main branch has it too.

Not settled:

- The uv, bun and CPV scan caches are off in CI because zizmor reports cache poisoning. This departs from the canon. The time against the 30-minute Validate limit is not measured.
- Two of three strict runs also ended the scan of publish.py with a worker error on an overloaded machine. It is unknown whether GitHub is affected.
- The core Bun suite timed out on the overloaded machine, with timing tests failing. No run of the new workflows on GitHub, of Mega-Linter or of the new push hook exists.

Release path of the new publisher: on a release branch run publish.py --prepare, merge its pull request after the checks pass, then run publish.py --release-reviewed on an up-to-date main. Do not use the default mode here: it pushes to main without a pull request.

NEXT ACTION: when both findings are fixed upstream, re-vendor the core if needed, run strict validation again, then open a separate pull request after PR 7 is merged.

## Approval log

- 2026-12-25T07:23:01+0100 — MANDATE issued by main-agent@report-sanitizer (min-approval-requirement: none). Pre-approved: issuer authority >= required approver. No approval request was sent.
