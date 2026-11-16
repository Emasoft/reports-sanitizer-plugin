---
trdd-id: ZADXHV6W
title: Merge the janitor secret shield into report-sanitizer as one universal scanner and redactor
column: dev
status: tasked
created: 2026-11-16T01:24:54+0100
updated: 2026-11-16T02:47:46+0100
current-owner: main-agent@report-sanitizer
created-by: main-agent@report-sanitizer
task-type: feature
min-approval-requirement: none
assignee: main-agent@report-sanitizer
mandate: true
mandated-by: none
approved: true
approval-judge: main-agent@report-sanitizer
approval-datetime: 2026-11-16T01:24:54+0100
---

# Merge the janitor secret shield into report-sanitizer as one universal scanner and redactor

## ⏵ STATE — READ THIS FIRST ON RESUME (authoritative; supersedes the body) — 2026-11-16

- NEXT ACTION: increment 4 (scan mode) on branch feat/shield-core in the worktree. Committed: increment 1 (8764b3b), 2 (37ba5ec), 3 (bd2382e). The main checkout stays untouched until increment 6: the installed sanitize-reports command can be a symlink to the main checkout's sanitize_reports.py, and every repo's fail-closed pre-commit then runs that file.
- No PRRD: prrdgrep has no init verb on this host; a missing PRRD does not block work.
- Upstream for this pass: the janitor's hooks/secret-shield/ (its card TRDD-Q6LPJTPO is in dev there). core/ here is a vendored copy pinned by core/UPSTREAM.json.
- Commits stay local; this repo is not pushed in this pass.
- Increment 3 evidence (2026-11-16): tests 30 + 23 + 6 passed, ruff clean; superset check over 27268 janitor reports_dev text files up to 2 MiB (376 larger files not scanned): 0 misses, 1588 extra pieces hidden; family fixture: old hid 7 of 14, new hides 14 of 14; dry run on the tracked reports/ of 4 repos: 0 replacements, old and new. Accepted behaviour change: short assignment values such as `token: short1` are now hidden (union hides more, never less).

## Owner request (verbatim, 2026-11-15)

> complete and improve the `~/Code/report-sanitizer` project, merging into it the secrets-shield code of the scanner, to create a powerful universal scanner and redactor.

## Why

A worker measured, on one 14-line fixture (not re-run by the main agent), that sanitize-reports misses Stripe, Slack webhook, SendGrid, PyPI, Google OAuth access, DigitalOcean and GitLab runner tokens that the janitor secret shield catches. The shield misses the PII and path forms the sanitizer catches. Research report: reports_dev/sonnet-worker/20261116_005046+0100-merge-research.md in the main checkout (gitignored).

## Design

1. One TypeScript core, run by bun. A Python port is possible only with the third-party `regex` module: stdlib `re` rejects the real JSON_ESCAPED rule (patterns.ts:432, "look-behind requires fixed-width pattern"); the janitor mod needs TypeScript anyway, so a port means two rule sets.
2. `sanitize_reports.py` stays the CLI (walk, atomic write, path and identity rules, summary line `summary: changed N files, M replacements, K skipped, E errors`, which the janitor pre-commit parses). It sends text through the core in one batched bun process per run (`core/bridge.ts`, JSON lines). It finds the bridge with `Path(__file__).resolve().parent` because the installed command is a symlink.
3. Union: the shield pass runs first, then every existing Python rule, the loose cred rule included. The merged tool never hides less than today's.
4. Markers: output keeps the sanitizer style `[REDACTED <kind>]`. The shield recognises only its own marker with a kind matching `[A-Za-z0-9_-]+` (patterns.ts:16). Before the shield pass the bridge maps each sanitizer marker to a shield marker with a sentinel kind (`PRIVATE KEY` to `private-key`, bare `[REDACTED]` to `redacted`); after the pass it maps back only the markers it created (private sentinel), so a `[JANITOR-REDACTED:` marker already in the input stays byte-identical. The cred rule already skips `[REDACTED` values (sanitize_reports.py:70); a test pins it.
5. bun missing: exit 4 with an install message (0 ok, 1 file error, 2 bad usage stay). No Python fallback.

## Increments (each verified and committed before the next; one writer per file set)

1. Foundation: this card, pyproject.toml (ruff as dev dependency). Check: pytest collects 30 and passes; ruff clean.
2. Core import: core/ (patterns.ts, rules/, NOTICE, LICENSE, KNOWN-MISSES.md, tests except shield.test.ts), a bun:test shim for `claude-code/testing`, package.json, core/UPSTREAM.json (janitor commit + sha256 per file), a hash test, scripts/sync_core.py with `--check <janitor-root>` (reports when the janitor copy moved ahead). Check: `uptime` first; one run per test file under `bun test` here and under `claude plugin test` with a one-file scratch assembly at the same janitor commit; outputs saved under reports_dev/, failing names captured, per-file counts compared.
3. Bridge and union redact. Checks: the existing pytest run; per-family tests with fake values built at runtime; a double-run test on marker-bearing assignments (`token = [REDACTED TOKEN]`, `password = "[REDACTED]"`, JSON and .env forms) plus an input already holding a `[JANITOR-REDACTED:` marker; a symlink-invocation test; superset check run in place with --dry-run on the janitor reports_dev/ (nothing copied): every value the old script removes must be absent from the new output, compared in memory, only counts and fingerprints printed; idempotence: a dry run over every repo's git-tracked reports/ gives 0 replacements; the 14-line family fixture re-measured with counts only.
4. Scan mode: --scan, --json, exit 3 on findings, never prints a value (test pins it).
5. Opt-in groups: PII with the Luhn check, Windows home paths, ssh user@host; the unread credential-shape rule ids of the janitor audit catalogs (db-connection-string-*, cr-*-literal, artifact-*-literal-*, artifact-url-inline-user-password) audited against the core.
6. Swap: grep every local repo for other report-sanitizer consumers (workflows, installers) first; merge into main; check the bare `sanitize-reports --help`; dry run on the tracked reports/ again; janitor tests/test_redact_staged_reports.py against the new CLI.

## Out of scope here (janitor cards)

Janitor consumption: vendored copy pinned by hash, CI install change (janitor ci.yml:108-123 fetches one raw file pinned by SHA; after the swap the tool needs core/ and bun), the Python mini-redactors (oauth_rotator/reauth.py excluded: rotator freeze), the upstream flip.

## Approval log

- 2026-11-16T01:24:54+0100 — MANDATE issued by main-agent@report-sanitizer (min-approval-requirement: none). Pre-approved: issuer authority >= required approver. No approval request was sent.
